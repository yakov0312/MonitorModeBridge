#include "InterfaceHandler.h"
#include "Core/Log.h"
#include "pcap.h"

#include <atomic>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <format>
#include <iostream>

#include <fcntl.h>
#include <ifaddrs.h>
#include <spawn.h>
#include <unistd.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <net/if.h>
#include <linux/nl80211.h>

#include <netlink/netlink.h>
#include <netlink/genl/genl.h>
#include <netlink/genl/ctrl.h>
#include <netlink/msg.h>
#include <netlink/route/link.h>

extern char** environ;

constexpr int ARPHRD_RADIOTAP_TYPE = 803; // ARPHRD_IEEE80211_RADIOTAP

uint16_t InterfaceHandler::m_channel = 0;
std::string InterfaceHandler::s_requestedInterface;

// The live instance, for cleanup from atexit/signal handlers
static InterfaceHandler* s_active = nullptr;
static std::atomic<bool> s_restored{false};

// Created on first use, so loading the library does not touch the card and
// setup errors reach the caller instead of terminating during static init.
void InterfaceHandler::useInterface(const std::string& name)
{
	s_requestedInterface = name;
}

InterfaceHandler& InterfaceHandler::getInstance()
{
	static InterfaceHandler instance;
	return instance;
}

// Main initialization flow
InterfaceHandler::InterfaceHandler() :
	m_socket(-1), m_interfaceMac{}, m_interfaceIndex(0), m_hardwareAck(false), m_managedIndex(0), m_wiphy(0)
{
	// Initialize nl80211 communication with kernel Wi-Fi subsystem
	initNL();

	// --iface: work on the given interface and leave it as it is on exit
	if (!s_requestedInterface.empty())
	{
		useInterfaceInPlace();
		initializeInterface();
		if (!setInterfaceChannel(1))
			throw std::runtime_error("Failed to set channel 1 on interface " + m_interfaceName);
		//setFilters();
		return;
	}

	// Detect the card's managed interface (e.g. wlan0)
	findWirelessInterface();

	// Ensure safe cleanup on exit or crash signals. Registered before we
	// change anything, so a failure half way still gives the card back.
	s_active = this;
	s_restored = false;
	static bool handlersInstalled = false;
	if (!handlersInstalled)
	{
		atexit(setInterfaceToManaged);
		signal(SIGINT, handleSignal);
		signal(SIGTERM, handleSignal);
		signal(SIGHUP, handleSignal);
		signal(SIGSEGV, handleSignal);
		handlersInstalled = true;
	}

	try
	{
		createMonitorInterface();

		// Open raw socket and retrieve interface MAC
		initializeInterface();

		if (!setInterfaceChannel(1))
			throw std::runtime_error("Failed to set channel 1 on interface " + m_interfaceName);

		// Attach packet filtering rules (BPF)
		//setFilters();
	}
	catch (...)
	{
		setInterfaceToManaged();
		throw;
	}
}

InterfaceHandler::~InterfaceHandler()
{
	closeSocket();
	setInterfaceToManaged();
	s_active = nullptr;

	if (m_nl.genericSock)
		nl_socket_free(m_nl.genericSock);
	if (m_nl.rtSock)
		nl_socket_free(m_nl.rtSock);
}

// Initialize Netlink communication with kernel (nl80211)
void InterfaceHandler::initNL()
{
	Log::info("Interface", "initializing Netlink communication with the kernel");

	// Route socket
	m_nl.rtSock = nl_socket_alloc();
	if (!m_nl.rtSock)
		throw std::runtime_error("Failed to open netlink socket (nl_socket_alloc). Possible cause: memory pressure or "
								 "libnl misconfiguration.");

	if (nl_connect(m_nl.rtSock, NETLINK_ROUTE))
		throw std::runtime_error("Failed to connect to route Netlink (nl_connect).");

	// Generic socket
	m_nl.genericSock = nl_socket_alloc();
	if (!m_nl.genericSock)
		throw std::runtime_error("Failed to allocate Netlink socket (nl_socket_alloc). Possible cause: memory pressure "
								 "or libnl misconfiguration.");

	if (genl_connect(m_nl.genericSock) < 0)
		throw std::runtime_error("Failed to connect to Generic Netlink (genl_connect). Likely cause: kernel nl80211 "
								 "subsystem unavailable or broken driver stack.");

	m_nl.family = genl_ctrl_resolve(m_nl.genericSock, "nl80211");
	if (m_nl.family < 0)
		throw std::runtime_error(
			"nl80211 family not found. Wireless driver may not be loaded or kernel lacks nl80211 support.");
}

// Locate the card's managed interface (skips monitor interfaces, ours included)
void InterfaceHandler::findWirelessInterface()
{
	Log::info("Interface", "locating the wireless interface");

	for (const auto& e : std::filesystem::directory_iterator("/sys/class/net"))
	{
		const std::string iface = e.path().filename();
		const std::string phyIndex = "/sys/class/net/" + iface + "/phy80211/index";

		if (iface == MONITOR_INTERFACE || !std::filesystem::exists(phyIndex) || isMonitorMode(iface))
			continue;

		std::ifstream indexFile(phyIndex);
		if (!(indexFile >> m_wiphy))
			continue;

		m_managedIndex = if_nametoindex(iface.c_str());
		if (!m_managedIndex)
			throw std::runtime_error(
				"Failed to resolve interface index from name. Interface may have disappeared or name is invalid.");

		m_managedName = iface;
		Log::info("Interface", std::format("found wireless interface {} (phy{})", iface, m_wiphy));
		return;
	}

	throw std::runtime_error(
		"No wireless interface detected in /sys/class/net. Ensure WiFi adapter exists and driver is loaded.");
}

/*
 * Create our own monitor interface (mmb0) next to the managed one:
 *   type monitor, flags active control otherbss
 * "active" makes the card ACK frames sent to the interface's MAC in hardware.
 * Drivers without active monitor support get a plain monitor interface and
 * the bridge falls back to sending ACKs itself.
 */
void InterfaceHandler::createMonitorInterface()
{
	Log::info("Interface", std::format("creating monitor interface {}", MONITOR_INTERFACE));

	// Remove a leftover interface from a previous run
	if (const uint32_t old = if_nametoindex(MONITOR_INTERFACE))
		(void)deleteInterface(old);

	// Take the card away from NetworkManager so it does not fight us.
	// NetworkManager has no netlink API, so use nmcli (missing nmcli is fine).
	runCommand({"nmcli", "device", "set", m_managedName, "managed", "no"});
	if (!setInterfaceState(m_managedIndex, false))
		throw std::runtime_error("Failed to bring interface DOWN: " + m_managedName);

	m_hardwareAck = newMonitorInterface(true);
	if (!m_hardwareAck && !newMonitorInterface(false))
		throw std::runtime_error(
			"Failed to create monitor interface via nl80211. Driver may not support monitor mode.");

	// For comparing against the old behaviour: MMB_SOFTWARE_ACK=1
	if (const char* env = std::getenv("MMB_SOFTWARE_ACK"); env && env[0] == '1')
		m_hardwareAck = false;

	m_interfaceName = MONITOR_INTERFACE;
	m_interfaceIndex = if_nametoindex(MONITOR_INTERFACE);
	if (!m_interfaceIndex)
		throw std::runtime_error(std::string("Monitor interface ") + MONITOR_INTERFACE + " disappeared");

	if (!setInterfaceState(m_interfaceIndex, true))
		throw std::runtime_error("Failed to bring interface UP: " + m_interfaceName);

	Log::info("Interface", std::format("monitor interface {} on phy{} ({})", m_interfaceName, m_wiphy,
		m_hardwareAck ? "active monitor: hardware ACK" : "plain monitor: software ACK"));
}

void InterfaceHandler::useInterfaceInPlace()
{
	m_interfaceName = s_requestedInterface;
	m_interfaceIndex = if_nametoindex(m_interfaceName.c_str());
	if (!m_interfaceIndex)
		throw std::runtime_error("No such interface: " + m_interfaceName);

	std::ifstream indexFile("/sys/class/net/" + m_interfaceName + "/phy80211/index");
	if (!(indexFile >> m_wiphy))
		throw std::runtime_error(m_interfaceName + " is not a wireless interface");

	if (isMonitorMode(m_interfaceName))
	{
		// Don't touch it: a capture running on it would stop on down/up.
		// The flags it was created with can't be read back, so go by what
		// the driver supports (MMB_SOFTWARE_ACK=1 overrides).
		m_hardwareAck = phySupportsActiveMonitor();
		Log::info("Interface", std::format("using the existing monitor interface {} as-is", m_interfaceName));
	}
	else
	{
		Log::info("Interface", std::format("switching {} to monitor mode in place", m_interfaceName));

		// Undo our changes if the switch fails half way
		auto giveBack = [this]
		{
			(void)setInterfaceState(m_interfaceIndex, true);
			runCommand({"nmcli", "device", "set", m_interfaceName, "managed", "yes"});
		};

		runCommand({"nmcli", "device", "set", m_interfaceName, "managed", "no"});
		if (!setInterfaceState(m_interfaceIndex, false))
		{
			giveBack();
			throw std::runtime_error("Failed to bring interface DOWN: " + m_interfaceName + " (run as root)");
		}

		m_hardwareAck = setMonitorMode(m_interfaceIndex, true);
		if (!m_hardwareAck && !setMonitorMode(m_interfaceIndex, false))
		{
			giveBack();
			throw std::runtime_error("Failed to switch " + m_interfaceName + " to monitor mode via nl80211");
		}

		if (!setInterfaceState(m_interfaceIndex, true))
			throw std::runtime_error("Failed to bring interface UP: " + m_interfaceName);
	}

	if (const char* env = std::getenv("MMB_SOFTWARE_ACK"); env && env[0] == '1')
		m_hardwareAck = false;

	Log::info("Interface", std::format("monitor interface {} on phy{} ({} ACK)", m_interfaceName, m_wiphy,
		m_hardwareAck ? "hardware" : "software"));
	Log::info("Interface", std::format("it stays in monitor mode after exit. To give it back to NetworkManager:\n"
		"  sudo ip link set {0} down\n"
		"  sudo iw dev {0} set type managed\n"
		"  sudo ip link set {0} up\n"
		"  sudo nmcli device set {0} managed yes", m_interfaceName));
}

// Switch an existing interface to monitor (flags [active] control otherbss)
bool InterfaceHandler::setMonitorMode(const uint32_t ifindex, const bool active) const
{
	nl_msg* msg = nlmsg_alloc();
	if (!msg)
		return false;

	genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, m_nl.family, 0, 0, NL80211_CMD_SET_INTERFACE, 0);
	nla_put_u32(msg, NL80211_ATTR_IFINDEX, ifindex);
	nla_put_u32(msg, NL80211_ATTR_IFTYPE, NL80211_IFTYPE_MONITOR);

	nlattr* flags = nla_nest_start(msg, NL80211_ATTR_MNTR_FLAGS);
	if (active)
		nla_put_flag(msg, NL80211_MNTR_FLAG_ACTIVE);
	nla_put_flag(msg, NL80211_MNTR_FLAG_CONTROL);
	nla_put_flag(msg, NL80211_MNTR_FLAG_OTHER_BSS);
	nla_nest_end(msg, flags);

	return sendAndWait(msg);
}

static int wiphyFeaturesHandler(nl_msg* msg, void* arg)
{
	nlattr* tb[NL80211_ATTR_MAX + 1];
	auto* gnlh = static_cast<genlmsghdr*>(nlmsg_data(nlmsg_hdr(msg)));

	nla_parse(tb, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0), genlmsg_attrlen(gnlh, 0), nullptr);
	if (tb[NL80211_ATTR_FEATURE_FLAGS])
		*static_cast<uint32_t*>(arg) |= nla_get_u32(tb[NL80211_ATTR_FEATURE_FLAGS]);

	return NL_OK;
}

static int ackHandler(nl_msg*, void* arg)
{
	*static_cast<bool*>(arg) = true;
	return NL_STOP;
}

static int errorHandler(sockaddr_nl*, nlmsgerr*, void* arg)
{
	*static_cast<bool*>(arg) = true;
	return NL_STOP;
}

// Does the driver advertise NL80211_FEATURE_ACTIVE_MONITOR?
bool InterfaceHandler::phySupportsActiveMonitor() const
{
	nl_msg* msg = nlmsg_alloc();
	nl_cb* cb = nl_cb_alloc(NL_CB_DEFAULT);
	if (!msg || !cb)
	{
		nlmsg_free(msg);
		nl_cb_put(cb);
		return false;
	}

	genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, m_nl.family, 0, 0, NL80211_CMD_GET_WIPHY, 0);
	nla_put_u32(msg, NL80211_ATTR_WIPHY, m_wiphy);

	uint32_t features = 0;
	bool done = false;
	nl_cb_set(cb, NL_CB_VALID, NL_CB_CUSTOM, wiphyFeaturesHandler, &features);
	nl_cb_set(cb, NL_CB_ACK, NL_CB_CUSTOM, ackHandler, &done);
	nl_cb_err(cb, NL_CB_CUSTOM, errorHandler, &done);

	if (nl_send_auto(m_nl.genericSock, msg) >= 0)
		while (!done && nl_recvmsgs(m_nl.genericSock, cb) >= 0)
		{
		}

	nlmsg_free(msg);
	nl_cb_put(cb);

	return features & NL80211_FEATURE_ACTIVE_MONITOR;
}

bool InterfaceHandler::newMonitorInterface(const bool active) const
{
	nl_msg* msg = nlmsg_alloc();
	if (!msg)
		return false;

	genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, m_nl.family, 0, 0, NL80211_CMD_NEW_INTERFACE, 0);
	nla_put_u32(msg, NL80211_ATTR_WIPHY, m_wiphy);
	nla_put_string(msg, NL80211_ATTR_IFNAME, MONITOR_INTERFACE);
	nla_put_u32(msg, NL80211_ATTR_IFTYPE, NL80211_IFTYPE_MONITOR);

	nlattr* flags = nla_nest_start(msg, NL80211_ATTR_MNTR_FLAGS);
	if (active)
		nla_put_flag(msg, NL80211_MNTR_FLAG_ACTIVE);
	nla_put_flag(msg, NL80211_MNTR_FLAG_CONTROL);
	nla_put_flag(msg, NL80211_MNTR_FLAG_OTHER_BSS);
	nla_nest_end(msg, flags);

	return sendAndWait(msg);
}

bool InterfaceHandler::deleteInterface(const uint32_t ifindex) const
{
	nl_msg* msg = nlmsg_alloc();
	if (!msg)
		return false;

	genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, m_nl.family, 0, 0, NL80211_CMD_DEL_INTERFACE, 0);
	nla_put_u32(msg, NL80211_ATTR_IFINDEX, ifindex);

	return sendAndWait(msg);
}

// Send an nl80211 request and wait for the kernel's ACK. Frees msg.
bool InterfaceHandler::sendAndWait(nl_msg* msg) const
{
	bool res = false;
	if (nl_send_auto(m_nl.genericSock, msg) >= 0)
		res = nl_wait_for_ack(m_nl.genericSock) == 0;

	nlmsg_free(msg);
	return res;
}

// Open AF_PACKET socket, bind to interface, and fetch MAC address
void InterfaceHandler::initializeInterface()
{
	Log::info("Interface", "opening the AF_PACKET socket, binding it, reading the MAC address");

	openRawSocket();

	sockaddr_ll sll{};
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_ALL);
	sll.sll_ifindex = static_cast<int>(m_interfaceIndex);

	if (bind(m_socket, reinterpret_cast<sockaddr*>(&sll), sizeof(sll)) < 0)
	{
		closeSocket();
		throw std::runtime_error("Failed to bind AF_PACKET socket. Possible causes: insufficient privileges (run as "
								 "root) or interface is down.");
	}

	ifaddrs* addrs = nullptr;
	if (getifaddrs(&addrs) < 0)
		throw std::runtime_error("getifaddrs failed. System networking stack issue or insufficient permissions.");

	bool found = false;

	for (const auto* addr = addrs; addr && !found; addr = addr->ifa_next)
	{
		if (addr->ifa_addr && addr->ifa_addr->sa_family == AF_PACKET)
		{
			if (m_interfaceName == addr->ifa_name)
			{
				const auto* sock = reinterpret_cast<sockaddr_ll*>(addr->ifa_addr);
				m_interfaceMac = Wifi::toMac(sock->sll_addr);
				found = true;
			}
		}
	}

	freeifaddrs(addrs);

	if (!found)
		throw std::runtime_error(
			"Failed to resolve MAC address for interface. Interface name mismatch or link-layer info unavailable.");
}

// Create raw socket
void InterfaceHandler::openRawSocket()
{
	m_socket = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if (m_socket < 0)
		throw std::runtime_error(
			"Failed to create raw socket (AF_PACKET). Requires root privileges or CAP_NET_RAW capability.");
}

// Close socket safely
void InterfaceHandler::closeSocket()
{
	if (m_socket >= 0)
	{
		close(m_socket);
		m_socket = -1;
	}
}

bool InterfaceHandler::setInterfaceChannel(const uint16_t channel) const
{
	if (m_channel == channel)
		return true;

	nl_msg* msg = nlmsg_alloc();
	if (!msg)
		return false;

	genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, m_nl.family, 0, 0, NL80211_CMD_SET_WIPHY, 0);
	nla_put_u32(msg, NL80211_ATTR_IFINDEX, m_interfaceIndex);
	nla_put_u32(msg, NL80211_ATTR_WIPHY_FREQ, 2412 + 5 * (channel - 1));

	if (!sendAndWait(msg))
		return false;

	m_channel = channel;
	return true;
}

// Recover from errors by reinitializing interface and filters
void InterfaceHandler::resolveErrors()
{
	closeSocket();
	initializeInterface();
	setFilters();
}

// Attach BPF filter to socket
void InterfaceHandler::setFilters() const
{
	Log::info("Interface", "attaching the BPF filter to the socket");

	char buf[18];
	snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x", m_interfaceMac[0], m_interfaceMac[1], m_interfaceMac[2],
		m_interfaceMac[3], m_interfaceMac[4], m_interfaceMac[5]);

	Log::info("Interface", std::format("interface MAC {}", buf));

	const std::string macStr = buf;
	const std::string filter = "wlan addr1 " + macStr + " and not wlan type ctl";

	pcap_t* h = pcap_open_dead(DLT_IEEE802_11_RADIO, 65535);
	if (!h)
		throw std::runtime_error(
			"Failed to create BPF compilation context. libpcap installation issue or unsupported link type.");

	bpf_program fp{};

	if (pcap_compile(h, &fp, filter.c_str(), 1, PCAP_NETMASK_UNKNOWN) == PCAP_ERROR)
	{
		pcap_close(h);
		throw std::runtime_error("BPF compilation failed. Likely invalid filter syntax or unsupported 802.11 fields "
								 "for current libpcap version.");
	}

	sock_fprog prog{};
	prog.len = fp.bf_len;
	prog.filter = reinterpret_cast<sock_filter*>(fp.bf_insns);

	if (setsockopt(m_socket, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) < 0)
	{
		pcap_freecode(&fp);
		pcap_close(h);
		throw std::runtime_error(
			"Failed to attach BPF filter to socket. Kernel rejected filter or socket type is incompatible.");
	}

	pcap_freecode(&fp);
	pcap_close(h);
}

bool InterfaceHandler::setInterfaceState(const uint32_t ifindex, const bool up) const
{
	rtnl_link* link = nullptr;
	int err = rtnl_link_get_kernel(m_nl.rtSock, static_cast<int>(ifindex), nullptr, &link);
	if (err < 0 || !link)
		return false;

	// Create a change request object — only the delta goes here
	rtnl_link* change = rtnl_link_alloc();
	if (!change)
	{
		rtnl_link_put(link);
		return false;
	}

	if (up)
		rtnl_link_set_flags(change, IFF_UP);
	else
		rtnl_link_unset_flags(change, IFF_UP);

	err = rtnl_link_change(m_nl.rtSock, link, change, 0);

	rtnl_link_put(change);
	rtnl_link_put(link);

	return err >= 0;
}

/*
 * Monitor interfaces deliver radiotap frames (link type 803). Wireless
 * extensions (SIOCGIWMODE) are not available on kernels built without
 * CONFIG_CFG80211_WEXT, e.g. Fedora.
 */
bool InterfaceHandler::isMonitorMode(const std::string& iface)
{
	std::ifstream typeFile("/sys/class/net/" + iface + "/type");
	int type = 0;
	return (typeFile >> type) && type == ARPHRD_RADIOTAP_TYPE;
}

// Run a command without a shell. Returns true on exit status 0.
bool InterfaceHandler::runCommand(const std::vector<std::string>& args)
{
	std::vector<char*> argv;
	for (const auto& arg : args)
		argv.push_back(const_cast<char*>(arg.c_str()));
	argv.push_back(nullptr);

	posix_spawn_file_actions_t actions;
	posix_spawn_file_actions_init(&actions);
	posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
	posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);

	pid_t pid;
	const int err = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), environ);
	posix_spawn_file_actions_destroy(&actions);
	if (err != 0)
		return false;

	int status = 0;
	if (waitpid(pid, &status, 0) < 0)
		return false;

	return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

// Delete mmb0 and give the managed interface back to NetworkManager
void InterfaceHandler::restore()
{
	Log::info("Interface", "restoring managed mode");

	bool ok = true;
	if (m_interfaceIndex)
		ok = deleteInterface(m_interfaceIndex) && ok;
	if (m_managedIndex)
		ok = setInterfaceState(m_managedIndex, true) && ok;
	runCommand({"nmcli", "device", "set", m_managedName, "managed", "yes"});

	if (!ok)
	{
		Log::error("Interface", std::format("failed to restore the interface automatically. Manual recovery:\n"
			"  sudo iw dev {} del\n"
			"  sudo ip link set {} up\n"
			"  sudo nmcli device set {} managed yes", MONITOR_INTERFACE, m_managedName, m_managedName));
	}
}

void InterfaceHandler::setInterfaceToManaged()
{
	if (s_active && !s_restored.exchange(true))
		s_active->restore();
}

void InterfaceHandler::handleSignal(const int sig)
{
	setInterfaceToManaged();
	// Default action (terminate / core dump) instead of returning into the
	// code that was interrupted or crashed.
	signal(sig, SIG_DFL);
	raise(sig);
}

// Getters
Wifi::MacAddress InterfaceHandler::getInterfaceMac() const
{
	return m_interfaceMac;
}
std::string InterfaceHandler::getInterfaceName() const
{
	return m_interfaceName;
}
int InterfaceHandler::getSocket() const
{
	return m_socket;
}
uint16_t InterfaceHandler::getInterfaceChannel()
{
	return m_channel;
}
bool InterfaceHandler::hasHardwareAck() const
{
	return m_hardwareAck;
}
