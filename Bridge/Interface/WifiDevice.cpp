#include "WifiDevice.h"
#include "Core/Log.h"

#include <atomic>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <format>

#include <fcntl.h>
#include <spawn.h>
#include <unistd.h>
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

std::string WifiDevice::s_requestedInterface;

// The live instance, for cleanup from atexit/signal handlers
static WifiDevice* s_active = nullptr;
static std::atomic<bool> s_restored{false};

// Created on first use, so loading the library does not touch the card and
// setup errors reach the caller instead of terminating during static init.
void WifiDevice::useInterface(const std::string& name)
{
	s_requestedInterface = name;
}

WifiDevice& WifiDevice::getInstance()
{
	static WifiDevice instance;
	return instance;
}

WifiDevice::WifiDevice() :
	m_socket(-1), m_channel(0), m_primaryIndex(0), m_hardwareAck(false), m_primaryOwned(false),
	m_primaryReusable(false), m_primaryFree(true), m_restoreManaged(false), m_managedIndex(0), m_wiphy(0)
{
	initNL();
	setupSession();
}

WifiDevice::~WifiDevice()
{
	closeSocket();
	setInterfaceToManaged();
	s_active = nullptr;

	if (m_nl.genericSock)
		nl_socket_free(m_nl.genericSock);
	if (m_nl.rtSock)
		nl_socket_free(m_nl.rtSock);
}

// One-time card setup. The sniffer interface must exist here (not lazily on the
// first station) because discovery/Radio start sniffing before anyone connects.
void WifiDevice::setupSession()
{
	// Register cleanup before we change anything, so a half-way failure or a
	// crash still gives the card back.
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

	// --iface: adopt the given interface and leave it as it is on exit.
	if (!s_requestedInterface.empty())
	{
		useInterfaceInPlace();
		openSocket();
		if (!requestChannel(1))
			throw std::runtime_error("Failed to set channel 1 on interface " + m_primaryName);
		return;
	}

	findWirelessInterface();

	try
	{
		createPrimaryInterface();
		openSocket();
		if (!requestChannel(1))
			throw std::runtime_error("Failed to set channel 1 on interface " + m_primaryName);
	}
	catch (...)
	{
		setInterfaceToManaged();
		throw;
	}
}

// Initialize Netlink communication with kernel (route + nl80211)
void WifiDevice::initNL()
{
	Log::info("Interface", "initializing Netlink communication with the kernel");

	m_nl.rtSock = nl_socket_alloc();
	if (!m_nl.rtSock)
		throw std::runtime_error("Failed to open netlink socket (nl_socket_alloc). Possible cause: memory pressure or "
								 "libnl misconfiguration.");

	if (nl_connect(m_nl.rtSock, NETLINK_ROUTE))
		throw std::runtime_error("Failed to connect to route Netlink (nl_connect).");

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
void WifiDevice::findWirelessInterface()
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
 * Create the primary monitor interface (mmb0) next to the managed one:
 *   type monitor, flags [active] control otherbss
 * "active" makes the card ACK frames to the interface's MAC in hardware. This is
 * the sniffer the socket binds to, and the first reusable station slot.
 */
void WifiDevice::createPrimaryInterface()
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

	m_hardwareAck = newMonitorInterface(true, MONITOR_INTERFACE);
	if (!m_hardwareAck && !newMonitorInterface(false, MONITOR_INTERFACE))
		throw std::runtime_error(
			"Failed to create monitor interface via nl80211. Driver may not support monitor mode.");

	// For comparing against the old behaviour: MMB_SOFTWARE_ACK=1
	if (const char* env = std::getenv("MMB_SOFTWARE_ACK"); env && env[0] == '1')
		m_hardwareAck = false;

	m_primaryName = MONITOR_INTERFACE;
	m_primaryIndex = if_nametoindex(MONITOR_INTERFACE);
	if (!m_primaryIndex)
		throw std::runtime_error(std::string("Monitor interface ") + MONITOR_INTERFACE + " disappeared");

	if (!setInterfaceState(m_primaryIndex, true))
		throw std::runtime_error("Failed to bring interface UP: " + m_primaryName);

	m_primaryOwned = true;
	m_primaryReusable = true;  // we made it, so its MAC may be reassigned to a station
	m_primaryFree = true;

	Log::info("Interface", std::format("monitor interface {} on phy{} ({})", m_primaryName, m_wiphy,
		m_hardwareAck ? "active monitor: hardware ACK" : "plain monitor: software ACK"));
}

void WifiDevice::useInterfaceInPlace()
{
	m_primaryName = s_requestedInterface;
	m_primaryIndex = if_nametoindex(m_primaryName.c_str());
	if (!m_primaryIndex)
		throw std::runtime_error("No such interface: " + m_primaryName);

	std::ifstream indexFile("/sys/class/net/" + m_primaryName + "/phy80211/index");
	if (!(indexFile >> m_wiphy))
		throw std::runtime_error(m_primaryName + " is not a wireless interface");

	if (isMonitorMode(m_primaryName))
	{
		// Don't touch it: a capture running on it would stop on down/up.
		// The flags it was created with can't be read back, so go by what
		// the driver supports (MMB_SOFTWARE_ACK=1 overrides).
		m_hardwareAck = phySupportsActiveMonitor();
		Log::info("Interface", std::format("using the existing monitor interface {} as-is", m_primaryName));
	}
	else
	{
		Log::info("Interface", std::format("switching {} to monitor mode in place", m_primaryName));

		// Undo our changes if the switch fails half way
		auto giveBack = [this]
		{
			(void)setInterfaceState(m_primaryIndex, true);
			runCommand({"nmcli", "device", "set", m_primaryName, "managed", "yes"});
		};

		runCommand({"nmcli", "device", "set", m_primaryName, "managed", "no"});
		if (!setInterfaceState(m_primaryIndex, false))
		{
			giveBack();
			throw std::runtime_error("Failed to bring interface DOWN: " + m_primaryName + " (run as root)");
		}

		m_hardwareAck = setMonitorMode(m_primaryIndex, true);
		if (!m_hardwareAck && !setMonitorMode(m_primaryIndex, false))
		{
			giveBack();
			throw std::runtime_error("Failed to switch " + m_primaryName + " to monitor mode via nl80211");
		}

		if (!setInterfaceState(m_primaryIndex, true))
			throw std::runtime_error("Failed to bring interface UP: " + m_primaryName);

		// We changed this interface from managed to monitor, so restore it on exit.
		m_restoreManaged = true;
	}

	if (const char* env = std::getenv("MMB_SOFTWARE_ACK"); env && env[0] == '1')
		m_hardwareAck = false;

	// An adopted interface is left alone on exit and never repurposed as a
	// station (that would disturb a running capture), so it is not reusable.
	m_primaryOwned = false;
	m_primaryReusable = false;
	m_primaryFree = false;

	Log::info("Interface", std::format("monitor interface {} on phy{} ({} ACK)", m_primaryName, m_wiphy,
		m_hardwareAck ? "hardware" : "software"));
	if (m_restoreManaged)
		Log::info("Interface",
			std::format("{} was switched to monitor; it will be restored to managed on exit", m_primaryName));
	else
		Log::info("Interface", std::format("{0} was already in monitor mode and is left as-is on exit. To hand it "
			"back to NetworkManager manually:\n"
			"  sudo ip link set {0} down\n"
			"  sudo iw dev {0} set type managed\n"
			"  sudo ip link set {0} up\n"
			"  sudo nmcli device set {0} managed yes", m_primaryName));
}

// Switch an existing interface to monitor (flags [active] control otherbss)
bool WifiDevice::setMonitorMode(const uint32_t ifindex, const bool active) const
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

// Switch an interface back to managed (STATION) mode. Link must be DOWN.
bool WifiDevice::setManagedMode(const uint32_t ifindex) const
{
	nl_msg* msg = nlmsg_alloc();
	if (!msg)
		return false;

	genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, m_nl.family, 0, 0, NL80211_CMD_SET_INTERFACE, 0);
	nla_put_u32(msg, NL80211_ATTR_IFINDEX, ifindex);
	nla_put_u32(msg, NL80211_ATTR_IFTYPE, NL80211_IFTYPE_STATION);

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
bool WifiDevice::phySupportsActiveMonitor() const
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

bool WifiDevice::newMonitorInterface(const bool active, const std::string& name) const
{
	nl_msg* msg = nlmsg_alloc();
	if (!msg)
		return false;

	genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, m_nl.family, 0, 0, NL80211_CMD_NEW_INTERFACE, 0);
	nla_put_u32(msg, NL80211_ATTR_WIPHY, m_wiphy);
	nla_put_string(msg, NL80211_ATTR_IFNAME, name.c_str());
	nla_put_u32(msg, NL80211_ATTR_IFTYPE, NL80211_IFTYPE_MONITOR);

	nlattr* flags = nla_nest_start(msg, NL80211_ATTR_MNTR_FLAGS);
	if (active)
		nla_put_flag(msg, NL80211_MNTR_FLAG_ACTIVE);
	nla_put_flag(msg, NL80211_MNTR_FLAG_CONTROL);
	nla_put_flag(msg, NL80211_MNTR_FLAG_OTHER_BSS);
	nla_nest_end(msg, flags);

	return sendAndWait(msg);
}

bool WifiDevice::deleteInterface(const uint32_t ifindex) const
{
	nl_msg* msg = nlmsg_alloc();
	if (!msg)
		return false;

	genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, m_nl.family, 0, 0, NL80211_CMD_DEL_INTERFACE, 0);
	nla_put_u32(msg, NL80211_ATTR_IFINDEX, ifindex);

	return sendAndWait(msg);
}

// Send an nl80211 request and wait for the kernel's ACK. Frees msg.
bool WifiDevice::sendAndWait(nl_msg* msg) const
{
	bool res = false;
	if (nl_send_auto(m_nl.genericSock, msg) >= 0)
		res = nl_wait_for_ack(m_nl.genericSock) == 0;

	nlmsg_free(msg);
	return res;
}

// Set an interface's MAC via rtnetlink. The interface must be DOWN (the kernel
// rejects a MAC change on an up link), so callers bracket this with down/up.
bool WifiDevice::setInterfaceMac(const Wifi::MacAddress& mac, const uint32_t ifindex) const
{
	rtnl_link* link = rtnl_link_alloc();
	if (!link)
		return false;

	nl_addr* addr = nl_addr_build(AF_LLC, mac.data(), 6);
	if (!addr)
	{
		rtnl_link_put(link);
		return false;
	}

	rtnl_link_set_addr(link, addr);
	rtnl_link_set_ifindex(link, static_cast<int>(ifindex));
	const int err = rtnl_link_change(m_nl.rtSock, link, link, 0);

	rtnl_link_put(link);
	nl_addr_put(addr);

	return err >= 0;
}

// --- Stations -------------------------------------------------------------

bool WifiDevice::addStation(const Wifi::MacAddress& mac)
{
	// Already reachable?
	if ((!m_primaryFree && m_primaryStation == mac) || m_stations.contains(mac))
		return true;

	// Reuse the primary slot first: it is a station masked as the sniffer, so a
	// single connection does not burn an extra OMAC. Reassigning its MAC needs a
	// brief down/up; the socket survives (bound to the ifindex).
	if (m_primaryReusable && m_primaryFree)
	{
		if (!setInterfaceState(m_primaryIndex, false))
			return false;
		if (!setInterfaceMac(mac, m_primaryIndex))
		{
			(void)setInterfaceState(m_primaryIndex, true);
			return false;
		}
		if (!setInterfaceState(m_primaryIndex, true))
			return false;

		m_primaryFree = false;
		m_primaryStation = mac;
		return true;
	}

	// Otherwise allocate a fresh vif. Fails (false) when the card is out of slots.
	return createStationVif(mac);
}

bool WifiDevice::createStationVif(const Wifi::MacAddress& mac)
{
	const std::string name = "mmb" + std::to_string(m_vifCounter++);

	if (!newMonitorInterface(m_hardwareAck, name))
		return false;  // out of OMAC slots (ENOSPC) or driver refusal

	const uint32_t index = if_nametoindex(name.c_str());
	if (index == 0)
		return false;

	if (!setInterfaceMac(mac, index) || !setInterfaceState(index, true))
	{
		(void)deleteInterface(index);
		return false;
	}

	m_stations[mac] = {index, name};
	return true;
}

void WifiDevice::removeStation(const Wifi::MacAddress& mac)
{
	// The primary is also the sniffer: free its station role but never delete it.
	if (!m_primaryFree && m_primaryStation == mac)
	{
		m_primaryFree = true;
		m_primaryStation = {};
		return;
	}

	const auto it = m_stations.find(mac);
	if (it == m_stations.end())
		return;

	const uint32_t index = it->second.index;
	m_stations.erase(it);
	(void)deleteInterface(index);
}

// Open AF_PACKET socket and bind it to the primary (sniffer) interface.
void WifiDevice::openSocket()
{
	Log::info("Interface", "opening the AF_PACKET socket and binding it to the sniffer interface");

	m_socket = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if (m_socket < 0)
		throw std::runtime_error(
			"Failed to create raw socket (AF_PACKET). Requires root privileges or CAP_NET_RAW capability.");

	sockaddr_ll sll{};
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_ALL);
	sll.sll_ifindex = static_cast<int>(m_primaryIndex);

	if (bind(m_socket, reinterpret_cast<sockaddr*>(&sll), sizeof(sll)) < 0)
	{
		closeSocket();
		throw std::runtime_error("Failed to bind AF_PACKET socket. Possible causes: insufficient privileges (run as "
								 "root) or interface is down.");
	}
}

void WifiDevice::closeSocket()
{
	if (m_socket >= 0)
	{
		close(m_socket);
		m_socket = -1;
	}
}

// --- Channel (radio-wide) -------------------------------------------------

bool WifiDevice::requestChannel(const uint16_t channel)
{
	// TODO: this is where multi-station channel-switch arbitration will live.
	if (m_channel == channel)
		return true;

	nl_msg* msg = nlmsg_alloc();
	if (!msg)
		return false;

	genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, m_nl.family, 0, 0, NL80211_CMD_SET_WIPHY, 0);
	nla_put_u32(msg, NL80211_ATTR_IFINDEX, m_primaryIndex);
	nla_put_u32(msg, NL80211_ATTR_WIPHY_FREQ, 2412 + 5 * (channel - 1));

	if (!sendAndWait(msg))
		return false;

	m_channel = channel;
	return true;
}

uint16_t WifiDevice::channel() const
{
	return m_channel;
}

bool WifiDevice::setInterfaceState(const uint32_t ifindex, const bool up) const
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
bool WifiDevice::isMonitorMode(const std::string& iface)
{
	std::ifstream typeFile("/sys/class/net/" + iface + "/type");
	int type = 0;
	return (typeFile >> type) && type == ARPHRD_RADIOTAP_TYPE;
}

// Run a command without a shell. Returns true on exit status 0.
bool WifiDevice::runCommand(const std::vector<std::string>& args)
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

// Delete every vif we created and give the managed interface back to NetworkManager.
void WifiDevice::restore()
{
	Log::info("Interface", "restoring managed mode");

	// Tear down the extra station vifs (the primary is handled below).
	for (const auto& [mac, vif] : m_stations)
		(void)deleteInterface(vif.index);
	m_stations.clear();

	// Safety net: delete any monitor vif we created (mmbN) still present on our
	// phy, in case a per-station delete failed or the bookkeeping got out of sync.
	// The adopted --iface interface is never named mmb*, so it is never caught here.
	try
	{
		for (const auto& e : std::filesystem::directory_iterator("/sys/class/net"))
		{
			const std::string iface = e.path().filename();
			if (iface.rfind("mmb", 0) != 0)
				continue;
			std::ifstream indexFile("/sys/class/net/" + iface + "/phy80211/index");
			uint32_t phy = 0;
			if ((indexFile >> phy) && phy == m_wiphy)
				if (const uint32_t ix = if_nametoindex(iface.c_str()))
					(void)deleteInterface(ix);
		}
	}
	catch (...)
	{
	}

	bool ok = true;
	if (m_primaryOwned && m_primaryIndex)
	{
		// We created the primary (mmb0): remove it.
		ok = deleteInterface(m_primaryIndex) && ok;
	}
	else if (m_restoreManaged && m_primaryIndex)
	{
		// --iface: we switched an adopted interface to monitor; put it back so the
		// user's wifi works again instead of being left in monitor mode.
		(void)setInterfaceState(m_primaryIndex, false);
		ok = setManagedMode(m_primaryIndex) && ok;
		(void)setInterfaceState(m_primaryIndex, true);
		runCommand({"nmcli", "device", "set", m_primaryName, "managed", "yes"});
	}
	if (m_managedIndex)
		ok = setInterfaceState(m_managedIndex, true) && ok;
	if (!m_managedName.empty())
		runCommand({"nmcli", "device", "set", m_managedName, "managed", "yes"});

	if (!ok)
	{
		Log::error("Interface", std::format("failed to restore the interface automatically. Manual recovery:\n"
			"  sudo iw dev {} del\n"
			"  sudo ip link set {} up\n"
			"  sudo nmcli device set {} managed yes", MONITOR_INTERFACE, m_managedName, m_managedName));
	}
}

void WifiDevice::setInterfaceToManaged()
{
	if (s_active && !s_restored.exchange(true))
		s_active->restore();
}

void WifiDevice::handleSignal(const int sig)
{
	setInterfaceToManaged();
	// Default action (terminate / core dump) instead of returning into the
	// code that was interrupted or crashed.
	signal(sig, SIG_DFL);
	raise(sig);
}

// Getters
int WifiDevice::getSocket() const
{
	return m_socket;
}

bool WifiDevice::hasHardwareAck() const
{
	return m_hardwareAck;
}
