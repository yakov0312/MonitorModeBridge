#pragma once

#include <string>
#include <vector>
#include <unordered_map>

// nl80211 context
#include <netlink/netlink.h>

#include "Wifi/Core/Common.h"

// Name of the primary monitor interface (the sniffer) the bridge creates.
constexpr const char* MONITOR_INTERFACE = "mmb0";

// The Wi-Fi card/phy. Owns the netlink session, the one monitor interface the
// sniffer binds to, and the set of station MACs the hardware ACKs. Callers deal
// only in MACs and channels -- the underlying vifs are never exposed.
class WifiDevice
{
public:
	~WifiDevice();
	static WifiDevice& getInstance();

	// Use this interface instead of creating mmb0. A managed interface is
	// switched to monitor in place; one already in monitor mode is used as-is.
	// Either way it is left untouched on exit. Call before the first getInstance().
	static void useInterface(const std::string& name);

	WifiDevice(const WifiDevice&) = delete;
	WifiDevice& operator=(const WifiDevice&) = delete;

	// --- Stations ---------------------------------------------------------
	// Make a MAC reachable on the radio (hardware-ACKed). Returns false when the
	// radio has no free slot (OMAC limit reached) or on error. The caller never
	// sees a vif: one MAC in, reachable out.
	[[nodiscard]] bool addStation(const Wifi::MacAddress& mac);
	void removeStation(const Wifi::MacAddress& mac);

	// --- Channel (radio-wide: one radio, one channel for every station) ---
	[[nodiscard]] bool requestChannel(uint16_t channel);
	[[nodiscard]] uint16_t channel() const;

	// Give the card back to NetworkManager. Safe to call more than once.
	static void setInterfaceToManaged();

	// Run a command (argv form) with stdout/stderr silenced; true on exit 0.
	// Used for nmcli, which NetworkManager has no netlink API for.
	static bool runCommand(const std::vector<std::string>& args);

	// --- Frame I/O plumbing (used by Radio) -------------------------------
	[[nodiscard]] int getSocket() const;
	// True when the card ACKs frames to our MACs in hardware (active monitor).
	[[nodiscard]] bool hasHardwareAck() const;

private:
	WifiDevice();

	// One-time card setup: NM detach, find phy, create the sniffer vif, open socket.
	void setupSession();
	void initNL();
	void findWirelessInterface();
	void createPrimaryInterface();
	void useInterfaceInPlace();
	void openSocket();
	void restore();

	void closeSocket();

	// Low-level nl80211 / rtnetlink
	[[nodiscard]] bool newMonitorInterface(bool active, const std::string& name) const;
	[[nodiscard]] bool deleteInterface(uint32_t ifindex) const;
	[[nodiscard]] bool setMonitorMode(uint32_t ifindex, bool active) const;
	[[nodiscard]] bool setManagedMode(uint32_t ifindex) const;
	[[nodiscard]] bool phySupportsActiveMonitor() const;
	[[nodiscard]] bool setInterfaceState(uint32_t ifindex, bool up) const;
	[[nodiscard]] bool setInterfaceMac(const Wifi::MacAddress& mac, uint32_t ifindex) const;
	[[nodiscard]] bool sendAndWait(nl_msg* msg) const;

	// Allocate a fresh station vif (slot beyond the primary).
	[[nodiscard]] bool createStationVif(const Wifi::MacAddress& mac);

	static bool isMonitorMode(const std::string& iface);
	static void handleSignal(int sig);

	struct nl80211_ctx
	{
		nl_sock* genericSock = nullptr;
		nl_sock* rtSock = nullptr;
		int family = -1;
	};
	nl80211_ctx m_nl;

	int m_socket;
	uint16_t m_channel;

	// The primary monitor interface = the sniffer the socket binds to. It also
	// doubles as the first reusable station slot, so a single connection does
	// not burn an extra OMAC.
	std::string m_primaryName;
	uint32_t m_primaryIndex;
	bool m_hardwareAck;
	bool m_primaryOwned;     // we created it (delete on exit) vs adopted via --iface
	bool m_primaryReusable;  // may its MAC be reassigned to a station? (not when adopted)
	bool m_primaryFree;      // not currently serving a station
	bool m_restoreManaged;   // --iface: we switched it managed->monitor, so restore it on exit
	Wifi::MacAddress m_primaryStation{};  // station MAC riding on the primary, if any

	// The managed interface taken from NetworkManager (restored on exit).
	std::string m_managedName;
	uint32_t m_managedIndex;
	uint32_t m_wiphy;

	// Extra station vifs (slots beyond the primary), keyed by their MAC.
	struct VifData
	{
		uint32_t index;
		std::string name;
	};
	std::unordered_map<Wifi::MacAddress, VifData, Wifi::MacAddressHash> m_stations;
	uint32_t m_vifCounter = 1;  // for unique extra-vif names (mmb1, mmb2, ...)

	static std::string s_requestedInterface;
};
