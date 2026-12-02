#pragma once
#include <condition_variable>
#include <cstring>
#include <thread>

#include "Radio/Radio.h"
#include "Wifi/Bss.h"
#include "Wifi/Wpa.h"

// Listens for beacons / probe responses and keeps the list of nearby
// networks, so the .so can suggest them.

struct MacAddressHash
{
	size_t operator()(const Wifi::MacAddress& mac) const
	{
		uint64_t value = 0;
		std::memcpy(&value, mac.data(), mac.size());
		return std::hash<uint64_t>{}(value);
	}
};

struct NetworkEntry
{
	Wifi::Bss bss;                 // everything the AP announced (SSID, security, RSN, rates, tags)
	std::optional<int8_t> signal;  // dBm of the last frame, if the driver reported it
	std::chrono::steady_clock::time_point lastSeen;
};

class NetworkScanner
{
public:
	NetworkScanner();
	~NetworkScanner();
	// Copies, so the caller never holds a reference into the map while the worker updates it
	std::vector<NetworkEntry> networks();
	// Every AP of one network, strongest signal first
	std::vector<NetworkEntry> find(const std::string& ssid) const;

private:
	void update(const Wifi::Frame& frame);
	void removeStale(); // drop APs not seen for a while

	void scanner();

	std::atomic<bool> m_scan;
	std::atomic<bool> m_exit;

	std::mutex m_mutex;
	std::condition_variable m_cv;

	std::thread m_scannerThread;

	Radio& m_radio;

	mutable std::mutex m_networksMutex; // separate from the start/stop mutex
	std::unordered_map<Wifi::MacAddress, NetworkEntry, MacAddressHash> m_networks;
};
