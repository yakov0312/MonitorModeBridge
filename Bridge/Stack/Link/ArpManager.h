// ArpManager: everything ARP for one connection.
//   - keeps a table of IP -> MAC for devices on our network
//   - asks "who has 192.168.1.1?" when a MAC is missing, and waits for the answer
//   - answers when someone asks for OUR IP
//   - announces our IP after DHCP
//
// Every frame goes through the AP anyway, but the destination MAC (addr3)
// still has to be right, so the gateway's MAC is needed to send anything
// off the local network.

#pragma once

#include "Protocols/Link/Arp.h"
#include "Stack/Link/SecureWifiLink.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <optional>
#include <unordered_map>


class ArpManager
{
public:
	explicit ArpManager(SecureWifiLink& wifiLink);
	// Registers an ARP receiver on the link in the ctor, removes it in the dtor
	~ArpManager();

	// Our IP (after DHCP): from now on we answer ARP requests for it. 0.0.0.0: no address, answer nothing.
	void setStationIp(const Network::Ipv4Address& stationIp);

	// An incoming ARP packet: remember sender IP -> MAC, answer requests for our IP
	void handleArpPacket(std::span<const uint8_t> arpPacket);

	// MAC from the cache, if known and not expired. Never sends anything.
	[[nodiscard]] std::optional<Wifi::MacAddress> findCachedMac(const Network::Ipv4Address& ip) const;
	// findCachedMac(), or send an ARP request and wait for the reply
	std::optional<Wifi::MacAddress> resolveMac(const Network::Ipv4Address& ip, std::chrono::milliseconds timeout);

	// Gratuitous ARP: tell everyone "our IP is at our MAC" (after DHCP)
	void announceStationIp() const;

	void setListenOnly(bool listenOnly);

private:
	struct CachedMac
	{
		Wifi::MacAddress mac{};
		std::chrono::steady_clock::time_point lastUpdated;
	};

	static constexpr std::chrono::seconds CACHE_ENTRY_LIFETIME{30};        // older entries are asked for again
	static constexpr std::chrono::milliseconds REQUEST_RETRY_INTERVAL{500}; // wait this long for a reply before asking again
	static constexpr uint32_t MAX_REQUEST_ATTEMPTS = 3;                    // requests sent by resolveMac() before giving up

	SecureWifiLink& m_wifiLink;
	SecureWifiLink::ReceiverId m_packetReceiverId = 0; // our ARP receiver on the link
	Network::Ipv4Address m_stationIp{};

	mutable std::mutex m_cacheMutex;
	std::condition_variable m_macLearned; // resolveMac() waits here for replies
	std::unordered_map<uint32_t, CachedMac> m_macByIp; // key: Network::toUint32(ip)

	std::atomic<bool> m_listenOnly = false;
};
