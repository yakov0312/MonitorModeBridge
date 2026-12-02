// ApConnectionRef: everything for ONE connection after the 4-way handshake.
// Owns the SecureWifiLink, the ArpManager (ARP) and the
// DhcpManager (DHCP), and does the IP layer itself: picks the next
// hop, sends IPv4, answers pings, gives UDP to the rest of the program.
//
//   ApConnectionRef session(Radio::getInstance(), accessPointMac, stationMac);
//   session.start(keys);                     // after the handshake
//   if (session.waitForIpAddress(10s)) ...   // DHCP done
//
// Radio must deliver broadcast data frames too (DHCP offers and ARP
// requests are usually broadcast), not only frames addressed to us.

#pragma once

#include "DhcpManager.h"
#include "ArpManager.h"
#include "SecureWifiLink.h"

#include "Protocols/Network/Ipv4.h"

#include <atomic>
#include <thread>

#include "FrameDispatcher.h"

class ApConnectionRef
{
public:
	ApConnectionRef(Radio& radio, const Wifi::MacAddress& accessPointMac,
		const Wifi::MacAddress& stationMac);
	~ApConnectionRef(); // stop()

	ApConnectionRef(const ApConnectionRef&) = delete;
	ApConnectionRef& operator=(const ApConnectionRef&) = delete;

	// Installs the keys, starts the worker
	void start(const SessionKeys &keys);
	// Releases the address, stops the worker
	void stop();

	// Blocks until DHCP got an address (or timeout)
	bool waitForIpAddress(std::chrono::milliseconds timeout);
	[[nodiscard]] std::optional<DhcpManager::Lease> currentLease() const
	{
		return m_dhcpManager.currentLease();
	}

	// UDP to any IP: local ones directly, others through the gateway
	void sendUdp(const Network::Ipv4Address& destinationIp, uint16_t sourcePort, uint16_t destinationPort,
		std::span<const uint8_t> payload);

private:
	// Worker thread: frames from Radio -> m_wifiLink.handleReceivedFrame(),
	// and m_dhcpManager.renewLeaseIfNeeded()
	void workerLoop();

	// SecureWifiLink packet receiver: by EtherType to ARP / IPv4
	void handleReceivedPacket(Link::EtherType etherType, const Wifi::MacAddress &senderMac, std::span<const uint8_t> packet);
	// IPv4: UDP 68 -> DHCP, ICMP echo request to us -> reply
	void handleIpv4Packet(const Network::Ipv4& ipv4Packet, const Wifi::MacAddress& senderMac);

	// MAC to put in the frame for a destination IP (the gateway's for off-subnet IPs)
	std::optional<Wifi::MacAddress> findNextHopMac(const Network::Ipv4Address& destinationIp);
	void sendIpv4Packet(const Network::Ipv4& ipv4Packet, const Wifi::MacAddress& destinationMac);

	SecureWifiLink m_wifiLink;
	ArpManager m_arpManager;         // ARP
	DhcpManager m_dhcpManager; // DHCP
	ConnectionId m_connectionId;

	std::mutex m_lock;
	bool m_isRunning{false};
	std::condition_variable m_wake;
	std::atomic<uint16_t> m_nextIpIdentification{0}; // IPv4 header id field
	std::thread m_workerThread; // last: it uses everything above
};
