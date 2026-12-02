// DhcpManager: everything DHCP (RFC 2131) for one connection, the whole life
// of our IP address.
//   - gets it: Discover -> Offer -> Request -> Ack
//   - keeps it: renews the lease before it runs out
//   - gives it back on disconnect
//   - handles every DHCP reply that arrives

#pragma once

#include "Protocols/Application/Dhcp.h"
#include "Protocols/Transport/Udp.h"

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <optional>
#include <vector>

class SecureWifiLink;

class DhcpManager
{
public:
	// What the router gave us
	struct Lease
	{
		Network::Ipv4Address stationIp{};
		Network::Ipv4Address subnetMask{};
		Network::Ipv4Address gatewayIp{};
		Network::Ipv4Address dhcpServerIp{}; // needed to renew / release
		Wifi::MacAddress dhcpServerMac{}; // who sent the Ack: renew / release frames go there
		std::vector<Network::Ipv4Address> dnsServers;
		std::chrono::seconds leaseDuration{0};
		std::chrono::seconds renewAfter{0};  // T1, default leaseDuration / 2
		std::chrono::seconds rebindAfter{0}; // T2, default leaseDuration * 7 / 8
		std::chrono::steady_clock::time_point obtainedAt;
	};

	enum class State
	{
		NoAddress,
		WaitingForOffer, // Discover sent
		WaitingForAck,   // Request sent
		HasAddress,
		Renewing,        // T1 passed: asking our DHCP server again
		Rebinding,       // T2 passed: asking any DHCP server
	};

	explicit DhcpManager(SecureWifiLink& wifiLink);

	// Runs Discover..Ack, retrying with backoff. Blocks until we have an address or timeout.
	std::optional<Lease> requestAddress(std::chrono::milliseconds timeout);

	// A UDP datagram to port 68 (from ApConnection). senderMac: the frame's source, the DHCP server
	void handleDhcpReply(const Transport::Udp& udpDatagram, const Wifi::MacAddress& senderMac);

	// Called regularly by the ApConnection worker: renew at T1, rebind at T2,
	// back to NoAddress when the lease expired
	void renewLeaseIfNeeded();

	// Give the address back (on disconnect)
	void releaseAddress();

	[[nodiscard]] State currentState() const;
	[[nodiscard]] std::optional<Lease> currentLease() const;

	// The IP whose MAC goes into the frame: destinationIp itself if it's on our
	// network, otherwise the gateway. nullopt if we have no address.
	[[nodiscard]] std::optional<Network::Ipv4Address> ipToResolveFor(const Network::Ipv4Address& destinationIp) const;

private:
	void sendDiscover() const;
	void sendRequest(const Network::Ipv4Address& requestedIp, const Network::Ipv4Address& dhcpServerIp) const;
	// Wraps a DHCP message in UDP 68 -> 67 and IPv4, and sends it
	void sendDhcpMessage(const Application::Dhcp& message, const Network::Ipv4Address& sourceIp,
		const Network::Ipv4Address& destinationIp, const Wifi::MacAddress& destinationMac) const;
	static uint32_t newTransactionId();
	static Lease leaseFromAck(const Application::Dhcp& ack);

	SecureWifiLink& m_wifiLink;

	mutable std::mutex m_stateMutex;
	std::condition_variable m_replyReceived; // requestAddress() waits here
	State m_state = State::NoAddress;
	uint32_t m_transactionId = 0; // new random value per exchange, replies must carry it
	std::optional<Application::Dhcp> m_receivedOffer;
	std::optional<Lease> m_currentLease;
};
