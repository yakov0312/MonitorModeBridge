// DhcpManager: everything DHCP (RFC 2131) for one connection, the whole life
// of our IP address.
//   - gets it: Discover -> Offer -> Request -> Ack
//   - keeps it: renews the lease before it runs out
//   - gives it back on disconnect
//   - handles every DHCP reply that arrives

#pragma once

#include "Protocols/Application/Dhcp.h"
#include "Protocols/Transport/Udp.h"
#include "Stack/Transport/UdpLayer.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <optional>
#include <vector>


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

	// Called every time our address changes: a new or renewed lease (Ack), or nullopt when it's lost
	// (Nak, expired, released). Runs without DhcpManager's lock, sometimes on the receive thread: must not wait.
	using LeaseChangedCallback = std::function<void(const std::optional<Lease>& lease)>;

	// stationMac: the MAC we ask an address for (the DHCP "client hardware address")
	DhcpManager(UdpLayer& udpLayer, const Wifi::MacAddress& stationMac);
	// Registers a receiver for the DHCP client port on UdpLayer in the ctor, removes it in the dtor
	~DhcpManager();

	// Set once, before anything is received or requested (not thread safe)
	void setLeaseChangedCallback(LeaseChangedCallback leaseChangedCallback);

	// Runs Discover..Ack, retrying with backoff. Blocks until we have an address or timeout.
	std::optional<Lease> requestAddress(std::chrono::milliseconds timeout);

	// A UDP datagram to port 68 (register this with UdpLayer for Dhcp::CLIENT_PORT)
	void handleDhcpReply(const Transport::Udp& udpDatagram);

	// Called regularly by the ApConnection worker: renew at T1, rebind at T2,
	// back to NoAddress when the lease expired
	void renewLeaseIfNeeded();

	// Give the address back (on disconnect)
	void releaseAddress();

	[[nodiscard]] State currentState() const;
	[[nodiscard]] std::optional<Lease> currentLease() const;

	void setListenOnly(bool listenOnly);

private:
	void sendDiscover() const;
	void sendRequest(const Network::Ipv4Address& requestedIp, const Network::Ipv4Address& dhcpServerIp) const;
	// Sends a DHCP message from port 68 to the server port 67
	void sendDhcpMessage(const Application::Dhcp& message, const Network::Ipv4Address& destinationIp) const;
	// Tells the callback, if there is one
	void reportLeaseChanged(const std::optional<Lease>& lease) const;
	static uint32_t newTransactionId();
	static Lease leaseFromAck(const Application::Dhcp& ack);

	UdpLayer& m_udpLayer;
	UdpLayer::ReceiverId m_portReceiverId = 0; // our receiver for the DHCP client port on UdpLayer
	const Wifi::MacAddress m_stationMac;
	LeaseChangedCallback m_leaseChangedCallback;

	mutable std::mutex m_stateMutex;
	std::condition_variable m_replyReceived; // requestAddress() waits here
	State m_state = State::NoAddress;
	uint32_t m_transactionId = 0; // new random value per exchange, replies must carry it
	std::optional<Application::Dhcp> m_receivedOffer;
	std::optional<Lease> m_currentLease;

	std::atomic<bool> m_listenOnly = false;
};
