// IpLayer: layer 3 (IPv4) of one connection.
//
//   receiving: the link hands it every IPv4 packet -> checks it is for us -> by protocol to the
//              registered receivers (e.g. UDP -> UdpLayer). Answers pings itself.
//   sending:   picks the MAC to send to (the device itself on our network, the gateway otherwise)
//              and hands the IPv4 packet to the link.
//
// Doesn't know who listens: receivers register here, the same way IpLayer itself registers with the
// link for EtherType IPv4. ApConnection does the wiring.

#pragma once

#include "Protocols/Network/Ipv4.h"
#include "Protocols/Transport/Udp.h"
#include "Wifi/Common.h"

#include <atomic>
#include <chrono>
#include <functional>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <span>
#include <unordered_map>
#include <vector>

class SecureWifiLink;
class ArpManager;
class DhcpManager;

class IpLayer
{
public:
	// An IPv4 packet and the MAC that sent it
	using Ipv4Receiver = std::function<void(const Network::Ipv4& ipv4Packet, const Wifi::MacAddress& senderMac)>;
	// Returned when registering, needed to unregister
	using ReceiverId = uint32_t;

	IpLayer(SecureWifiLink& wifiLink, ArpManager& arpManager, DhcpManager& dhcpManager);

	// Receiving: every IPv4 packet the link received (register this with the link for EtherType IPv4).
	// Runs on the receive thread: never waits.
	void handleIpv4Packet(std::span<const uint8_t> packet, const Wifi::MacAddress& senderMac);

	// Packets carrying this protocol (e.g. Udp -> UdpLayer).
	// Thread safe. Once unregister returns, that receiver is not running and is never called again.
	// A receiver must not register or unregister from inside its own call (deadlock).
	ReceiverId registerProtocolReceiver(Network::IpProtocol protocol, Ipv4Receiver receiver);
	void unregisterProtocolReceiver(Network::IpProtocol protocol, ReceiverId receiverId);

	// Every IPv4 packet for us, whatever is inside (e.g. a TUN device)
	ReceiverId registerIpv4ReceiverAll(Ipv4Receiver receiver);
	void unregisterIpv4ReceiverAll(ReceiverId receiverId);

	// Sending. May wait for ARP (up to NEXT_HOP_TIMEOUT): never call it on the receive thread.
	// Gives the packet the next IPv4 identification. false: no IP yet, or the next hop's MAC is unknown.
	bool sendIpv4(Network::Ipv4 ipv4Packet);

	// Our IP (the source of everything we send), nullopt before DHCP finished
	[[nodiscard]] std::optional<Network::Ipv4Address> stationIp() const;

private:
	static constexpr std::chrono::milliseconds NEXT_HOP_TIMEOUT{1000};

	struct ReceiverEntry
	{
		ReceiverId id = 0;
		Ipv4Receiver receiver;
	};

	// Addressed to us: our IP, a broadcast or multicast. Before DHCP finished: everything
	// (a server may send the offer to the IP it is offering).
	[[nodiscard]] bool isForUs(const Network::Ipv4Address& destinationIp) const;
	// Ping to our IP: answer it straight back to senderMac (no ARP, so it doesn't wait)
	void handleIcmp(const Network::Ipv4& ipv4Packet, const Wifi::MacAddress& senderMac);
	// MAC to put in the frame for destinationIp
	std::optional<Wifi::MacAddress> findNextHopMac(const Network::Ipv4Address& destinationIp);
	void sendIpv4To(const Network::Ipv4& ipv4Packet, const Wifi::MacAddress& destinationMac);

	SecureWifiLink& m_wifiLink;
	ArpManager& m_arpManager;
	DhcpManager& m_dhcpManager;

	std::atomic<uint16_t> m_nextIdentification{0}; // IPv4 header id of the next packet we send

	// shared: delivering (receive thread), exclusive: register / unregister
	std::shared_mutex m_receiversMutex;
	std::unordered_map<Network::IpProtocol, std::vector<ReceiverEntry>> m_protocolReceivers;
	std::vector<ReceiverEntry> m_ipv4ReceiversAll;
	ReceiverId m_nextReceiverId = 1;
};
