// UdpLayer: layer 4 (UDP) of one connection.
//
//   receiving: IpLayer hands it every UDP packet for us -> checks length and checksum -> by destination
//              port to the registered receivers (e.g. 68 -> DhcpManager)
//   sending:   wraps the data in a UDP datagram and gives it to IpLayer
//
// The applications are whoever registers for a port. ApConnection does the wiring.

#pragma once

#include "Protocols/Network/Ipv4.h"
#include "Protocols/Transport/Udp.h"
#include "Stack/Network/IpLayer.h"
#include "Wifi/Core/Common.h"

#include <functional>
#include <shared_mutex>
#include <span>
#include <unordered_map>
#include <vector>

class UdpLayer
{
public:
	// A UDP datagram, the IPv4 packet it came in (source / destination IP) and the MAC that sent it
	using UdpReceiver = std::function<void(const Transport::Udp& udpDatagram, const Network::Ipv4& ipv4Packet,
		const Wifi::MacAddress& senderMac)>;
	// Returned when registering, needed to unregister
	using ReceiverId = uint32_t;

	explicit UdpLayer(IpLayer& ipLayer);
	// Registers a UDP receiver on IpLayer in the ctor, removes it in the dtor
	~UdpLayer();

	// Receiving: every IPv4 packet carrying UDP (register this with IpLayer for IpProtocol::Udp).
	// Runs on the receive thread: never waits.
	void handleUdpPacket(const Network::Ipv4& ipv4Packet, const Wifi::MacAddress& senderMac);

	// Datagrams to this destination port (e.g. 68 -> DhcpManager).
	// Thread safe. Once unregister returns, that receiver is not running and is never called again.
	// A receiver must not register or unregister from inside its own call (deadlock).
	ReceiverId registerPortReceiver(uint16_t destinationPort, UdpReceiver receiver);
	void unregisterPortReceiver(uint16_t destinationPort, ReceiverId receiverId);

	// Sending. May wait for ARP (through IpLayer): never call it on the receive thread.
	// Without an IP: sent from 0.0.0.0, and only to 255.255.255.255.
	// false: no IP (for anything but a broadcast), or the next hop's MAC is unknown.
	bool sendUdp(const Network::Ipv4Address& destinationIp, uint16_t sourcePort, uint16_t destinationPort,
		std::span<const uint8_t> payload) const;

private:
	struct ReceiverEntry
	{
		ReceiverId id = 0;
		UdpReceiver receiver;
	};

	IpLayer& m_ipLayer;
	IpLayer::ReceiverId m_protocolReceiverId = 0; // our UDP receiver on IpLayer

	// shared: delivering (receive thread), exclusive: register / unregister
	std::shared_mutex m_receiversMutex;
	std::unordered_map<uint16_t, std::vector<ReceiverEntry>> m_portReceivers; // key: destination port
	ReceiverId m_nextReceiverId = 1;
};
