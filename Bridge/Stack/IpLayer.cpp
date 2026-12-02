#include "IpLayer.h"

#include "ArpManager.h"
#include "DhcpManager.h"
#include "SecureWifiLink.h"
#include "Protocols/Network/Icmp.h"

IpLayer::IpLayer(SecureWifiLink& wifiLink, ArpManager& arpManager, DhcpManager& dhcpManager) :
	m_wifiLink(wifiLink), m_arpManager(arpManager), m_dhcpManager(dhcpManager)
{
}

void IpLayer::handleIpv4Packet(const std::span<const uint8_t> packet, const Wifi::MacAddress& senderMac)
{
	const auto ipv4 = Network::Ipv4::parse(packet);
	if (!ipv4)
		return;

	if (ipv4->protocol == Network::IpProtocol::Udp)
	{
		const auto udp = Transport::Udp::parse(*ipv4);
		if (!udp)
			return; // malformed packet
		if (udp->destinationPort == Application::Dhcp::CLIENT_PORT)
			m_dhcpManager.handleDhcpReply(*udp, senderMac);

		// todo forward to tun or make sockets
	}
	else if (ipv4->protocol == Network::IpProtocol::Icmp)
	{
		handleIcmp(*ipv4, senderMac);
	}
	// Runs on the receive thread: must not wait for anything.
}

IpLayer::ReceiverId IpLayer::registerUdpReceiver(const uint16_t destinationPort, UdpReceiver receiver)
{
	std::unique_lock lock(m_receiversMutex);
	const ReceiverId receiverId = m_nextReceiverId++;
	m_udpReceivers[destinationPort].push_back({receiverId, std::move(receiver)});
	return receiverId;
}

void IpLayer::unregisterUdpReceiver(const uint16_t destinationPort, const ReceiverId receiverId)
{
	// Exclusive: waits for receivers running right now (they hold the shared lock) to finish
	std::unique_lock lock(m_receiversMutex);
	const auto it = m_udpReceivers.find(destinationPort);
	if (it == m_udpReceivers.end())
		return;

	std::erase_if(it->second, [receiverId](const auto& entry) { return entry.id == receiverId; });
	if (it->second.empty())
		m_udpReceivers.erase(it); // no receivers left for this port
}

IpLayer::ReceiverId IpLayer::registerIpv4ReceiverAll(Ipv4Receiver receiver)
{
	std::unique_lock lock(m_receiversMutex);
	const ReceiverId receiverId = m_nextReceiverId++;
	m_ipv4ReceiversAll.push_back({receiverId, std::move(receiver)});
	return receiverId;
}

void IpLayer::unregisterIpv4ReceiverAll(const ReceiverId receiverId)
{
	std::unique_lock lock(m_receiversMutex);
	std::erase_if(m_ipv4ReceiversAll, [receiverId](const auto& entry) { return entry.id == receiverId; });
}

bool IpLayer::sendUdp(const Network::Ipv4Address& destinationIp, const uint16_t sourcePort,
	const uint16_t destinationPort, const std::span<const uint8_t> payload)
{
	const auto lease = m_dhcpManager.currentLease();
	if (!lease)
		return false;   // no IP of our own yet: check BEFORE using ->stationIp

	const Transport::Udp udpDatagram = Transport::Udp::create(sourcePort, destinationPort, payload);

	const Network::Ipv4 ipv4Packet = udpDatagram.toIpv4(lease->stationIp, destinationIp, m_nextIdentification++);

	// 3. your sendIpv4 finds the MAC and sends it
	return sendIpv4(ipv4Packet);

}

bool IpLayer::sendIpv4(const Network::Ipv4& ipv4Packet)
{
	const auto destMac = findNextHopMac(ipv4Packet.destination);
	if (!destMac)
		return false;

	m_wifiLink.sendPacket(Link::EtherType::Ipv4, *destMac, ipv4Packet.build());

	return true;
}

bool IpLayer::isForUs(const Network::Ipv4Address& destinationIp) const
{
	const auto lease = m_dhcpManager.currentLease();
	if (!lease)
		return true;  // a DHCP server may send its offer to the IP it is offering.

	const bool isMulticast = destinationIp[0] >= 224 && destinationIp[0] <= 239;

	if (lease->stationIp == destinationIp || lease->stationIp == Network::BROADCAST_ADDRESS || isMulticast)
		return true;

	return false;
}

void IpLayer::handleIcmp(const Network::Ipv4& ipv4Packet, const Wifi::MacAddress& senderMac)
{
	const auto icmp = Network::Icmp::parse(ipv4Packet);
	if (!icmp)
		return; // malformed packet

	if (icmp->type != Network::Icmp::Type::EchoRequest || ipv4Packet.destination != m_dhcpManager.currentLease()->stationIp) // only answer requests
		return;

	const Network::Icmp reply = icmp->echoReply();
	const Network::Ipv4 ipv4Reply =  reply.toIpv4(ipv4Packet.destination, ipv4Packet.source);

	sendIpv4To(ipv4Reply, senderMac);
}

std::optional<Wifi::MacAddress> IpLayer::findNextHopMac(const Network::Ipv4Address& destinationIp)
{
	if (destinationIp == Network::BROADCAST_ADDRESS)
		return Wifi::BROADCAST;

	const auto ipToResolve = m_dhcpManager.ipToResolveFor(destinationIp);
	if (!ipToResolve)
		return std::nullopt; // gateway is most likely down

	const auto mac = m_arpManager.resolveMac(*ipToResolve, std::chrono::milliseconds(1000)); // put a valid timeout
	if (!mac) // mac cant be resolved drop the packet
		return std::nullopt;

	return *mac;
}

void IpLayer::sendIpv4To(const Network::Ipv4& ipv4Packet, const Wifi::MacAddress& destinationMac)
{
	m_wifiLink.sendPacket(Link::EtherType::Ipv4, destinationMac, ipv4Packet.build());
}
