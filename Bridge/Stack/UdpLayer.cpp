#include "UdpLayer.h"

#include "IpLayer.h"

UdpLayer::UdpLayer(IpLayer& ipLayer) : m_ipLayer(ipLayer)
{
}

void UdpLayer::handleUdpPacket(const Network::Ipv4& ipv4Packet, const Wifi::MacAddress& senderMac)
{
	// TODO:
	//  - Ignore anything that isn't a valid UDP datagram (bad length or checksum).
	//  - Give it to everyone registered for its destination port.
	//  - Nobody registered for that port: drop it.
	//
	// Runs on the receive thread: must not wait for anything.
}

UdpLayer::ReceiverId UdpLayer::registerPortReceiver(const uint16_t destinationPort, UdpReceiver receiver)
{
	std::unique_lock lock(m_receiversMutex);
	const ReceiverId receiverId = m_nextReceiverId++;
	m_portReceivers[destinationPort].push_back({receiverId, std::move(receiver)});
	return receiverId;
}

void UdpLayer::unregisterPortReceiver(const uint16_t destinationPort, const ReceiverId receiverId)
{
	// Exclusive: waits for receivers running right now (they hold the shared lock) to finish
	std::unique_lock lock(m_receiversMutex);
	const auto it = m_portReceivers.find(destinationPort);
	if (it == m_portReceivers.end())
		return;

	std::erase_if(it->second, [receiverId](const auto& entry) { return entry.id == receiverId; });
	if (it->second.empty())
		m_portReceivers.erase(it); // no receivers left for this port
}

bool UdpLayer::sendUdp(const Network::Ipv4Address& destinationIp, const uint16_t sourcePort,
	const uint16_t destinationPort, const std::span<const uint8_t> payload)
{
	const auto stationIp = m_ipLayer.stationIp();
	if (!stationIp)
		return false; // no IP of our own yet

	const Transport::Udp udpDatagram = Transport::Udp::create(sourcePort, destinationPort, payload);
	return m_ipLayer.sendIpv4(udpDatagram.toIpv4(*stationIp, destinationIp));
}
