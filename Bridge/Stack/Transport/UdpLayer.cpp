#include "Stack/Transport/UdpLayer.h"

#include <mutex>

#include "Stack/Network/IpLayer.h"

UdpLayer::UdpLayer(IpLayer& ipLayer) : m_ipLayer(ipLayer)
{
	m_protocolReceiverId = m_ipLayer.registerProtocolReceiver(Network::IpProtocol::Udp,
		[this](const Network::Ipv4& ipv4Packet, const Wifi::MacAddress& senderMac)
		{
			handleUdpPacket(ipv4Packet, senderMac);
		});
}

UdpLayer::~UdpLayer()
{
	m_ipLayer.unregisterProtocolReceiver(Network::IpProtocol::Udp, m_protocolReceiverId);
}

void UdpLayer::handleUdpPacket(const Network::Ipv4& ipv4Packet, const Wifi::MacAddress& senderMac)
{
	const auto udp = Transport::Udp::parse(ipv4Packet);
	if (!udp)
		return; // Bad packet

	std::shared_lock lock(m_receiversMutex);
	const auto it = m_portReceivers.find(udp->destinationPort);
	if (it == m_portReceivers.end())
		return;

	const std::vector<ReceiverEntry>& receivers = it->second;

	for (const auto& recv : receivers)
		recv.receiver(*udp, ipv4Packet, senderMac);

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
	const uint16_t destinationPort, const std::span<const uint8_t> payload) const
{
	// No IP yet: from 0.0.0.0 (only broadcasts get out then, e.g. DHCP Discover)
	const Network::Ipv4Address sourceIp = m_ipLayer.stationIp().value_or(Network::ANY_ADDRESS);

	const Transport::Udp udpDatagram = Transport::Udp::create(sourcePort, destinationPort, payload);
	return m_ipLayer.sendIpv4(udpDatagram.toIpv4(sourceIp, destinationIp));
}
