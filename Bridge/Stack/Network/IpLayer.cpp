#include "Stack/Network/IpLayer.h"

#include <format>

#include "Core/Log.h"

#include "Stack/Link/ArpManager.h"
#include "Stack/Link/SecureWifiLink.h"
#include "Protocols/Network/Icmp.h"

#include <utility>

IpLayer::IpLayer(SecureWifiLink& wifiLink, ArpManager& arpManager) : m_wifiLink(wifiLink), m_arpManager(arpManager)
{
	m_packetReceiverId = m_wifiLink.registerPacketReceiver(Link::EtherType::Ipv4,
		[this](Link::EtherType, const Wifi::MacAddress& senderMac, const std::span<const uint8_t> packet)
		{
			handleIpv4Packet(packet, senderMac);
		});
}

IpLayer::~IpLayer()
{
	m_wifiLink.unregisterPacketReceiver(Link::EtherType::Ipv4, m_packetReceiverId);
}

void IpLayer::setConfig(const std::optional<IpConfig>& config)
{
	{
		std::lock_guard lock(m_configMutex);
		m_config = config;
	}

	if (config)
		Log::info("IpLayer", std::format("address {} mask {} gateway {}", Network::toString(config->stationIp),
			Network::toString(config->subnetMask), Network::toString(config->gatewayIp)));
	else
		Log::info("IpLayer", "address removed");
}

std::optional<IpConfig> IpLayer::config() const
{
	std::lock_guard lock(m_configMutex);
	return m_config;
}

std::optional<Network::Ipv4Address> IpLayer::stationIp() const
{
	const auto currentConfig = config();
	if (!currentConfig)
		return std::nullopt;
	return currentConfig->stationIp;
}

void IpLayer::handleIpv4Packet(const std::span<const uint8_t> packet, const Wifi::MacAddress& senderMac)
{
	const auto ipv4 = Network::Ipv4::parse(packet);
	if (!ipv4)
		return; // bad header or checksum

	if (!isForUs(ipv4->destination))
		return; // another device's packet

	if (ipv4->protocol == Network::IpProtocol::Icmp)
		handleIcmp(*ipv4, senderMac);

	// Held during the calls: unregister waits until no receiver is running
	std::shared_lock lock(m_receiversMutex);

	const auto it = m_protocolReceivers.find(ipv4->protocol);
	if (it != m_protocolReceivers.end())
	{
		for (const auto& entry : it->second)
			entry.receiver(*ipv4, senderMac);
	}

	for (const auto& entry : m_ipv4ReceiversAll)
		entry.receiver(*ipv4, senderMac);

	// Runs on the receive thread: must not wait for anything.
}

IpLayer::ReceiverId IpLayer::registerProtocolReceiver(const Network::IpProtocol protocol, Ipv4Receiver receiver)
{
	std::unique_lock lock(m_receiversMutex);
	const ReceiverId receiverId = m_nextReceiverId++;
	m_protocolReceivers[protocol].push_back({receiverId, std::move(receiver)});
	return receiverId;
}

void IpLayer::unregisterProtocolReceiver(const Network::IpProtocol protocol, ReceiverId receiverId)
{
	std::unique_lock lock(m_receiversMutex);
	const auto it = m_protocolReceivers.find(protocol);
	if (it == m_protocolReceivers.end())
		return;

	std::erase_if(it->second, [receiverId](const auto& entry) { return entry.id == receiverId; });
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

bool IpLayer::sendIpv4(Network::Ipv4 ipv4Packet)
{
	const auto destinationMac = findNextHopMac(ipv4Packet.destination);
	if (!destinationMac)
		return false;

	sendIpv4To(std::move(ipv4Packet), *destinationMac);
	return true;
}

bool IpLayer::isForUs(const Network::Ipv4Address& destinationIp) const
{
	const auto currentConfig = config();
	if (!currentConfig)
		return true; // a DHCP server may send its offer to the IP it is offering

	return destinationIp == currentConfig->stationIp || destinationIp == Network::BROADCAST_ADDRESS ||
		destinationIp == Network::subnetBroadcast(currentConfig->stationIp, currentConfig->subnetMask) ||
		Network::isMulticast(destinationIp);
}

void IpLayer::handleIcmp(const Network::Ipv4& ipv4Packet, const Wifi::MacAddress& senderMac)
{
	const auto ourIp = stationIp();
	if (!ourIp || ipv4Packet.destination != *ourIp)
		return; // only pings to our own IP (not broadcast pings)

	const auto icmp = Network::Icmp::parse(ipv4Packet);
	if (!icmp || icmp->type != Network::Icmp::Type::EchoRequest)
		return; // malformed, or not a request: never answer replies or errors

	sendIpv4To(icmp->echoReply().toIpv4(*ourIp, ipv4Packet.source), senderMac);
}

std::optional<Network::Ipv4Address> IpLayer::ipToResolveFor(const Network::Ipv4Address& destinationIp) const
{
	const auto currentConfig = config();
	if (!currentConfig)
		return std::nullopt;

	if (Network::sameSubnet(destinationIp, currentConfig->stationIp, currentConfig->subnetMask))
		return destinationIp;

	if (currentConfig->gatewayIp == Network::ANY_ADDRESS)
		return std::nullopt; // off our network, and nobody to forward it

	return currentConfig->gatewayIp;
}

std::optional<Wifi::MacAddress> IpLayer::findNextHopMac(const Network::Ipv4Address& destinationIp) const
{
	if (destinationIp == Network::BROADCAST_ADDRESS)
		return Wifi::BROADCAST; // works without a config: DHCP Discover / Request

	const auto currentConfig = config();
	if (currentConfig && destinationIp == Network::subnetBroadcast(currentConfig->stationIp, currentConfig->subnetMask))
		return Wifi::BROADCAST;

	const auto ipToResolve = ipToResolveFor(destinationIp);
	if (!ipToResolve)
		return std::nullopt; // no config, or no route

	return m_arpManager.resolveMac(*ipToResolve, NEXT_HOP_TIMEOUT); // nullopt: nobody answered ARP
}

void IpLayer::sendIpv4To(Network::Ipv4 ipv4Packet, const Wifi::MacAddress& destinationMac)
{
	ipv4Packet.identification = m_nextIdentification++;
	m_wifiLink.sendPacket(Link::EtherType::Ipv4, destinationMac, ipv4Packet.build());
}
