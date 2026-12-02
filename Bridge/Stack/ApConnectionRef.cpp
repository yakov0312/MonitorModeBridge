#include "ApConnectionRef.h"

#include "FrameDispatcher.h"
#include "Protocols/Network/Icmp.h"
#include "Radio/Radio.h"

ApConnectionRef::ApConnectionRef(Radio& radio, const Wifi::MacAddress& accessPointMac,
	const Wifi::MacAddress& stationMac) :
	m_wifiLink(radio, accessPointMac, stationMac), m_arpManager(m_wifiLink),
	m_dhcpManager(m_wifiLink)
{
	m_wifiLink.setPacketReceiver([this](const Link::EtherType etherType, const Wifi::MacAddress& senderMac,
		const std::span<const uint8_t> packet) { handleReceivedPacket(etherType, senderMac, packet); });
}

ApConnectionRef::~ApConnectionRef()
{
	stop();
}

void ApConnectionRef::start(const SessionKeys& keys)
{
	m_wifiLink.setKeys(keys);

	m_connectionId = {m_wifiLink.accessPointMac(), m_wifiLink.stationMac()};
	FrameDispatcher::getInstance().registerLink(m_connectionId, m_wifiLink);

	{
		std::lock_guard lock(m_lock);
		m_isRunning = true;
	}

	m_workerThread = std::thread(&ApConnectionRef::workerLoop, this);
}

void ApConnectionRef::stop()
{
	m_dhcpManager.releaseAddress();
	FrameDispatcher::getInstance().unregisterLink(m_connectionId);

	{
		std::lock_guard lock(m_lock);
		m_isRunning = false;
	}

	m_wake.notify_all();
	if (m_workerThread.joinable())
		m_workerThread.join();
}

bool ApConnectionRef::waitForIpAddress(const std::chrono::milliseconds timeout)
{
	const auto lease = m_dhcpManager.requestAddress(timeout);
	if (!lease)
		return false;

	m_arpManager.setStationIp(lease->stationIp);

	return true;
}

void ApConnectionRef::sendUdp(const Network::Ipv4Address& destinationIp, const uint16_t sourcePort,
	const uint16_t destinationPort, const std::span<const uint8_t> payload)
{
	auto lease = m_dhcpManager.currentLease();
	if (!lease)
		return;

	auto nextMac = findNextHopMac(destinationIp);
	if (!nextMac)
		return;

	const auto udpPacket = Transport::Udp::create(sourcePort, destinationPort, payload);
	const auto ipv4 = udpPacket.toIpv4(lease->stationIp, destinationIp);

	sendIpv4Packet(ipv4, *nextMac);
}

void ApConnectionRef::workerLoop()
{
	while (true)
	{
		{
			std::unique_lock lock(m_lock);
			if (m_wake.wait_for(lock, std::chrono::minutes(5), [this]() {return !m_isRunning;})) // stop running
				return;

		}

		m_dhcpManager.renewLeaseIfNeeded();
	}
}


void ApConnectionRef::sendIpv4Packet(const Network::Ipv4& ipv4Packet, const Wifi::MacAddress& destinationMac)
{
	m_wifiLink.sendPacket(Link::EtherType::Ipv4, destinationMac, ipv4Packet.build());
}
