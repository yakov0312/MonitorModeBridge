#include "Stack/Link/ArpManager.h"

#include "Stack/Link/SecureWifiLink.h"

ArpManager::ArpManager(SecureWifiLink& wifiLink) : m_wifiLink(wifiLink)
{
	m_packetReceiverId = m_wifiLink.registerPacketReceiver(Link::EtherType::Arp,
		[this](Link::EtherType, const Wifi::MacAddress&, const std::span<const uint8_t> packet)
		{
			handleArpPacket(packet);
		});
}

ArpManager::~ArpManager()
{
	m_wifiLink.unregisterPacketReceiver(Link::EtherType::Arp, m_packetReceiverId);
}

void ArpManager::setStationIp(const Network::Ipv4Address& stationIp)
{
	std::lock_guard lock{m_cacheMutex};
	m_stationIp = stationIp;
}

void ArpManager::handleArpPacket(const std::span<const uint8_t> arpPacket)
{
	const auto arp = Link::Arp::parse(arpPacket);
	if (!arp) // ignore
		return;

	std::unique_lock<std::mutex> lock{m_cacheMutex};
	if (arp->senderIp != Network::ANY_ADDRESS)
		m_macByIp[Network::toUint32(arp->senderIp)] = {arp->senderMac, std::chrono::steady_clock::now()};
	lock.unlock();

	m_macLearned.notify_all();

	lock.lock();
	if (!m_listenOnly && arp->isRequest() && m_stationIp != Network::ANY_ADDRESS && arp->targetIp == m_stationIp)
	{
		const auto reply = arp->reply(m_wifiLink.stationMac());

		m_wifiLink.sendPacket(Link::EtherType::Arp, arp->senderMac, reply.build());
	}
}

std::optional<Wifi::MacAddress> ArpManager::findCachedMac(const Network::Ipv4Address& ip) const
{
	std::lock_guard lock{m_cacheMutex};

	const auto it = m_macByIp.find(Network::toUint32(ip));

	if (it == m_macByIp.end() || std::chrono::steady_clock::now() - it->second.lastUpdated > CACHE_ENTRY_LIFETIME)
		return std::nullopt;

	return it->second.mac;
}

std::optional<Wifi::MacAddress> ArpManager::resolveMac(const Network::Ipv4Address& ip, const std::chrono::milliseconds timeout)
{
	const auto deadline = std::chrono::steady_clock::now() + timeout;

	auto mac = findCachedMac(ip);
	if (mac)
		return mac;

	if (m_listenOnly) // Not allowed to send arp packets.
		return std::nullopt;

	Link::Arp request;

	{
		std::lock_guard lock{m_cacheMutex};
		request = Link::Arp::request(m_wifiLink.stationMac(), m_stationIp, ip);
	}

	auto predicate = [this, ip]()
	{
		const auto it = m_macByIp.find(Network::toUint32(ip));
		if (it == m_macByIp.end() || std::chrono::steady_clock::now() - it->second.lastUpdated > CACHE_ENTRY_LIFETIME)
			return false;

		return true;
	};

	for (uint32_t attempt = 0; attempt < MAX_REQUEST_ATTEMPTS; attempt++)
	{
		m_wifiLink.sendPacket(Link::EtherType::Arp, Wifi::BROADCAST, request.build());

		bool res = false;
		{
			std::unique_lock<std::mutex> lock{m_cacheMutex};
			res = m_macLearned.wait_until(lock, std::min(deadline, std::chrono::steady_clock::now() + REQUEST_RETRY_INTERVAL), predicate);
		}

		if (std::chrono::steady_clock::now() >= deadline) // deadline
			return std::nullopt;

		if (!res) // retry
			continue;

		mac = findCachedMac(ip);
		if (mac)
			return mac;
	}

	return std::nullopt;
}

void ArpManager::announceStationIp() const
{
	if (m_listenOnly) // Not allowed to send packets
		return;

	Link::Arp announce;

	{
		std::lock_guard lock(m_cacheMutex);
		announce = Link::Arp::announce(m_wifiLink.stationMac(), m_stationIp);
	}

	m_wifiLink.sendPacket(Link::EtherType::Arp, Wifi::BROADCAST, announce.build());
}

void ArpManager::setListenOnly(const bool listenOnly)
{
	m_listenOnly = listenOnly;
}
