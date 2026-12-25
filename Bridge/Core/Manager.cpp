// Created by yakov on 6/12/25.

#include "Manager.h"

#include <random>

Manager& Manager::getManager()
{
	static Manager instance;
	return instance;
}

Manager::ConnectionId Manager::connectToNetwork(const std::string& ssid, const std::string& password)
{
	Wifi::MacAddress mac = createMacAddress();
	while (m_usedMacs.contains(mac))
		mac = createMacAddress();

	// Make the MAC reachable on the radio (hardware ACK). Fails when the card
	// has no free station slot left, so there is no point building a connection.
	if (!m_network.addStation(mac))
		return INVALID_CONNECTION;

	auto apConnection = std::make_shared<ApConnection>(mac, ssid, password);
	const auto station = std::make_shared<Station>(apConnection);

	Connection connection{apConnection, station, mac};
	ConnectionId connectionId = m_connectionIdCounter++;
	m_connections.insert({connectionId, connection});
	m_usedMacs.insert(mac);

	return connectionId;
}

void Manager::disconnectFromNetwork(const ConnectionId connectionId)
{
	const auto it = m_connections.find(connectionId);
	if (it == m_connections.end())
		return;

	const Wifi::MacAddress mac = it->second.mac;

	m_network.removeStation(mac);
	m_connections.erase(it);
	m_usedMacs.erase(mac);
}

std::shared_ptr<Station> Manager::getStation(const ConnectionId id)
{
	const auto it = m_connections.find(id);
	if (it == m_connections.end())
		return nullptr;
	
	return it->second.station;
}

Manager::Manager() : m_network(WifiDevice::getInstance())
{
	Radio::getInstance().runIfNot();
}

Wifi::MacAddress Manager::createMacAddress()
{
	std::random_device randomDevice;                         // real randomness from the OS
	std::uniform_int_distribution<int> anyByte(0, 255);

	Wifi::MacAddress mac{};
	for (uint8_t& byte : mac)
		byte = static_cast<uint8_t>(anyByte(randomDevice));

	mac[0] &= 0xFE;   // bit 0 = 0: unicast (a station can't be a multicast address)
	mac[0] |= 0x02;   // bit 1 = 1: locally administered (made up, can't clash with a factory MAC)
	return mac;

}
