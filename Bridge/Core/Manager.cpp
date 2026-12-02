// Created by yakov on 6/12/25.

#include "Manager.h"

#include <random>

#include "../Constants/WifiDefenitions.h"

Manager& Manager::getManager()
{
	static Manager instance;
	return instance;
}

void Manager::connectToNetwork(const std::string& ssid, const std::string& password)
{
	Wifi::MacAddress mac = createMacAddress();
	m_connections.insert(std::make_unique<ApConnection>(mac, ssid, password));
}

Manager::Manager() : m_network(InterfaceHandler::getInstance())
{
}

Wifi::MacAddress Manager::createMacAddress() const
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

void Manager::connectToNetwork(const BasicNetworkInfo& networkInfo)
{
	this->m_joiner.connect(networkInfo);
}
