// Created by yakov on 6/12/25.

#pragma once

#include <memory>
#include <unordered_map>

#include "Interface/InterfaceHandler.h"
#include "Connection/ApConnection.h"
#include "Stack/Link/FrameDispatcher.h"

class Manager
{
public:
	Manager(Manager const&) = delete;
	Manager& operator=(Manager const&) = delete;

	static Manager& getManager();

	void connectToNetwork(const std::string& ssid, const std::string& password);

private:
	Manager();

	[[nodiscard]] static Wifi::MacAddress createMacAddress();

	InterfaceHandler& m_network;

	std::unordered_map<Wifi::MacAddress, std::unique_ptr<ApConnection>, Wifi::MacAddressHash> m_connections;
};
