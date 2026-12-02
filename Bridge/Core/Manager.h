// Created by yakov on 6/12/25.

#pragma once

#include <memory>
#include <unordered_map>

#include "Interface/InterfaceHandler.h"
#include "Connection/ApConnection.h"
#include "Stack/FrameDispatcher.h"

class Manager
{
public:
	static Manager& getManager();

	void connectToNetwork(const std::string& ssid, const std::string& password);

private:
	Manager();
	Manager(Manager const&) = delete;
	Manager& operator=(Manager const&) = delete;

	Wifi::MacAddress createMacAddress() const;

	InterfaceHandler& m_network;

	std::unordered_map<ConnectionId, std::unique_ptr<ApConnection>, ConnectionIdHash> m_connections;
};
