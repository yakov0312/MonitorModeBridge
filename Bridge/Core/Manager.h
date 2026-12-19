// Created by yakov on 6/12/25.

#pragma once

#include <memory>
#include <unordered_map>
#include <unordered_set>

#include "Interface/InterfaceHandler.h"
#include "Connection/ApConnection.h"
#include "Connection/Station.h"
#include "Stack/Link/FrameDispatcher.h"

struct Connection
{
	std::shared_ptr<ApConnection> connection;
	std::shared_ptr<Station> station;
	Wifi::MacAddress mac;
};

class Manager
{
public:
	using ConnectionId = uint64_t;

	Manager(Manager const&) = delete;
	Manager& operator=(Manager const&) = delete;

	static Manager& getManager();

	ConnectionId connectToNetwork(const std::string& ssid, const std::string& password);
	void disconnectFromNetwork(ConnectionId connectionId);

	std::shared_ptr<Station> getStation(ConnectionId id);   // lock map once, hand back the handle

private:
	Manager();

	[[nodiscard]] static Wifi::MacAddress createMacAddress();

	InterfaceHandler& m_network;

	ConnectionId m_connectionIdCounter = 0;
	std::unordered_map<ConnectionId, Connection> m_connections;

	std::unordered_set<Wifi::MacAddress, Wifi::MacAddressHash> m_usedMacs;
};
