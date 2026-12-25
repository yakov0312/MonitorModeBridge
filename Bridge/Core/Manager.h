// Created by yakov on 6/12/25.

#pragma once

#include <memory>
#include <unordered_map>
#include <unordered_set>

#include "Interface/WifiDevice.h"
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

	// Returned by connectToNetwork when the radio has no free station slot.
	static constexpr ConnectionId INVALID_CONNECTION = 0;

	Manager(Manager const&) = delete;
	Manager& operator=(Manager const&) = delete;

	static Manager& getManager();

	ConnectionId connectToNetwork(const std::string& ssid, const std::string& password);
	void disconnectFromNetwork(ConnectionId connectionId);

	std::shared_ptr<Station> getStation(ConnectionId id);   // lock map once, hand back the handle

private:
	Manager();

	[[nodiscard]] static Wifi::MacAddress createMacAddress();

	WifiDevice& m_network;

	ConnectionId m_connectionIdCounter = 1;   // 0 is reserved for INVALID_CONNECTION
	std::unordered_map<ConnectionId, Connection> m_connections;

	std::unordered_set<Wifi::MacAddress, Wifi::MacAddressHash> m_usedMacs;
};
