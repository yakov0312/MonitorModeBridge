#include "FrameDispatcher.h"

#include "SecureWifiLink.h"

size_t ConnectionIdHash::operator()(const ConnectionId& connectionId) const
{
	// Both MACs (6 + 6 bytes) packed into one number
	size_t hash = 0;
	for (const uint8_t byte : connectionId.accessPointMac)
		hash = hash * 31 + byte;
	for (const uint8_t byte : connectionId.stationMac)
		hash = hash * 31 + byte;
	return hash;
}

FrameDispatcher& FrameDispatcher::getInstance()
{
	static FrameDispatcher instance;
	return instance;
}

void FrameDispatcher::registerLink(const ConnectionId& connectionId, SecureWifiLink& wifiLink)
{
	std::lock_guard lock(m_linksMutex);
	m_linkByConnection.insert({connectionId, &wifiLink});
}

void FrameDispatcher::unregisterLink(const ConnectionId& connectionId)
{
	std::lock_guard lock(m_linksMutex);
	m_linkByConnection.erase(connectionId);
}

void FrameDispatcher::dispatchFrame(const Wifi::Frame& frame)
{
	const Wifi::MacAddress& apMac = frame.transmitter();
	if (frame.receiver() == Wifi::BROADCAST)
	{
		std::lock_guard lock(m_linksMutex);
		for (const auto& [connectionId, link] : m_linkByConnection)
		{
			if (connectionId.accessPointMac == frame.transmitter())
				link->handleReceivedFrame(frame);
		}
	}
	else
	{
		const ConnectionId connectionId = {frame.transmitter(), frame.receiver()};
		
		std::lock_guard lock(m_linksMutex);
		const auto it = m_linkByConnection.find(connectionId);
		if (it != m_linkByConnection.end())
			it->second->handleReceivedFrame(frame);
	}

	// This runs on the Radio receive thread, so nothing here may wait or block.
}
