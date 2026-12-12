#include "Stack/Link/FrameDispatcher.h"

#include <format>

#include "Core/Log.h"
#include "Stack/Link/SecureWifiLink.h"

namespace
{
	constexpr std::string_view LOG_COMPONENT = "Dispatcher";
}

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
	{
		std::lock_guard lock(m_linksMutex);
		m_linkByConnection.insert({connectionId, &wifiLink});
	}

	Log::info(LOG_COMPONENT, std::format("routing frames AP {} -> {} to its link", Wifi::macToString(connectionId.accessPointMac),
		Wifi::macToString(connectionId.stationMac)));
}

void FrameDispatcher::unregisterLink(const ConnectionId& connectionId)
{
	{
		std::lock_guard lock(m_linksMutex);
		m_linkByConnection.erase(connectionId);
	}

	Log::info(LOG_COMPONENT, std::format("stopped routing frames AP {} -> {}", Wifi::macToString(connectionId.accessPointMac),
		Wifi::macToString(connectionId.stationMac)));
}

FrameDispatcher::ReceiverId FrameDispatcher::registerDiscoveryReceiver(std::function<void(const Wifi::Frame&)> receiver)
{
	std::unique_lock lock(m_discoveryMutex);
	const ReceiverId receiverId = m_nextReceiverId++;
	m_discoveryReceivers.push_back({receiverId, std::move(receiver)});
	return receiverId;
}

void FrameDispatcher::unregisterDiscoveryReceiver(ReceiverId id)
{
	std::unique_lock lock(m_discoveryMutex);
	std::erase_if(m_discoveryReceivers, [id](const ReceiverEntry& entry) { return entry.id == id; });
}

void FrameDispatcher::dispatchFrame(const Wifi::Frame& frame)
{
	if (frame.is(Wifi::ManagementSubtype::Beacon) || frame.is(Wifi::ManagementSubtype::ProbeResp))
	{
		std::shared_lock lock(m_discoveryMutex);
		for (const auto& entry : m_discoveryReceivers)
			entry.receiver(frame);
	}
	else if (frame.receiver() == Wifi::BROADCAST)
	{
		std::shared_lock lock(m_linksMutex);
		for (const auto& [connectionId, link] : m_linkByConnection)
		{
			if (connectionId.accessPointMac == frame.transmitter())
				link->handleReceivedFrame(frame);
		}
	}
	else
	{
		const ConnectionId connectionId = {frame.transmitter(), frame.receiver()};
		
		std::shared_lock lock(m_linksMutex);
		const auto it = m_linkByConnection.find(connectionId);
		if (it != m_linkByConnection.end())
			it->second->handleReceivedFrame(frame);
	}

	// This runs on the Radio receive thread, so nothing here may wait or block.
}
