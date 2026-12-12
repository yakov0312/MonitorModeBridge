// FrameDispatcher: decides which connection a received data frame belongs to,
// and hands it to that connection's SecureWifiLink. Supports many APs and
// many station MACs at the same time. Never looks inside the frame body.
//
//   unicast frame:   (transmitter = AP, receiver = our station) -> that one link
//   broadcast frame: (transmitter = AP, receiver = ff:ff:..)     -> every link on that AP
//
// Radio's receive thread calls dispatchFrame() for data frames.
// Links register after the 4-way handshake and unregister BEFORE they are
// destroyed (the dispatcher only keeps pointers).

#pragma once

#include "Wifi/Core/Frame.h"

#include <mutex>
#include <shared_mutex>
#include <unordered_map>

class SecureWifiLink;

// One connection: which AP, which of our station MACs
struct ConnectionId
{
	Wifi::MacAddress accessPointMac{};
	Wifi::MacAddress stationMac{};

	bool operator==(const ConnectionId&) const = default;
};

// So ConnectionId can be an unordered_map key
struct ConnectionIdHash
{
	size_t operator()(const ConnectionId& connectionId) const;
};

// One for the whole program, like Radio: every connection registers
// with the same dispatcher.
class FrameDispatcher
{
public:
	using ReceiverId = uint32_t;
	using PacketReceiver = std::function<void(const Wifi::Frame&)>;

	static FrameDispatcher& getInstance();

	FrameDispatcher(const FrameDispatcher&) = delete;
	FrameDispatcher& operator=(const FrameDispatcher&) = delete;

	void registerLink(const ConnectionId& connectionId, SecureWifiLink& wifiLink);
	void unregisterLink(const ConnectionId& connectionId);

	ReceiverId registerDiscoveryReceiver(PacketReceiver receiver);
	void unregisterDiscoveryReceiver(ReceiverId id);

	// A received data frame (not EAPOL): give it to the link(s) it belongs to, ignore it otherwise
	void dispatchFrame(const Wifi::Frame& frame);


private:
	FrameDispatcher() = default;

	struct ReceiverEntry
	{
		ReceiverId id = 0;
		PacketReceiver receiver;
	};

	std::shared_mutex m_linksMutex;
	std::unordered_map<ConnectionId, SecureWifiLink*, ConnectionIdHash> m_linkByConnection;

	std::shared_mutex m_discoveryMutex;
	std::vector<ReceiverEntry> m_discoveryReceivers;
	ReceiverId m_nextReceiverId = 1;
};
