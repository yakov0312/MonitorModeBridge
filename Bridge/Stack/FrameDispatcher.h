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

#include "Wifi/Frame.h"

#include <mutex>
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
	static FrameDispatcher& getInstance();

	FrameDispatcher(const FrameDispatcher&) = delete;
	FrameDispatcher& operator=(const FrameDispatcher&) = delete;

	void registerLink(const ConnectionId& connectionId, SecureWifiLink& wifiLink);
	void unregisterLink(const ConnectionId& connectionId);

	// A received data frame (not EAPOL): give it to the link(s) it belongs to, ignore it otherwise
	void dispatchFrame(const Wifi::Frame& frame);

private:
	FrameDispatcher() = default;

	std::mutex m_linksMutex;
	std::unordered_map<ConnectionId, SecureWifiLink*, ConnectionIdHash> m_linkByConnection;
};
