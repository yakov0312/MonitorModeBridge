// NetworkResolver: turns a network name into the AP to join (BSSID, channel, security), before anything joins it.
// Probes channel after channel until an AP of that network answers, and
// leaves the radio on that AP's channel.
//
// Needs no link (the BSSID isn't known yet): the answers come through
// FrameDispatcher's discovery receivers.

#pragma once

#include <string>

#include "Wifi/Core/Common.h"
#include "Wifi/Management/Bss.h"

class Radio;
class InterfaceHandler;

class NetworkResolver
{
public:
	// probeMac: the address the probe requests are sent from, the AP answers to it
	explicit NetworkResolver(const Wifi::MacAddress& probeMac);

	// The first AP of the network that answered. Throws if none answered on any channel.
	[[nodiscard]] Wifi::Bss resolve(const std::string& ssid);

private:
	Wifi::MacAddress m_probeMac;
	Radio& m_radio;
	InterfaceHandler& m_interfaceHandler;
};
