// Created by skynet on 02/12/2026.

#pragma once

#include "Joining/ApJoiner.h"
#include "Stack/Link/ArpManager.h"
#include "Stack/Application/DhcpManager.h"
#include "Stack/Network/IpLayer.h"
#include "Stack/Link/SecureWifiLink.h"
#include "Wifi/Core/Common.h"
#include "Radio/Radio.h"
#include "Stack/Link/FrameDispatcher.h"
#include "Stack/Transport/UdpLayer.h"

class ApConnection
{
public:
    ApConnection(const Wifi::MacAddress& mac, const std::string& ssid, const std::string& password);
    ~ApConnection();

    void start();
    void stop();

private:

    // Built in this order: each layer only uses the ones above it in this list
    Wifi::Bss m_networkBss;
    SecureWifiLink m_wifiLink;
    ApJoiner m_apJoiner;
    ArpManager m_arpManager;
    IpLayer m_ipLayer;
    UdpLayer m_udpLayer;
    DhcpManager m_dhcpManager;

    Radio& m_radio;

    std::string m_ssid;
    std::string m_password;
    Wifi::MacAddress m_mac;
	ConnectionId m_connectionId;

};
