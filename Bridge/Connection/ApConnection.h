// Created by skynet on 02/12/2026.

#pragma once

#include "Drivers/TAP/Tap.h"
#include "Drivers/TUN/Tun.h"
#include "Joining/Supplicant.h"
#include "Stack/Link/ArpManager.h"
#include "Stack/Application/DhcpManager.h"
#include "Stack/Network/IpLayer.h"
#include "Stack/Link/SecureWifiLink.h"
#include "Wifi/Core/Common.h"
#include "Radio/Radio.h"
#include "Stack/Transport/UdpLayer.h"

class ApConnection
{
public:
    ApConnection(const Wifi::MacAddress& mac, const std::string& ssid, const std::string& password);
    ~ApConnection();

    void start();
    void stop();

    void enableTap();
    void disableTap();

private:

    // Built in this order: each layer only uses the ones above it in this list
    Wifi::Bss m_networkBss;
    SecureWifiLink m_wifiLink;
    Supplicant m_supplicant;
    ArpManager m_arpManager;
    IpLayer m_ipLayer;
    UdpLayer m_udpLayer;
    DhcpManager m_dhcpManager;
    Tap m_tapDevice;

    Radio& m_radio;

    std::string m_ssid;
    std::string m_password;
    Wifi::MacAddress m_mac;

    bool m_tapEnabled = false; // guards double enableTap (device, receiver, listen-only flips)
};
