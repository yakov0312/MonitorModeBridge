// Created by skynet on 02/12/2026.

#pragma once

#include "Joining/ApJoiner.h"
#include "Stack/ArpManager.h"
#include "Stack/DhcpManager.h"
#include "Stack/IpLayer.h"
#include "Stack/SecureWifiLink.h"
#include "Wifi/Common.h"
#include "Radio/Radio.h"
#include "Stack/FrameDispatcher.h"

class ApConnection
{
public:
    ApConnection(const Wifi::MacAddress& mac, const std::string& ssid, const std::string& password);
    ~ApConnection();

    void start();
    void stop();

private:

    ApJoiner m_apJoiner;
    SecureWifiLink m_wifiLink;
    IpLayer m_ipLayer;
    DhcpManager m_dhcpManager;
    ArpManager m_arpManager;

    Radio& m_radio;

    std::string m_ssid;
    std::string m_password;
    Wifi::MacAddress m_mac;
	ConnectionId m_connectionId;

};
