// Created by skynet on 02/12/2026.

#include "ApConnection.h"

#include <format>

#include "Core/Log.h"
#include "Discovery/NetworkResolver.h"

namespace
{
    constexpr std::string_view LOG_COMPONENT = "Connection";
}

ApConnection::ApConnection(const Wifi::MacAddress& mac, const std::string& ssid, const std::string& password) :
    m_networkBss(NetworkResolver(mac).resolve(ssid)),
    m_wifiLink(Radio::getInstance(), m_networkBss.bssid, mac), // establish a link
    m_supplicant(m_wifiLink, m_networkBss, password), // Join the ap
    m_arpManager(m_wifiLink), // initialize arp
    m_ipLayer(m_wifiLink, m_arpManager),
    m_udpLayer(m_ipLayer),
    m_dhcpManager(m_udpLayer, mac), // initialize dhcp manager(does not request an ip)
    m_tapDevice(m_wifiLink), // initialize the tap device(does not create the device)
    m_radio(Radio::getInstance()),
    m_ssid(ssid), m_password(password), m_mac(mac)
{
    start();
}

ApConnection::~ApConnection()
{
    stop();
}

void ApConnection::start()
{
    // The data path wires itself: each layer registers its receiver with the layer below in its
    // constructor (ARP/IPv4 on the link, UDP on IP, the DHCP port on UDP), and the link registers
    // itself with FrameDispatcher. Only the downward lease notification is wired here, because it
    // crosses layers the other way (DHCP must not depend on IP/ARP).

    // Our address changed (new lease, or lost): IP and ARP get the new settings
    m_dhcpManager.setLeaseChangedCallback([this](const std::optional<DhcpManager::Lease>& lease)
    {
        if (!lease)
        {
            m_ipLayer.setConfig(std::nullopt);
            m_arpManager.setStationIp(Network::ANY_ADDRESS);
            return;
        }
        m_ipLayer.setConfig(IpConfig{lease->stationIp, lease->subnetMask, lease->gatewayIp});
        m_arpManager.setStationIp(lease->stationIp);
    });

    Log::info(LOG_COMPONENT, std::format("step 1/3: joining '{}'", m_ssid));
    m_supplicant.connect();

    Log::info(LOG_COMPONENT, "step 2/3: installing the session keys");
    m_wifiLink.setKeys(m_supplicant.sessionKeys());

    Log::info(LOG_COMPONENT, "step 3/3: requesting an address (DHCP)");
    if (m_dhcpManager.requestAddress(std::chrono::milliseconds(10000)))
        Log::info(LOG_COMPONENT, std::format("connected to '{}'", m_ssid));
    else
        Log::error(LOG_COMPONENT, "no address from DHCP: joined, but no IP");
}

void ApConnection::stop()
{
    // The layers tear their own wiring down in their destructors (reverse construction order:
    // DHCP, UDP, IP, ARP, supplicant, link), so there is nothing to unregister here.
    Log::info(LOG_COMPONENT, std::format("stopping the connection to '{}'", m_ssid));
}

void ApConnection::enableTap()
{
    if (m_tapEnabled) // already bridged to the kernel
        return;

    m_tapDevice.createDevice();

    const std::optional<DhcpManager::Lease> lease = m_dhcpManager.currentLease();
    if (lease)
        m_tapDevice.setDeviceIp(*lease);

    m_tapDevice.bringDeviceUp();

    //m_dhcpManager.setListenOnly(true); repush the lease when renewed using the callback.
    m_arpManager.setListenOnly(true);

    m_tapEnabled = true;
}

void ApConnection::disableTap()
{
    if (!m_tapEnabled)
        return;

    //m_dhcpManager.setListenOnly(false);
    m_arpManager.setListenOnly(false);

    m_tapDevice.bringDeviceDown();

    m_tapEnabled = false;
}

