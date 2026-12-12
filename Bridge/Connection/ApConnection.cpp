// Created by skynet on 02/12/2026.

#include "ApConnection.h"

#include <format>

#include "Core/Log.h"
#include "Discovery/NetworkResolver.h"
#include "Stack/Link/FrameDispatcher.h"

namespace
{
    constexpr std::string_view LOG_COMPONENT = "Connection";
}

ApConnection::ApConnection(const Wifi::MacAddress& mac, const std::string& ssid, const std::string& password) :
    m_networkBss(NetworkResolver(mac).resolve(ssid)),
    m_wifiLink(Radio::getInstance(), m_networkBss.bssid, mac), // establish a link
    m_apJoiner(m_wifiLink, m_networkBss, password), // Join the ap
    m_arpManager(m_wifiLink), // initialize arp
    m_ipLayer(m_wifiLink, m_arpManager),
    m_udpLayer(m_ipLayer),
    m_dhcpManager(m_udpLayer, mac), // initialize dhcp manager(does not request an ip)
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

    m_connectionId = {m_wifiLink.accessPointMac(), m_wifiLink.stationMac()};

    m_wifiLink.registerPacketReceiver(Link::EtherType::Arp,
        [this](Link::EtherType, Wifi::MacAddress, const std::span<const uint8_t> packet) {m_arpManager.handleArpPacket(packet);});

    m_wifiLink.registerPacketReceiver(Link::EtherType::Ipv4,
        [this](Link::EtherType, const Wifi::MacAddress senderMac, const std::span<const uint8_t> packet) {m_ipLayer.handleIpv4Packet(packet, senderMac);});

    m_ipLayer.registerProtocolReceiver(Network::IpProtocol::Udp,
        [this](const Network::Ipv4& ipv4Packet, const Wifi::MacAddress& senderMac) {m_udpLayer.handleUdpPacket(ipv4Packet, senderMac);});

    m_udpLayer.registerPortReceiver(Application::Dhcp::CLIENT_PORT,
    [this](const Transport::Udp& udpDatagram, const Network::Ipv4&, const Wifi::MacAddress&) {m_dhcpManager.handleDhcpReply(udpDatagram);});

    FrameDispatcher::getInstance().registerLink(m_connectionId, m_wifiLink);

    Log::info(LOG_COMPONENT, std::format("step 1/3: joining '{}'", m_ssid));
    m_apJoiner.connect();

    Log::info(LOG_COMPONENT, "step 2/3: installing the session keys");
    m_wifiLink.setKeys(m_apJoiner.sessionKeys());

    Log::info(LOG_COMPONENT, "step 3/3: requesting an address (DHCP)");
    if (m_dhcpManager.requestAddress(std::chrono::milliseconds(1000)))
        Log::info(LOG_COMPONENT, std::format("connected to '{}'", m_ssid));
    else
        Log::error(LOG_COMPONENT, "no address from DHCP: joined, but no IP");
}

void ApConnection::stop()
{
    Log::info(LOG_COMPONENT, std::format("stopping the connection to '{}'", m_ssid));

    FrameDispatcher::getInstance().unregisterLink(m_connectionId);
}

