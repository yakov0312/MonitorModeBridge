// Created by skynet on 02/12/2026.

#include "ApConnection.h"

#include "Stack/FrameDispatcher.h"

ApConnection::ApConnection(const Wifi::MacAddress& mac, const std::string& ssid, const std::string& password) :
    m_apJoiner(mac, ssid, password), // Join the ap
    m_wifiLink(Radio::getInstance(), m_apJoiner.getApMac(), mac), // establish a link
    m_ipLayer(m_wifiLink, m_arpManager, m_dhcpManager),
    m_dhcpManager(m_wifiLink), // initialize dhcp manager(does not request an ip)
    m_arpManager(m_wifiLink), // initialize arp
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
    m_wifiLink.setKeys(m_apJoiner.sessionKeys());

    m_connectionId = {m_wifiLink.accessPointMac(), m_wifiLink.stationMac()};
    FrameDispatcher::getInstance().registerLink(m_connectionId, m_wifiLink);

    m_wifiLink.registerPacketReceiver(Link::EtherType::Arp,
        [this](Link::EtherType, Wifi::MacAddress, const std::span<const uint8_t> packet) {m_arpManager.handleArpPacket(packet);});

    m_wifiLink.registerPacketReceiver(Link::EtherType::Ipv4,
        [this](Link::EtherType, const Wifi::MacAddress senderMac, const std::span<const uint8_t> packet) {m_ipLayer.handleIpv4Packet(packet, senderMac);});
}

void ApConnection::stop()
{
    m_wifiLink.unregisterAllPacketReceivers();

    FrameDispatcher::getInstance().unregisterLink(m_connectionId);
}

