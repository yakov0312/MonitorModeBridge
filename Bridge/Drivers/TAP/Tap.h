//
// Created by skynet on 18/12/2026.
//

#pragma once
#include <netlink/netlink.h>

#include <atomic>
#include <span>
#include <string>
#include <thread>

#include "Stack/Application/DhcpManager.h"
#include "Stack/Link/SecureWifiLink.h"

class Tap
{
public:
    explicit Tap(SecureWifiLink& wifiLink);
    // Unregisters the link receiver, closes the device, frees the netlink socket
    ~Tap();

    void createDevice();
    void setDeviceIp(const DhcpManager::Lease& lease);
    void bringDeviceUp();
    void bringDeviceDown();

    static constexpr const char* DEFAULT_INTERFACE_NAME = "mmbsta0";

private:
    // Air -> kernel: one decrypted packet from the link, wrapped in an Ethernet
    // header and written to the TAP for the kernel to process.
    void handlePacket(Link::EtherType ethType, const Wifi::MacAddress& sender, std::span<const uint8_t> packet) const;

    // Reader thread body: reads frames from the device and forwards them to the air.
    void readLoop() const;

    int m_deviceFd = -1;
    nl_sock* m_rt = nullptr;
    int m_ifIndex = 0;
    std::string m_deviceName;

    SecureWifiLink& m_wifiLink;

    SecureWifiLink::ReceiverId m_packetReceiverId = 0; // our receiver on the link
    Network::Ipv4Address m_gatewayIp{};                // saved from the lease, re-added as the default route on every up
    bool m_isUp = false;                               // guards double up / down (the receiver and the route)

    std::thread m_readThread;
    std::atomic<bool> m_isRunning{false};
    int m_stopFd = -1;          // eventfd: wakes the poll so the thread can stop at once
};
