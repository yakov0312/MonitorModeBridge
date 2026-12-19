//
// Created by skynet on 18/12/2026.
//

#include "Tap.h"

#include "Interface/InterfaceHandler.h"

#include <array>
#include <bit> // std::popcount
#include <cstring>

#include <fcntl.h>
#include <net/if.h>
#include <poll.h>        // poll, pollfd
#include <sys/eventfd.h> // eventfd
#include <sys/ioctl.h>
#include <sys/socket.h> // AF_LLC, AF_INET
#include <sys/uio.h>    // writev, iovec
#include <unistd.h>     // close, read, write

#include <linux/if_tun.h>    // IFF_TAP, IFF_NO_PI, TUNSETIFF
#include <linux/rtnetlink.h> // RT_SCOPE_UNIVERSE, RT_TABLE_MAIN

#include <netlink/addr.h>          // nl_addr_*
#include <netlink/socket.h>        // nl_socket_alloc, nl_connect, nl_socket_free
#include <netlink/route/addr.h>    // rtnl_addr_*
#include <netlink/route/link.h>    // rtnl_link_*
#include <netlink/route/nexthop.h> // rtnl_route_nh_*
#include <netlink/route/route.h>   // rtnl_route_*

namespace
{
    constexpr size_t ETHERTYPE_LENGTH = 2;
    constexpr size_t ETHERNET_HEADER_LENGTH = Wifi::MAC_LENGTH * 2 + ETHERTYPE_LENGTH;
    constexpr size_t IPV4_LENGTH = 4;
}

Tap::Tap(SecureWifiLink& wifiLink) : m_wifiLink(wifiLink)
{
    // One NETLINK_ROUTE socket used for every link / address / route call.
    m_rt = nl_socket_alloc();
    nl_connect(m_rt, NETLINK_ROUTE);
}

Tap::~Tap()
{
    bringDeviceDown(); // stops the reader thread and unregisters, if still up

    if (m_deviceFd >= 0)
        close(m_deviceFd); // non-persistent TAP: closing the fd removes the interface
    if (m_rt)
        nl_socket_free(m_rt);
}

void Tap::createDevice()
{
    if (m_deviceFd >= 0) // already created: don't reopen the fd or re-create mmbsta0
        return;

    // Creating the device is the one step with no netlink equivalent, and we
    // need the fd for read()/write() anyway.
    m_deviceFd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);

    ifreq ifr{};
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
    std::strncpy(ifr.ifr_name, DEFAULT_INTERFACE_NAME, IFNAMSIZ - 1);
    ioctl(m_deviceFd, TUNSETIFF, &ifr);
    m_deviceName = ifr.ifr_name;
    m_ifIndex = if_nametoindex(m_deviceName.c_str());

    // Take the device away from NetworkManager the instant it exists, before we
    // set its MAC/IP: NM grabs a new interface as it appears and would run its
    // own DHCP, clobbering our static config. (NM has no netlink API -> nmcli.)
    InterfaceHandler::runCommand({"nmcli", "device", "set", m_deviceName, "managed", "no"});

    // Set the device MAC to our station MAC, while the interface is still down.
    rtnl_link* orig = nullptr;
    rtnl_link_get_kernel(m_rt, m_ifIndex, nullptr, &orig);

    rtnl_link* change = rtnl_link_alloc();
    nl_addr* mac = nl_addr_build(AF_LLC, (void*)m_wifiLink.stationMac().data(), Wifi::MAC_LENGTH);
    rtnl_link_set_addr(change, mac);
    rtnl_link_change(m_rt, orig, change, 0);

    nl_addr_put(mac);
    rtnl_link_put(change);
    rtnl_link_put(orig);
}

void Tap::setDeviceIp(const DhcpManager::Lease& lease)
{
    // Address + subnet (+ broadcast) in one message. Safe while the link is down.
    rtnl_addr* addr = rtnl_addr_alloc();
    rtnl_addr_set_ifindex(addr, m_ifIndex);

    nl_addr* local = nl_addr_build(AF_INET, (void*)lease.stationIp.data(), IPV4_LENGTH);
    nl_addr_set_prefixlen(local, std::popcount(Network::toUint32(lease.subnetMask)));
    rtnl_addr_set_local(addr, local);

    rtnl_addr_add(m_rt, addr, 0);

    nl_addr_put(local);
    rtnl_addr_put(addr);

    // The default route needs the link up, so it is installed in bringDeviceUp().
    // Keep the gateway for then (and for re-adding after any down, which flushes
    // every route through this interface).
    m_gatewayIp = lease.gatewayIp;
}

void Tap::bringDeviceUp()
{
    if (m_isUp) // already up: don't re-register the receiver (double writes) or re-run setup
        return;

    rtnl_link* orig = nullptr;
    rtnl_link_get_kernel(m_rt, m_ifIndex, nullptr, &orig);

    rtnl_link* up = rtnl_link_alloc();
    rtnl_link_set_flags(up, IFF_UP);
    rtnl_link_change(m_rt, orig, up, 0);

    rtnl_link_put(up);
    rtnl_link_put(orig);

    // Default route via the gateway. Must come after the link is up, or the
    // gateway is unreachable and the kernel rejects it with ENETUNREACH. Routes
    // are flushed on down, so this (re-)installs it on every up.
    rtnl_route* route = rtnl_route_alloc();
    rtnl_route_set_family(route, AF_INET);
    rtnl_route_set_scope(route, RT_SCOPE_UNIVERSE);
    rtnl_route_set_table(route, RT_TABLE_MAIN);

    nl_addr* def = nl_addr_alloc(IPV4_LENGTH); // 0.0.0.0/0 = "everything"
    nl_addr_set_family(def, AF_INET);
    nl_addr_set_prefixlen(def, 0);
    rtnl_route_set_dst(route, def);

    nl_addr* gw = nl_addr_build(AF_INET, (void*)m_gatewayIp.data(), IPV4_LENGTH);
    rtnl_nexthop* nh = rtnl_route_nh_alloc();
    rtnl_route_nh_set_gateway(nh, gw);
    rtnl_route_nh_set_ifindex(nh, m_ifIndex);
    rtnl_route_add_nexthop(route, nh); // route takes ownership of nh

    rtnl_route_add(m_rt, route, NLM_F_CREATE | NLM_F_REPLACE);

    nl_addr_put(def);
    nl_addr_put(gw);
    rtnl_route_put(route);

    m_packetReceiverId = m_wifiLink.registerPacketReceiverAll(
    [this](const Link::EtherType type, const Wifi::MacAddress& sender, const std::span<const uint8_t> packet) { handlePacket(type, sender, packet); });

    m_stopFd = eventfd(0, EFD_CLOEXEC); // created before the thread so poll() sees it
    m_isRunning = true;
    m_readThread = std::thread(&Tap::readLoop, this);

    m_isUp = true;
}

void Tap::bringDeviceDown()
{
    if (!m_isUp) // Already down.
        return;

    rtnl_link* orig = nullptr;
    rtnl_link_get_kernel(m_rt, m_ifIndex, nullptr, &orig);

    rtnl_link* down = rtnl_link_alloc();
    rtnl_link_unset_flags(down, IFF_UP);
    rtnl_link_change(m_rt, orig, down, 0);

    rtnl_link_put(down);
    rtnl_link_put(orig);

    m_wifiLink.unregisterPacketReceiverAll(m_packetReceiverId);

    m_isRunning = false;
    if (m_stopFd >= 0) // wake the blocked poll() at once
    {
        const uint64_t one = 1;
        (void)write(m_stopFd, &one, sizeof(one));
    }
    if (m_readThread.joinable())
        m_readThread.join();
    if (m_stopFd >= 0)
    {
        close(m_stopFd);
        m_stopFd = -1;
    }

    m_isUp = false;
}

void Tap::handlePacket(const Link::EtherType ethType, const Wifi::MacAddress& sender,
                       const std::span<const uint8_t> packet) const
{
    if (m_deviceFd < 0)
        return;

    // The link already stripped LLC/SNAP, so only an Ethernet II header is
    // prepended: [dst = our MAC][src = sender][ethertype]. It is scatter-written
    // with the payload so the payload is never copied.
    uint8_t header[ETHERNET_HEADER_LENGTH];
    std::memcpy(header, m_wifiLink.stationMac().data(), Wifi::MAC_LENGTH);
    std::memcpy(header + Wifi::MAC_LENGTH, sender.data(), Wifi::MAC_LENGTH);

    const auto type = static_cast<uint16_t>(ethType);
    header[Wifi::MAC_LENGTH * 2] = static_cast<uint8_t>(type >> 8); // big-endian on the wire
    header[Wifi::MAC_LENGTH * 2 + 1] = static_cast<uint8_t>(type);

    iovec iov[2] = {
        {header, sizeof(header)},
        {const_cast<uint8_t*>(packet.data()), packet.size()},
    };
    writev(m_deviceFd, iov, 2);
}

void Tap::readLoop() const
{
    constexpr size_t READ_BUFFER_SIZE = 2048; // 1500 MTU + Ethernet header + margin
    enum { TAP_FD, STOP_FD };

    pollfd pfds[2] = {
        {m_deviceFd, POLLIN, 0},
        {m_stopFd, POLLIN, 0},
    };

    std::array<uint8_t, READ_BUFFER_SIZE> buffer{};

    while (m_isRunning)
    {
        pfds[TAP_FD].revents = 0;
        pfds[STOP_FD].revents = 0;

        if (poll(pfds, 2, -1) < 0) // interrupted or error: re-check and retry
            continue;

        if (pfds[STOP_FD].revents & POLLIN) // bringDeviceDown() signalled us
            break;
        if (pfds[TAP_FD].revents & (POLLHUP | POLLERR | POLLNVAL)) // the device is gone
            break;
        if (!(pfds[TAP_FD].revents & POLLIN))
            continue;

        const ssize_t length = read(m_deviceFd, buffer.data(), buffer.size());
        if (length < static_cast<ssize_t>(ETHERNET_HEADER_LENGTH))
            continue; // too short to be an Ethernet frame

        // One Ethernet II frame: [dst 6][src 6][ethertype 2][payload]. The link
        // adds LLC/SNAP + the 802.11 header and encrypts, so it only needs the
        // destination, the ethertype and the payload (src is our own MAC).
        const Wifi::MacAddress destinationMac = Wifi::toMac(buffer.data());
        const auto etherType = static_cast<Link::EtherType>(
            static_cast<uint16_t>(buffer[Wifi::MAC_LENGTH * 2]) << 8 | buffer[Wifi::MAC_LENGTH * 2 + 1]);

        const std::span<const uint8_t> payload(buffer.data() + ETHERNET_HEADER_LENGTH,
            static_cast<size_t>(length) - ETHERNET_HEADER_LENGTH);

        m_wifiLink.sendPacket(etherType, destinationMac, payload);
    }
}
