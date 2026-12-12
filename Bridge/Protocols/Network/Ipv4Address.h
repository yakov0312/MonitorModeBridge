// IPv4 addresses and the helpers around them.

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace Network
{

using Ipv4Address = std::array<uint8_t, 4>;

constexpr Ipv4Address ANY_ADDRESS = {0, 0, 0, 0};
constexpr Ipv4Address BROADCAST_ADDRESS = {255, 255, 255, 255};

// "192.168.1.10"
std::string toString(const Ipv4Address& address);
std::optional<Ipv4Address> parseIpv4(std::string_view text);
// The 32-bit value, e.g. for masks: 255.255.255.0 -> 0xFFFFFF00
uint32_t toUint32(const Ipv4Address& address);
Ipv4Address fromUint32(uint32_t value);
// Same subnet? (address & mask)
bool sameSubnet(const Ipv4Address& a, const Ipv4Address& b, const Ipv4Address& mask);
// "Everyone on this network": all device bits set, e.g. 192.168.1.255 for 192.168.1.23 / 255.255.255.0
Ipv4Address subnetBroadcast(const Ipv4Address& address, const Ipv4Address& mask);
// A group address: 224.0.0.0 - 239.255.255.255 (first 4 bits 1110)
constexpr bool isMulticast(const Ipv4Address& address)
{
	constexpr uint8_t FIRST_MULTICAST_BYTE = 224;
	constexpr uint8_t LAST_MULTICAST_BYTE = 239;
	return address[0] >= FIRST_MULTICAST_BYTE && address[0] <= LAST_MULTICAST_BYTE;
}

} // namespace Network
