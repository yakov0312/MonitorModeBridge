// UDP (RFC 768). The checksum covers a pseudo header with the IP addresses,
// so building and checking need them.

#pragma once

#include "Protocols/Network/Ipv4.h"

namespace Transport
{

using Wifi::ByteReader;
using Wifi::ByteWriter;
using Wifi::MacAddress;
using Network::Ipv4;
using Network::Ipv4Address;
using Network::IpProtocol;

struct Udp
{
	static constexpr size_t HEADER_LENGTH = 8;

	uint16_t sourcePort = 0;
	uint16_t destinationPort = 0;
	std::vector<uint8_t> payload;

	static Udp create(uint16_t sourcePort, uint16_t destinationPort, std::span<const uint8_t> payload);

	// Header (checksum filled in) + payload
	[[nodiscard]] std::vector<uint8_t> build(const Ipv4Address& source, const Ipv4Address& destination) const;
	// The whole IPv4 packet carrying this datagram
	[[nodiscard]] Ipv4 toIpv4(const Ipv4Address& source, const Ipv4Address& destination,
		uint16_t identification = 0) const;

	// Checks the length and the checksum (a zero checksum means "not computed")
	static std::optional<Udp> parse(std::span<const uint8_t> data, const Ipv4Address& source,
		const Ipv4Address& destination);
	// From an IPv4 packet (nullopt if it is not UDP)
	static std::optional<Udp> parse(const Ipv4& packet);
};

} // namespace Transport
