// IPv4 (RFC 791): header with checksum, around a UDP/ICMP/TCP payload.

#pragma once

#include "Ipv4Address.h"
#include "Wifi/Core/Common.h"

#include <vector>

namespace Network
{

using Wifi::ByteReader;
using Wifi::ByteWriter;
using Wifi::MacAddress;

// IPv4 "protocol" field: what the payload is
enum class IpProtocol : uint8_t
{
	Icmp = 1,
	Tcp = 6,
	Udp = 17,
};

struct Ipv4
{
	static constexpr size_t HEADER_LENGTH = 20; // without options
	static constexpr uint8_t DEFAULT_TTL = 64;

	uint8_t tos = 0;
	uint16_t identification = 0;
	bool dontFragment = true;
	bool moreFragments = false;
	uint16_t fragmentOffset = 0; // in 8-byte units
	uint8_t ttl = DEFAULT_TTL;
	IpProtocol protocol = IpProtocol::Udp;
	Ipv4Address source{};
	Ipv4Address destination{};
	std::vector<uint8_t> options; // padded to 4 bytes when built
	std::vector<uint8_t> payload;

	static Ipv4 create(const Ipv4Address& source, const Ipv4Address& destination, IpProtocol protocol,
		std::span<const uint8_t> payload, uint16_t identification = 0);

	[[nodiscard]] size_t headerLength() const { return HEADER_LENGTH + (options.size() + 3) / 4 * 4; }
	[[nodiscard]] bool isFragment() const { return moreFragments || fragmentOffset != 0; }

	// Header (checksum filled in) + payload
	[[nodiscard]] std::vector<uint8_t> build() const;
	// Checks version, lengths and the header checksum. Bytes after the total
	// length (Ethernet padding) are ignored.
	static std::optional<Ipv4> parse(std::span<const uint8_t> data);
};

} // namespace Network
