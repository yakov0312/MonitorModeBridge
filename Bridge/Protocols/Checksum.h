// Internet checksum (RFC 1071), shared by IPv4, ICMP and UDP: one's complement
// of the one's complement sum of 16-bit words.

#pragma once

#include <cstdint>
#include <span>

namespace Protocols
{

// initial carries a partial sum (e.g. the UDP pseudo header)
uint16_t checksum(std::span<const uint8_t> data, uint32_t initial = 0);
// Partial sum to chain several pieces into one checksum
uint32_t checksumAdd(std::span<const uint8_t> data, uint32_t sum = 0);

} // namespace Protocols
