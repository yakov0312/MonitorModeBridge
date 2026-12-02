// What a data frame carries: the type in its LLC/SNAP header.

#pragma once

#include <cstdint>

namespace Link
{

enum class EtherType : uint16_t
{
	Ipv4 = 0x0800,
	Arp = 0x0806,
	Ipv6 = 0x86DD,
	Eapol = 0x888E,
};

} // namespace Link
