#include "Ipv4Address.h"

#include <charconv>
#include <format>

namespace Network
{

std::string toString(const Ipv4Address& address)
{
	return std::format("{}.{}.{}.{}", address[0], address[1], address[2], address[3]);
}

std::optional<Ipv4Address> parseIpv4(const std::string_view text)
{
	Ipv4Address out{};
	const char* pos = text.data();
	const char* end = text.data() + text.size();
	for (size_t i = 0; i < out.size(); i++)
	{
		if (i > 0)
		{
			if (pos == end || *pos != '.')
				return std::nullopt;
			++pos;
		}
		unsigned value = 0;
		const auto [next, error] = std::from_chars(pos, end, value);
		if (error != std::errc() || next == pos || value > 255)
			return std::nullopt;
		out[i] = static_cast<uint8_t>(value);
		pos = next;
	}
	if (pos != end)
		return std::nullopt;
	return out;
}

uint32_t toUint32(const Ipv4Address& address)
{
	return static_cast<uint32_t>(address[0]) << 24 | static_cast<uint32_t>(address[1]) << 16 |
		static_cast<uint32_t>(address[2]) << 8 | address[3];
}

Ipv4Address fromUint32(const uint32_t value)
{
	return {static_cast<uint8_t>(value >> 24), static_cast<uint8_t>(value >> 16), static_cast<uint8_t>(value >> 8),
		static_cast<uint8_t>(value)};
}

bool sameSubnet(const Ipv4Address& a, const Ipv4Address& b, const Ipv4Address& mask)
{
	return (toUint32(a) & toUint32(mask)) == (toUint32(b) & toUint32(mask));
}

Ipv4Address subnetBroadcast(const Ipv4Address& address, const Ipv4Address& mask)
{
	return fromUint32(toUint32(address) | ~toUint32(mask));
}

} // namespace Network
