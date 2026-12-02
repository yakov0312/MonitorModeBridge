// ICMP (RFC 792): echo request / reply (ping) and the error messages.

#pragma once

#include "Ipv4.h"

namespace Network
{

struct Icmp
{
	static constexpr size_t HEADER_LENGTH = 8;

	enum class Type : uint8_t
	{
		EchoReply = 0,
		DestinationUnreachable = 3,
		Redirect = 5,
		EchoRequest = 8,
		TimeExceeded = 11,
		ParameterProblem = 12,
	};

	Type type = Type::EchoRequest;
	uint8_t code = 0;
	// Bytes 4-7 of the header: identifier + sequence for echo messages,
	// unused / next-hop MTU / pointer for the others
	uint32_t rest = 0;
	std::vector<uint8_t> payload;

	static Icmp echoRequest(uint16_t identifier, uint16_t sequence, std::span<const uint8_t> payload = {});
	// The reply to an echo request: same identifier, sequence and payload
	[[nodiscard]] Icmp echoReply() const;

	[[nodiscard]] uint16_t identifier() const { return static_cast<uint16_t>(rest >> 16); }
	[[nodiscard]] uint16_t sequence() const { return static_cast<uint16_t>(rest); }

	// Header (checksum filled in) + payload
	[[nodiscard]] std::vector<uint8_t> build() const;
	[[nodiscard]] Ipv4 toIpv4(const Ipv4Address& source, const Ipv4Address& destination,
		uint16_t identification = 0) const;

	// Checks the checksum
	static std::optional<Icmp> parse(std::span<const uint8_t> data);
	static std::optional<Icmp> parse(const Ipv4& packet);
};

} // namespace Network
