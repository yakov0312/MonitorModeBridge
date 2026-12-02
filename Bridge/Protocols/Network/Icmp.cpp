#include "Icmp.h"

#include "Protocols/Checksum.h"

namespace Network
{

using Protocols::checksum;
using Protocols::checksumAdd;

constexpr size_t CHECKSUM_OFFSET = 2;

Icmp Icmp::echoRequest(const uint16_t identifier, const uint16_t sequence, const std::span<const uint8_t> payload)
{
	Icmp icmp;
	icmp.type = Type::EchoRequest;
	icmp.rest = static_cast<uint32_t>(identifier) << 16 | sequence;
	icmp.payload.assign(payload.begin(), payload.end());
	return icmp;
}

Icmp Icmp::echoReply() const
{
	Icmp reply = *this;
	reply.type = Type::EchoReply;
	reply.code = 0;
	return reply;
}

std::vector<uint8_t> Icmp::build() const
{
	std::vector<uint8_t> out;
	out.reserve(HEADER_LENGTH + payload.size());
	ByteWriter w(out);
	w.u8(static_cast<uint8_t>(type));
	w.u8(code);
	w.be16(0); // checksum, filled in below
	w.be32(rest);
	w.bytes(payload);

	const uint16_t sum = checksum(out);
	out[CHECKSUM_OFFSET] = static_cast<uint8_t>(sum >> 8);
	out[CHECKSUM_OFFSET + 1] = static_cast<uint8_t>(sum);
	return out;
}

Ipv4 Icmp::toIpv4(const Ipv4Address& source, const Ipv4Address& destination, const uint16_t identification) const
{
	return Ipv4::create(source, destination, IpProtocol::Icmp, build(), identification);
}

std::optional<Icmp> Icmp::parse(const std::span<const uint8_t> data)
{
	if (data.size() < HEADER_LENGTH || checksum(data) != 0)
		return std::nullopt;
	ByteReader r(data);
	Icmp icmp;
	icmp.type = static_cast<Type>(r.u8());
	icmp.code = r.u8();
	r.skip(2); // checksum
	icmp.rest = r.be32();
	const auto rest = r.rest();
	icmp.payload.assign(rest.begin(), rest.end());
	return icmp;
}

std::optional<Icmp> Icmp::parse(const Ipv4& packet)
{
	if (packet.protocol != IpProtocol::Icmp || packet.isFragment())
		return std::nullopt;
	return parse(packet.payload);
}

} // namespace Network
