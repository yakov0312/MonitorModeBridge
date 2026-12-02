#include "Ipv4.h"

#include "Protocols/Checksum.h"

#include <stdexcept>

namespace Network
{

using Protocols::checksum;
using Protocols::checksumAdd;

constexpr uint8_t VERSION = 4;
constexpr uint16_t FLAG_DONT_FRAGMENT = 0x4000;
constexpr uint16_t FLAG_MORE_FRAGMENTS = 0x2000;
constexpr uint16_t FRAGMENT_OFFSET_MASK = 0x1FFF;
constexpr size_t CHECKSUM_OFFSET = 10;
constexpr size_t MAX_LENGTH = 0xFFFF;

Ipv4 Ipv4::create(const Ipv4Address& source, const Ipv4Address& destination, const IpProtocol protocol,
	const std::span<const uint8_t> payload, const uint16_t identification)
{
	Ipv4 packet;
	packet.source = source;
	packet.destination = destination;
	packet.protocol = protocol;
	packet.identification = identification;
	packet.payload.assign(payload.begin(), payload.end());
	return packet;
}

std::vector<uint8_t> Ipv4::build() const
{
	const size_t header = headerLength();
	if (header > 60 || header + payload.size() > MAX_LENGTH)
		throw std::length_error("IPv4 packet too long");

	std::vector<uint8_t> out;
	out.reserve(header + payload.size());
	ByteWriter w(out);
	w.u8(static_cast<uint8_t>(VERSION << 4 | header / 4));
	w.u8(tos);
	w.be16(static_cast<uint16_t>(header + payload.size()));
	w.be16(identification);
	w.be16(static_cast<uint16_t>((dontFragment ? FLAG_DONT_FRAGMENT : 0) | (moreFragments ? FLAG_MORE_FRAGMENTS : 0) |
		(fragmentOffset & FRAGMENT_OFFSET_MASK)));
	w.u8(ttl);
	w.u8(static_cast<uint8_t>(protocol));
	w.be16(0); // checksum, filled in below
	w.bytes(source);
	w.bytes(destination);
	w.bytes(options);
	w.zeros(header - HEADER_LENGTH - options.size());

	const uint16_t sum = checksum(std::span(out).first(header));
	out[CHECKSUM_OFFSET] = static_cast<uint8_t>(sum >> 8);
	out[CHECKSUM_OFFSET + 1] = static_cast<uint8_t>(sum);

	w.bytes(payload);
	return out;
}

std::optional<Ipv4> Ipv4::parse(const std::span<const uint8_t> data)
{
	if (data.size() < HEADER_LENGTH || data[0] >> 4 != VERSION)
		return std::nullopt;
	const size_t header = (data[0] & 0x0F) * 4u;
	if (header < HEADER_LENGTH || header > data.size())
		return std::nullopt;
	// A correct header sums to zero including its checksum
	if (checksum(data.first(header)) != 0)
		return std::nullopt;

	ByteReader r(data);
	r.skip(1);
	Ipv4 packet;
	packet.tos = r.u8();
	const uint16_t totalLength = r.be16();
	packet.identification = r.be16();
	const uint16_t flags = r.be16();
	packet.ttl = r.u8();
	packet.protocol = static_cast<IpProtocol>(r.u8());
	r.skip(2); // checksum
	const auto source = r.bytes(4);
	const auto destination = r.bytes(4);
	if (!r.ok() || totalLength < header || totalLength > data.size())
		return std::nullopt;

	packet.dontFragment = (flags & FLAG_DONT_FRAGMENT) != 0;
	packet.moreFragments = (flags & FLAG_MORE_FRAGMENTS) != 0;
	packet.fragmentOffset = flags & FRAGMENT_OFFSET_MASK;
	std::copy(source.begin(), source.end(), packet.source.begin());
	std::copy(destination.begin(), destination.end(), packet.destination.begin());
	packet.options.assign(data.begin() + HEADER_LENGTH, data.begin() + static_cast<long>(header));
	packet.payload.assign(data.begin() + static_cast<long>(header), data.begin() + totalLength);
	return packet;
}

} // namespace Network
