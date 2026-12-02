#include "Udp.h"

#include "Protocols/Checksum.h"

#include <stdexcept>

namespace Transport
{

using Protocols::checksum;
using Protocols::checksumAdd;

constexpr size_t CHECKSUM_OFFSET = 6;
constexpr size_t MAX_LENGTH = 0xFFFF;

// Source, destination, zero, protocol, UDP length
static uint32_t pseudoHeaderSum(const Ipv4Address& source, const Ipv4Address& destination, const uint16_t length)
{
	const uint8_t tail[] = {0, static_cast<uint8_t>(IpProtocol::Udp), static_cast<uint8_t>(length >> 8),
		static_cast<uint8_t>(length)};
	uint32_t sum = checksumAdd(source);
	sum = checksumAdd(destination, sum);
	return checksumAdd(tail, sum);
}

Udp Udp::create(const uint16_t sourcePort, const uint16_t destinationPort, const std::span<const uint8_t> payload)
{
	Udp udp;
	udp.sourcePort = sourcePort;
	udp.destinationPort = destinationPort;
	udp.payload.assign(payload.begin(), payload.end());
	return udp;
}

std::vector<uint8_t> Udp::build(const Ipv4Address& source, const Ipv4Address& destination) const
{
	if (HEADER_LENGTH + payload.size() > MAX_LENGTH)
		throw std::length_error("UDP datagram too long");
	const auto length = static_cast<uint16_t>(HEADER_LENGTH + payload.size());

	std::vector<uint8_t> out;
	out.reserve(length);
	ByteWriter w(out);
	w.be16(sourcePort);
	w.be16(destinationPort);
	w.be16(length);
	w.be16(0); // checksum, filled in below
	w.bytes(payload);

	uint16_t sum = checksum(out, pseudoHeaderSum(source, destination, length));
	if (sum == 0)
		sum = 0xFFFF; // zero means "no checksum" in UDP
	out[CHECKSUM_OFFSET] = static_cast<uint8_t>(sum >> 8);
	out[CHECKSUM_OFFSET + 1] = static_cast<uint8_t>(sum);
	return out;
}

Ipv4 Udp::toIpv4(const Ipv4Address& source, const Ipv4Address& destination, const uint16_t identification) const
{
	return Ipv4::create(source, destination, IpProtocol::Udp, build(source, destination), identification);
}

std::optional<Udp> Udp::parse(const std::span<const uint8_t> data, const Ipv4Address& source,
	const Ipv4Address& destination)
{
	ByteReader r(data);
	Udp udp;
	udp.sourcePort = r.be16();
	udp.destinationPort = r.be16();
	const uint16_t length = r.be16();
	const uint16_t sum = r.be16();
	if (!r.ok() || length < HEADER_LENGTH || length > data.size())
		return std::nullopt;

	const auto datagram = data.first(length);
	if (sum != 0 && checksum(datagram, pseudoHeaderSum(source, destination, length)) != 0)
		return std::nullopt;

	udp.payload.assign(datagram.begin() + HEADER_LENGTH, datagram.end());
	return udp;
}

std::optional<Udp> Udp::parse(const Ipv4& packet)
{
	if (packet.protocol != IpProtocol::Udp || packet.isFragment())
		return std::nullopt;
	return parse(packet.payload, packet.source, packet.destination);
}

} // namespace Transport
