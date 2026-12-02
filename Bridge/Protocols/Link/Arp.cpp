#include "Arp.h"

#include "EtherType.h"

namespace Link
{

constexpr uint16_t HARDWARE_ETHERNET = 1;
constexpr uint8_t HARDWARE_LENGTH = 6;
constexpr uint8_t PROTOCOL_LENGTH = 4;

Arp Arp::request(const MacAddress& senderMac, const Ipv4Address& senderIp, const Ipv4Address& targetIp)
{
	return {Operation::Request, senderMac, senderIp, {}, targetIp};
}

Arp Arp::reply(const MacAddress& ourMac) const
{
	return {Operation::Reply, ourMac, targetIp, senderMac, senderIp};
}

Arp Arp::announce(const MacAddress& mac, const Ipv4Address& ip)
{
	// A request for our own address: everyone updates their cache, nobody answers
	return {Operation::Request, mac, ip, {}, ip};
}

std::vector<uint8_t> Arp::build() const
{
	std::vector<uint8_t> out;
	out.reserve(LENGTH);
	ByteWriter w(out);
	w.be16(HARDWARE_ETHERNET);
	w.be16(static_cast<uint16_t>(EtherType::Ipv4));
	w.u8(HARDWARE_LENGTH);
	w.u8(PROTOCOL_LENGTH);
	w.be16(static_cast<uint16_t>(operation));
	w.mac(senderMac);
	w.bytes(senderIp);
	w.mac(targetMac);
	w.bytes(targetIp);
	return out;
}

std::optional<Arp> Arp::parse(const std::span<const uint8_t> data)
{
	ByteReader r(data);
	const uint16_t hardware = r.be16();
	const uint16_t protocol = r.be16();
	const uint8_t hardwareLength = r.u8();
	const uint8_t protocolLength = r.u8();
	if (!r.ok() || hardware != HARDWARE_ETHERNET || protocol != static_cast<uint16_t>(EtherType::Ipv4) ||
		hardwareLength != HARDWARE_LENGTH || protocolLength != PROTOCOL_LENGTH)
		return std::nullopt;

	Arp arp;
	arp.operation = static_cast<Operation>(r.be16());
	arp.senderMac = r.mac();
	const auto senderIp = r.bytes(4);
	arp.targetMac = r.mac();
	const auto targetIp = r.bytes(4);
	if (!r.ok() || (arp.operation != Operation::Request && arp.operation != Operation::Reply))
		return std::nullopt;
	std::copy(senderIp.begin(), senderIp.end(), arp.senderIp.begin());
	std::copy(targetIp.begin(), targetIp.end(), arp.targetIp.begin());
	return arp;
}

} // namespace Link
