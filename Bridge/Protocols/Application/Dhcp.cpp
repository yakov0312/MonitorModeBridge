#include "Dhcp.h"

#include <algorithm>
#include <stdexcept>

namespace Application
{

constexpr uint8_t HARDWARE_ETHERNET = 1;
constexpr uint8_t HARDWARE_LENGTH = 6;
constexpr size_t CHADDR_LENGTH = 16;
constexpr size_t SNAME_LENGTH = 64;
constexpr size_t FILE_LENGTH = 128;
constexpr uint32_t MAGIC_COOKIE = 0x63825363;
constexpr size_t FIXED_LENGTH = 236; // up to and including 'file'
constexpr size_t MIN_MESSAGE_LENGTH = 300;
constexpr uint16_t MAX_MESSAGE_SIZE = 1500;

// What we ask the server for
constexpr uint8_t REQUESTED_PARAMETERS[] = {
	static_cast<uint8_t>(Dhcp::Option::SubnetMask),
	static_cast<uint8_t>(Dhcp::Option::Router),
	static_cast<uint8_t>(Dhcp::Option::DnsServer),
	static_cast<uint8_t>(Dhcp::Option::DomainName),
	static_cast<uint8_t>(Dhcp::Option::InterfaceMtu),
	static_cast<uint8_t>(Dhcp::Option::BroadcastAddress),
	static_cast<uint8_t>(Dhcp::Option::LeaseTime),
	static_cast<uint8_t>(Dhcp::Option::RenewalTime),
	static_cast<uint8_t>(Dhcp::Option::RebindingTime),
};

static Dhcp clientMessage(const MacAddress& mac, const uint32_t transactionId, const Dhcp::MessageType type)
{
	Dhcp message;
	message.op = Dhcp::Op::Request;
	message.transactionId = transactionId;
	message.clientMac = mac;

	const uint8_t messageType = static_cast<uint8_t>(type);
	message.setOption(Dhcp::Option::MessageType, std::span(&messageType, 1));
	// Client identifier: hardware type + MAC (RFC 2132 9.14)
	std::vector<uint8_t> clientId = {HARDWARE_ETHERNET};
	clientId.insert(clientId.end(), mac.begin(), mac.end());
	message.setOption(Dhcp::Option::ClientId, clientId);
	return message;
}

Dhcp Dhcp::discover(const MacAddress& mac, const uint32_t transactionId)
{
	Dhcp message = clientMessage(mac, transactionId, MessageType::Discover);
	message.flags = FLAG_BROADCAST;
	const uint8_t maxSize[] = {MAX_MESSAGE_SIZE >> 8, MAX_MESSAGE_SIZE & 0xFF};
	message.setOption(Option::MaxMessageSize, maxSize);
	message.setOption(Option::ParameterRequestList, REQUESTED_PARAMETERS);
	return message;
}

Dhcp Dhcp::request(const MacAddress& mac, const uint32_t transactionId, const Ipv4Address& requestedIp,
	const Ipv4Address& serverId)
{
	Dhcp message = clientMessage(mac, transactionId, MessageType::Request);
	message.flags = FLAG_BROADCAST;
	const uint8_t maxSize[] = {MAX_MESSAGE_SIZE >> 8, MAX_MESSAGE_SIZE & 0xFF};
	message.setOption(Option::MaxMessageSize, maxSize);
	message.setOption(Option::RequestedIp, requestedIp);
	message.setOption(Option::ServerId, serverId);
	message.setOption(Option::ParameterRequestList, REQUESTED_PARAMETERS);
	return message;
}

Dhcp Dhcp::renew(const MacAddress& mac, const uint32_t transactionId, const Ipv4Address& currentIp)
{
	Dhcp message = clientMessage(mac, transactionId, MessageType::Request);
	message.clientIp = currentIp;
	const uint8_t maxSize[] = {MAX_MESSAGE_SIZE >> 8, MAX_MESSAGE_SIZE & 0xFF};
	message.setOption(Option::MaxMessageSize, maxSize);
	message.setOption(Option::ParameterRequestList, REQUESTED_PARAMETERS);
	return message;
}

Dhcp Dhcp::release(const MacAddress& mac, const uint32_t transactionId, const Ipv4Address& ip,
	const Ipv4Address& serverId)
{
	Dhcp message = clientMessage(mac, transactionId, MessageType::Release);
	message.clientIp = ip;
	message.setOption(Option::ServerId, serverId);
	return message;
}

std::optional<Dhcp::MessageType> Dhcp::messageType() const
{
	const auto data = option(Option::MessageType);
	if (!data || data->size() != 1)
		return std::nullopt;
	return static_cast<MessageType>((*data)[0]);
}

std::optional<std::span<const uint8_t>> Dhcp::option(const Option code) const
{
	const auto it = std::ranges::find(options, static_cast<uint8_t>(code), &OptionEntry::code);
	if (it == options.end())
		return std::nullopt;
	return std::span<const uint8_t>(it->data);
}

std::optional<Ipv4Address> Dhcp::ipOption(const Option code) const
{
	const auto data = option(code);
	if (!data || data->size() < 4)
		return std::nullopt;
	return Ipv4Address{(*data)[0], (*data)[1], (*data)[2], (*data)[3]};
}

std::vector<Ipv4Address> Dhcp::ipListOption(const Option code) const
{
	std::vector<Ipv4Address> out;
	if (const auto data = option(code))
		for (size_t i = 0; i + 4 <= data->size(); i += 4)
			out.push_back({(*data)[i], (*data)[i + 1], (*data)[i + 2], (*data)[i + 3]});
	return out;
}

std::optional<uint32_t> Dhcp::uint32Option(const Option code) const
{
	const auto data = option(code);
	if (!data || data->size() != 4)
		return std::nullopt;
	ByteReader r(*data);
	return r.be32();
}

void Dhcp::setOption(const Option code, const std::span<const uint8_t> data)
{
	if (data.size() > 255)
		throw std::invalid_argument("DHCP option longer than 255 bytes");
	const auto it = std::ranges::find(options, static_cast<uint8_t>(code), &OptionEntry::code);
	if (it != options.end())
		it->data.assign(data.begin(), data.end());
	else
		options.push_back({static_cast<uint8_t>(code), {data.begin(), data.end()}});
}

std::vector<uint8_t> Dhcp::build() const
{
	std::vector<uint8_t> out;
	out.reserve(MIN_MESSAGE_LENGTH + 64);
	ByteWriter w(out);
	w.u8(static_cast<uint8_t>(op));
	w.u8(HARDWARE_ETHERNET);
	w.u8(HARDWARE_LENGTH);
	w.u8(hops);
	w.be32(transactionId);
	w.be16(seconds);
	w.be16(flags);
	w.bytes(clientIp);
	w.bytes(yourIp);
	w.bytes(serverIp);
	w.bytes(relayIp);
	w.mac(clientMac);
	w.zeros(CHADDR_LENGTH - clientMac.size());
	w.zeros(SNAME_LENGTH + FILE_LENGTH);
	w.be32(MAGIC_COOKIE);
	for (const OptionEntry& entry : options)
	{
		w.u8(entry.code);
		w.u8(static_cast<uint8_t>(entry.data.size()));
		w.bytes(entry.data);
	}
	w.u8(static_cast<uint8_t>(Option::End));
	if (out.size() < MIN_MESSAGE_LENGTH)
		w.zeros(MIN_MESSAGE_LENGTH - out.size());
	return out;
}

std::optional<Dhcp> Dhcp::parse(const std::span<const uint8_t> data)
{
	if (data.size() < FIXED_LENGTH + 4)
		return std::nullopt;
	ByteReader r(data);
	Dhcp message;
	message.op = static_cast<Op>(r.u8());
	const uint8_t hardware = r.u8();
	const uint8_t hardwareLength = r.u8();
	message.hops = r.u8();
	message.transactionId = r.be32();
	message.seconds = r.be16();
	message.flags = r.be16();
	for (Ipv4Address* address : {&message.clientIp, &message.yourIp, &message.serverIp, &message.relayIp})
	{
		const auto bytes = r.bytes(4);
		std::copy(bytes.begin(), bytes.end(), address->begin());
	}
	message.clientMac = r.mac();
	r.skip(CHADDR_LENGTH - HARDWARE_LENGTH + SNAME_LENGTH + FILE_LENGTH);
	const uint32_t cookie = r.be32();
	if (!r.ok() || hardware != HARDWARE_ETHERNET || hardwareLength != HARDWARE_LENGTH || cookie != MAGIC_COOKIE ||
		(message.op != Op::Request && message.op != Op::Reply))
		return std::nullopt;

	while (r.remaining() > 0)
	{
		const uint8_t code = r.u8();
		if (code == static_cast<uint8_t>(Option::End))
			break;
		if (code == static_cast<uint8_t>(Option::Pad))
			continue;
		const uint8_t length = r.u8();
		const auto value = r.bytes(length);
		if (!r.ok())
			return std::nullopt; // option runs past the end
		message.options.push_back({code, {value.begin(), value.end()}});
	}
	return message;
}

} // namespace Application
