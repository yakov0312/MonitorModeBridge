// ARP (RFC 826): finds the MAC address that belongs to an IPv4 address.
// Ethernet / IPv4 only (hardware type 1, protocol 0x0800).

#pragma once

#include "Protocols/Network/Ipv4Address.h"
#include "Wifi/Core/Common.h"

#include <vector>

namespace Link
{

using Wifi::ByteReader;
using Wifi::ByteWriter;
using Wifi::MacAddress;
using Network::Ipv4Address;

struct Arp
{
	static constexpr size_t LENGTH = 28;

	enum class Operation : uint16_t
	{
		Request = 1,
		Reply = 2,
	};

	Operation operation = Operation::Request;
	MacAddress senderMac{};
	Ipv4Address senderIp{};
	MacAddress targetMac{}; // all zero in a request
	Ipv4Address targetIp{};

	// "Who has targetIp? Tell senderIp" (send to the broadcast MAC)
	static Arp request(const MacAddress& senderMac, const Ipv4Address& senderIp, const Ipv4Address& targetIp);
	// Our answer to a request for one of our addresses
	[[nodiscard]] Arp reply(const MacAddress& ourMac) const;
	// Gratuitous ARP: announce our own address (e.g. after DHCP)
	static Arp announce(const MacAddress& mac, const Ipv4Address& ip);

	[[nodiscard]] bool isRequest() const { return operation == Operation::Request; }
	[[nodiscard]] std::vector<uint8_t> build() const;
	// Only Ethernet/IPv4 ARP packets
	static std::optional<Arp> parse(std::span<const uint8_t> data);
};

} // namespace Link
