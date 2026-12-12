// DHCP (RFC 2131 / 2132): getting an IP address after connecting.
//
// The client exchange is Discover -> Offer -> Request -> Ack: broadcast a
// Discover from 0.0.0.0:68 to 255.255.255.255:67, take an Offer, Request the
// offered address from that server, and use it once the Ack arrives.

#pragma once

#include "Protocols/Network/Ipv4Address.h"
#include "Wifi/Core/Common.h"

#include <vector>

namespace Application
{

using Wifi::ByteReader;
using Wifi::ByteWriter;
using Wifi::MacAddress;
using Network::Ipv4Address;

struct Dhcp
{
	static constexpr uint16_t SERVER_PORT = 67;
	static constexpr uint16_t CLIENT_PORT = 68;
	// Ask the server to broadcast its answers (we have no IP to receive unicast)
	static constexpr uint16_t FLAG_BROADCAST = 0x8000;

	enum class Op : uint8_t
	{
		Request = 1, // client -> server (BOOTREQUEST)
		Reply = 2,   // server -> client (BOOTREPLY)
	};

	enum class MessageType : uint8_t
	{
		Discover = 1,
		Offer = 2,
		Request = 3,
		Decline = 4,
		Ack = 5,
		Nak = 6,
		Release = 7,
		Inform = 8,
	};

	// RFC 2132 option codes
	enum class Option : uint8_t
	{
		Pad = 0,
		SubnetMask = 1,
		Router = 3,
		DnsServer = 6,
		HostName = 12,
		DomainName = 15,
		InterfaceMtu = 26,
		BroadcastAddress = 28,
		RequestedIp = 50,
		LeaseTime = 51,
		MessageType = 53,
		ServerId = 54,
		ParameterRequestList = 55,
		MaxMessageSize = 57,
		RenewalTime = 58,
		RebindingTime = 59,
		ClientId = 61,
		End = 255,
	};

	struct OptionEntry
	{
		uint8_t code = 0;
		std::vector<uint8_t> data;
	};

	Op op = Op::Request;
	uint8_t hops = 0;
	uint32_t transactionId = 0; // xid: matches replies to our requests
	uint16_t seconds = 0;
	uint16_t flags = 0;
	Ipv4Address clientIp{}; // ciaddr: our address when renewing
	Ipv4Address yourIp{};   // yiaddr: the address the server gives us
	Ipv4Address serverIp{}; // siaddr
	Ipv4Address relayIp{};  // giaddr
	MacAddress clientMac{}; // chaddr
	std::vector<OptionEntry> options; // in order, without Pad / End

	// Discover: broadcast, asks for the usual parameters
	static Dhcp discover(const MacAddress& mac, uint32_t transactionId);
	// Request: accept an offer (selecting: requested IP + server id)
	static Dhcp request(const MacAddress& mac, uint32_t transactionId, const Ipv4Address& requestedIp,
		const Ipv4Address& serverId);
	// Renew / rebind: extend the lease of the address we already have (clientIp set,
	// no RequestedIp / ServerId options, unlike request())
	static Dhcp renew(const MacAddress& mac, uint32_t transactionId, const Ipv4Address& currentIp);
	// Release: give the address back
	static Dhcp release(const MacAddress& mac, uint32_t transactionId, const Ipv4Address& ip,
		const Ipv4Address& serverId);

	[[nodiscard]] std::optional<MessageType> messageType() const;
	[[nodiscard]] std::optional<std::span<const uint8_t>> option(Option code) const;
	[[nodiscard]] std::optional<Ipv4Address> ipOption(Option code) const;
	// Router, DNS server: a list of addresses
	[[nodiscard]] std::vector<Ipv4Address> ipListOption(Option code) const;
	// Lease / renewal / rebinding time in seconds
	[[nodiscard]] std::optional<uint32_t> uint32Option(Option code) const;

	[[nodiscard]] std::optional<Ipv4Address> subnetMask() const { return ipOption(Option::SubnetMask); }
	[[nodiscard]] std::optional<Ipv4Address> serverId() const { return ipOption(Option::ServerId); }
	[[nodiscard]] std::vector<Ipv4Address> routers() const { return ipListOption(Option::Router); }
	[[nodiscard]] std::vector<Ipv4Address> dnsServers() const { return ipListOption(Option::DnsServer); }
	[[nodiscard]] std::optional<uint32_t> leaseTime() const { return uint32Option(Option::LeaseTime); }

	// Replaces the option if present, appends it otherwise
	void setOption(Option code, std::span<const uint8_t> data);

	// BOOTP fixed part + magic cookie + options + End, padded to 300 bytes
	// (the BOOTP minimum some servers insist on)
	[[nodiscard]] std::vector<uint8_t> build() const;
	// Checks the magic cookie; tolerates a missing End option
	static std::optional<Dhcp> parse(std::span<const uint8_t> data);
};

} // namespace Application
