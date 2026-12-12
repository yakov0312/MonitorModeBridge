// Data frames: what carries IP, ARP and EAPOL once connected.
//
// The body of an unencrypted data frame is an LLC/SNAP header (8 bytes)
// with the EtherType, followed by the packet (IPv4, ARP, EAPOL, ...). An
// encrypted frame's body is the CCMP/GCMP header + ciphertext (see Ccmp.h).

#pragma once

#include "Wifi/Core/Frame.h"

namespace Wifi
{

// LLC/SNAP: AA AA 03 00 00 00, then the EtherType (big endian)
namespace Llc
{
	constexpr size_t LENGTH = 8;
	constexpr std::array<uint8_t, 6> SNAP_PREFIX = {0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00};

	void write(ByteWriter& writer, uint16_t etherType);
	// EtherType of an LLC/SNAP header at the start of data
	std::optional<uint16_t> etherType(std::span<const uint8_t> data);
}

class Data
{
public:
	MacHeader header = MacHeader();
	std::vector<uint8_t> body; // LLC/SNAP + packet, or the encrypted body

	// Station -> AP (ToDS): addr1 = BSSID, addr2 = source (us), addr3 = final destination.
	// tid: send as QoS Data with this priority (0-7), what WMM/HT APs expect.
	static Data toAp(const MacAddress& bssid, const MacAddress& source, const MacAddress& destination,
		uint16_t etherType, std::span<const uint8_t> packet, std::optional<uint8_t> tid = std::nullopt);
	// AP -> station (FromDS): addr1 = destination, addr2 = BSSID, addr3 = original source
	static Data fromAp(const MacAddress& bssid, const MacAddress& source, const MacAddress& destination,
		uint16_t etherType, std::span<const uint8_t> packet, std::optional<uint8_t> tid = std::nullopt);
	// Null data frame (no body): tells the AP we are awake / going to sleep
	static Data null(const MacAddress& bssid, const MacAddress& station, bool powerSave,
		std::optional<uint8_t> tid = std::nullopt);

	[[nodiscard]] bool isQos() const { return header.qosControl.has_value(); }
	// QoS priority (TID), 0 for non-QoS frames
	[[nodiscard]] uint8_t tid() const { return isQos() ? *header.qosControl & 0x0F : 0; }
	[[nodiscard]] bool isProtected() const { return header.frameControl.isProtected(); }

	// From the LLC/SNAP header (nullopt for encrypted or non-SNAP bodies)
	[[nodiscard]] std::optional<uint16_t> etherType() const;
	// The packet after LLC/SNAP (empty if there is no LLC/SNAP header)
	[[nodiscard]] std::span<const uint8_t> packet() const;

	void setSequence(uint16_t sequence) { header.sequenceControl.sequence = sequence & 0x0FFF; }

	[[nodiscard]] size_t length() const { return header.length() + body.size(); }
	[[nodiscard]] std::vector<uint8_t> build() const;

	// Any data subtype (Data, QoS Data, Null, QoS Null, ...)
	static std::optional<Data> parse(const Frame& frame);
};

} // namespace Wifi
