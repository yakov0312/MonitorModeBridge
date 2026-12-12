// MacHeaderView: typed access to the fixed part of a built frame's header
// (the first 24 bytes), without parsing or copying. Reads and writes go
// straight into the bytes, so the frame must outlive the view.
//
// The layout of those 24 bytes is the same for management and data frames:
//   frame control | duration | addr1 | addr2 | addr3 | sequence control

#pragma once

#include <algorithm>
#include <optional>
#include <span>

#include "Wifi/Core/Common.h"

namespace Wifi
{

class MacHeaderView
{
public:
	// nullopt when the bytes are too short for a header
	static std::optional<MacHeaderView> of(const std::span<uint8_t> frame)
	{
		if (frame.size() < MANAGEMENT_HEADER_LENGTH)
			return std::nullopt;

		return MacHeaderView(frame);
	}

	[[nodiscard]] FrameControl frameControl() const { return FrameControl::unpack(readLittleEndian(FRAME_CONTROL_OFFSET)); }
	[[nodiscard]] SequenceControl sequenceControl() const { return SequenceControl::unpack(readLittleEndian(SEQUENCE_CONTROL_OFFSET)); }

	// Keeps the fragment number
	void setSequence(const uint16_t sequence)
	{
		SequenceControl sequenceControl = this->sequenceControl();
		sequenceControl.sequence = sequence;
		writeLittleEndian(SEQUENCE_CONTROL_OFFSET, sequenceControl.pack());
	}

	[[nodiscard]] MacAddress receiver() const { return readAddress(RECEIVER_OFFSET); }       // addr1
	[[nodiscard]] MacAddress transmitter() const { return readAddress(TRANSMITTER_OFFSET); } // addr2
	[[nodiscard]] MacAddress bssid() const { return readAddress(BSSID_OFFSET); }             // addr3

private:
	static constexpr size_t FRAME_CONTROL_OFFSET = 0;
	static constexpr size_t RECEIVER_OFFSET = 4; // after frame control + duration
	static constexpr size_t TRANSMITTER_OFFSET = RECEIVER_OFFSET + MAC_LENGTH;
	static constexpr size_t BSSID_OFFSET = TRANSMITTER_OFFSET + MAC_LENGTH;
	static constexpr size_t SEQUENCE_CONTROL_OFFSET = BSSID_OFFSET + MAC_LENGTH;
	static constexpr unsigned BITS_PER_BYTE = 8;

	explicit MacHeaderView(const std::span<uint8_t> frame) : m_frame(frame) {}

	// 802.11 fields are little-endian on the air
	[[nodiscard]] uint16_t readLittleEndian(const size_t offset) const
	{
		return static_cast<uint16_t>(m_frame[offset] | m_frame[offset + 1] << BITS_PER_BYTE);
	}

	void writeLittleEndian(const size_t offset, const uint16_t value)
	{
		m_frame[offset] = static_cast<uint8_t>(value);
		m_frame[offset + 1] = static_cast<uint8_t>(value >> BITS_PER_BYTE);
	}

	[[nodiscard]] MacAddress readAddress(const size_t offset) const
	{
		MacAddress address{};
		std::copy_n(m_frame.begin() + static_cast<std::ptrdiff_t>(offset), MAC_LENGTH, address.begin());
		return address;
	}

	std::span<uint8_t> m_frame;
};

} // namespace Wifi
