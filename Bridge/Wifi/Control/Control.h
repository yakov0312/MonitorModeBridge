// Control frames: ACK, CTS, RTS, PS-Poll, Block Ack Request, Block Ack.
//
// Control frames have no sequence number and only one or two addresses.
// The card usually sends ACK/CTS/BlockAck itself; these are here for
// injecting them, and for reading the ones the AP sends.

#pragma once

#include "Wifi/Core/Frame.h"

namespace Wifi
{

class Control
{
public:
	// ACK: receiver only
	struct Ack
	{
		uint16_t duration = 0;
		MacAddress receiver{};

		static Ack create(const MacAddress& receiver) { return {0, receiver}; }
		[[nodiscard]] std::vector<uint8_t> build() const;
		static std::optional<Ack> parse(const Frame& frame);
	};

	// CTS: receiver only (a CTS-to-self has our own address)
	struct Cts
	{
		uint16_t duration = 0;
		MacAddress receiver{};

		static Cts create(const MacAddress& receiver, uint16_t duration) { return {duration, receiver}; }
		[[nodiscard]] std::vector<uint8_t> build() const;
		static std::optional<Cts> parse(const Frame& frame);
	};

	// RTS: reserves the medium for duration microseconds
	struct Rts
	{
		uint16_t duration = 0;
		MacAddress receiver{};
		MacAddress transmitter{};

		static Rts create(const MacAddress& receiver, const MacAddress& transmitter, uint16_t duration)
		{
			return {duration, receiver, transmitter};
		}
		[[nodiscard]] std::vector<uint8_t> build() const;
		static std::optional<Rts> parse(const Frame& frame);
	};

	// PS-Poll: a sleeping station asks the AP for one buffered frame. The
	// duration field carries the AID instead of a duration.
	struct PsPoll
	{
		uint16_t aid = 0;
		MacAddress bssid{};
		MacAddress transmitter{};

		static PsPoll create(const MacAddress& bssid, const MacAddress& transmitter, uint16_t aid)
		{
			return {aid, bssid, transmitter};
		}
		[[nodiscard]] std::vector<uint8_t> build() const;
		static std::optional<PsPoll> parse(const Frame& frame);
	};

	// BAR / BA control field bits
	struct BlockAckControl
	{
		static constexpr uint16_t NoAck = 1 << 0;            // BAR/BA Ack Policy
		static constexpr uint16_t MultiTid = 1 << 1;
		static constexpr uint16_t CompressedBitmap = 1 << 2;
		static constexpr uint16_t Gcr = 1 << 3;
		static constexpr uint8_t TID_SHIFT = 12;
	};

	// Block Ack Request: asks the receiver to send a Block Ack for one TID
	struct BlockAckRequest
	{
		uint16_t duration = 0;
		MacAddress receiver{};
		MacAddress transmitter{};
		uint16_t control = BlockAckControl::CompressedBitmap;
		SequenceControl startingSequence;

		// Compressed BAR for one TID
		static BlockAckRequest create(const MacAddress& receiver, const MacAddress& transmitter, uint8_t tid,
			uint16_t startingSequence);

		[[nodiscard]] uint8_t tid() const { return control >> BlockAckControl::TID_SHIFT; }
		[[nodiscard]] std::vector<uint8_t> build() const;
		static std::optional<BlockAckRequest> parse(const Frame& frame);
	};

	// Block Ack: which frames from startingSequence on were received. With a
	// compressed bitmap, bit n of the 8 bytes = sequence startingSequence + n.
	struct BlockAck
	{
		uint16_t duration = 0;
		MacAddress receiver{};
		MacAddress transmitter{};
		uint16_t control = BlockAckControl::CompressedBitmap;
		SequenceControl startingSequence;
		std::vector<uint8_t> bitmap = std::vector<uint8_t>(8, 0); // 8 bytes compressed, 128 basic

		// Compressed Block Ack for one TID
		static BlockAck create(const MacAddress& receiver, const MacAddress& transmitter, uint8_t tid,
			uint16_t startingSequence, uint64_t bitmap);

		[[nodiscard]] uint8_t tid() const { return control >> BlockAckControl::TID_SHIFT; }
		[[nodiscard]] bool isCompressed() const { return (control & BlockAckControl::CompressedBitmap) != 0; }
		// Was startingSequence + offset received? (compressed bitmap, offset 0-63)
		[[nodiscard]] bool acknowledged(uint16_t offset) const;
		[[nodiscard]] std::vector<uint8_t> build() const;
		static std::optional<BlockAck> parse(const Frame& frame);
	};
};

} // namespace Wifi
