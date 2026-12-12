#include "Wifi/Control/Control.h"

namespace Wifi
{

// The PS-Poll duration field holds the AID with the two top bits set
constexpr uint16_t AID_FLAGS = 0xC000;

static MacHeader controlHeader(const ControlSubtype subtype, const uint16_t duration, const MacAddress& receiver,
	const MacAddress& transmitter = {})
{
	MacHeader header;
	header.frameControl = FrameControl(subtype);
	header.duration = duration;
	header.addr1 = receiver;
	header.addr2 = transmitter;
	return header;
}

static std::vector<uint8_t> buildHeaderOnly(const MacHeader& header)
{
	std::vector<uint8_t> out;
	out.reserve(header.length());
	ByteWriter w(out);
	header.write(w);
	return out;
}

/*-----*/
/* ACK */
/*-----*/

std::vector<uint8_t> Control::Ack::build() const
{
	return buildHeaderOnly(controlHeader(ControlSubtype::Ack, duration, receiver));
}

std::optional<Control::Ack> Control::Ack::parse(const Frame& frame)
{
	if (!frame.is(ControlSubtype::Ack))
		return std::nullopt;
	return Ack{frame.header().duration, frame.header().addr1};
}

/*-----*/
/* CTS */
/*-----*/

std::vector<uint8_t> Control::Cts::build() const
{
	return buildHeaderOnly(controlHeader(ControlSubtype::Cts, duration, receiver));
}

std::optional<Control::Cts> Control::Cts::parse(const Frame& frame)
{
	if (!frame.is(ControlSubtype::Cts))
		return std::nullopt;
	return Cts{frame.header().duration, frame.header().addr1};
}

/*-----*/
/* RTS */
/*-----*/

std::vector<uint8_t> Control::Rts::build() const
{
	return buildHeaderOnly(controlHeader(ControlSubtype::Rts, duration, receiver, transmitter));
}

std::optional<Control::Rts> Control::Rts::parse(const Frame& frame)
{
	if (!frame.is(ControlSubtype::Rts))
		return std::nullopt;
	return Rts{frame.header().duration, frame.header().addr1, frame.header().addr2};
}

/*---------*/
/* PS-POLL */
/*---------*/

std::vector<uint8_t> Control::PsPoll::build() const
{
	return buildHeaderOnly(controlHeader(ControlSubtype::PsPoll, static_cast<uint16_t>(aid | AID_FLAGS), bssid,
		transmitter));
}

std::optional<Control::PsPoll> Control::PsPoll::parse(const Frame& frame)
{
	if (!frame.is(ControlSubtype::PsPoll))
		return std::nullopt;
	return PsPoll{static_cast<uint16_t>(frame.header().duration & ~AID_FLAGS), frame.header().addr1,
		frame.header().addr2};
}

/*-------------------*/
/* BLOCK ACK REQUEST */
/*-------------------*/

Control::BlockAckRequest Control::BlockAckRequest::create(const MacAddress& receiver, const MacAddress& transmitter,
	const uint8_t tid, const uint16_t startingSequence)
{
	BlockAckRequest request;
	request.receiver = receiver;
	request.transmitter = transmitter;
	request.control = static_cast<uint16_t>(BlockAckControl::CompressedBitmap | (tid & 0x0F) << BlockAckControl::TID_SHIFT);
	request.startingSequence.sequence = startingSequence;
	return request;
}

std::vector<uint8_t> Control::BlockAckRequest::build() const
{
	const MacHeader header = controlHeader(ControlSubtype::BlockAckReq, duration, receiver, transmitter);
	std::vector<uint8_t> out;
	out.reserve(header.length() + 4);
	ByteWriter w(out);
	header.write(w);
	w.le16(control);
	w.le16(startingSequence.pack());
	return out;
}

std::optional<Control::BlockAckRequest> Control::BlockAckRequest::parse(const Frame& frame)
{
	if (!frame.is(ControlSubtype::BlockAckReq))
		return std::nullopt;
	ByteReader r(frame.body());
	BlockAckRequest request;
	request.duration = frame.header().duration;
	request.receiver = frame.header().addr1;
	request.transmitter = frame.header().addr2;
	request.control = r.le16();
	request.startingSequence = SequenceControl::unpack(r.le16());
	if (!r.ok())
		return std::nullopt;
	return request;
}

/*-----------*/
/* BLOCK ACK */
/*-----------*/

Control::BlockAck Control::BlockAck::create(const MacAddress& receiver, const MacAddress& transmitter,
	const uint8_t tid, const uint16_t startingSequence, const uint64_t bitmap)
{
	BlockAck ack;
	ack.receiver = receiver;
	ack.transmitter = transmitter;
	ack.control = static_cast<uint16_t>(BlockAckControl::CompressedBitmap | (tid & 0x0F) << BlockAckControl::TID_SHIFT);
	ack.startingSequence.sequence = startingSequence;
	for (size_t i = 0; i < 8; i++)
		ack.bitmap[i] = static_cast<uint8_t>(bitmap >> (8 * i));
	return ack;
}

bool Control::BlockAck::acknowledged(const uint16_t offset) const
{
	if (offset >= bitmap.size() * 8)
		return false;
	return (bitmap[offset / 8] >> (offset % 8) & 1) != 0;
}

std::vector<uint8_t> Control::BlockAck::build() const
{
	const MacHeader header = controlHeader(ControlSubtype::BlockAck, duration, receiver, transmitter);
	std::vector<uint8_t> out;
	out.reserve(header.length() + 4 + bitmap.size());
	ByteWriter w(out);
	header.write(w);
	w.le16(control);
	w.le16(startingSequence.pack());
	w.bytes(bitmap);
	return out;
}

std::optional<Control::BlockAck> Control::BlockAck::parse(const Frame& frame)
{
	if (!frame.is(ControlSubtype::BlockAck))
		return std::nullopt;
	ByteReader r(frame.body());
	BlockAck ack;
	ack.duration = frame.header().duration;
	ack.receiver = frame.header().addr1;
	ack.transmitter = frame.header().addr2;
	ack.control = r.le16();
	ack.startingSequence = SequenceControl::unpack(r.le16());
	if (!r.ok())
		return std::nullopt;
	// Compressed: 8 bytes. Basic (old): 128 bytes. Multi-TID and others: kept as is.
	const auto rest = r.rest();
	ack.bitmap.assign(rest.begin(), rest.end());
	return ack;
}

} // namespace Wifi
