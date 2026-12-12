#include "Wifi/Data/Data.h"

#include <algorithm>

namespace Wifi
{

void Llc::write(ByteWriter& writer, const uint16_t etherType)
{
	writer.bytes(SNAP_PREFIX);
	writer.be16(etherType);
}

std::optional<uint16_t> Llc::etherType(const std::span<const uint8_t> data)
{
	if (data.size() < LENGTH || !std::equal(SNAP_PREFIX.begin(), SNAP_PREFIX.end(), data.begin()))
		return std::nullopt;
	return static_cast<uint16_t>(data[6] << 8 | data[7]);
}

static MacHeader dataHeader(const bool qos, const uint8_t subtypeFlags, const uint8_t frameFlags,
	const std::optional<uint8_t> tid)
{
	MacHeader header;
	const auto subtype = static_cast<uint8_t>((qos ? static_cast<uint8_t>(DataSubtype::QosData) : 0) | subtypeFlags);
	header.frameControl = FrameControl(FrameType::Data, subtype, frameFlags);
	if (qos)
		header.qosControl = static_cast<uint16_t>(tid.value_or(0) & 0x07);
	return header;
}

static std::vector<uint8_t> llcBody(const uint16_t etherType, const std::span<const uint8_t> packet)
{
	std::vector<uint8_t> body;
	body.reserve(Llc::LENGTH + packet.size());
	ByteWriter w(body);
	Llc::write(w, etherType);
	w.bytes(packet);
	return body;
}

Data Data::toAp(const MacAddress& bssid, const MacAddress& source, const MacAddress& destination,
	const uint16_t etherType, const std::span<const uint8_t> packet, const std::optional<uint8_t> tid)
{
	Data data;
	data.header = dataHeader(tid.has_value(), 0, FrameFlag::ToDs, tid);
	data.header.addr1 = bssid;
	data.header.addr2 = source;
	data.header.addr3 = destination;
	data.body = llcBody(etherType, packet);
	return data;
}

Data Data::fromAp(const MacAddress& bssid, const MacAddress& source, const MacAddress& destination,
	const uint16_t etherType, const std::span<const uint8_t> packet, const std::optional<uint8_t> tid)
{
	Data data;
	data.header = dataHeader(tid.has_value(), 0, FrameFlag::FromDs, tid);
	data.header.addr1 = destination;
	data.header.addr2 = bssid;
	data.header.addr3 = source;
	data.body = llcBody(etherType, packet);
	return data;
}

Data Data::null(const MacAddress& bssid, const MacAddress& station, const bool powerSave,
	const std::optional<uint8_t> tid)
{
	// Null = subtype 4, QoS Null = 12 (QoS bit | 4)
	constexpr uint8_t NO_DATA = static_cast<uint8_t>(DataSubtype::Null);
	const uint8_t flags = FrameFlag::ToDs | (powerSave ? FrameFlag::PowerManagement : 0);

	Data data;
	data.header = dataHeader(tid.has_value(), NO_DATA, flags, tid);
	data.header.addr1 = bssid;
	data.header.addr2 = station;
	data.header.addr3 = bssid;
	return data;
}

std::optional<uint16_t> Data::etherType() const
{
	if (isProtected())
		return std::nullopt;
	return Llc::etherType(body);
}

std::span<const uint8_t> Data::packet() const
{
	if (!etherType())
		return {};
	return std::span(body).subspan(Llc::LENGTH);
}

std::vector<uint8_t> Data::build() const
{
	std::vector<uint8_t> out;
	out.reserve(length());
	ByteWriter w(out);
	header.write(w);
	w.bytes(body);
	return out;
}

std::optional<Data> Data::parse(const Frame& frame)
{
	if (frame.type() != FrameType::Data)
		return std::nullopt;
	Data data;
	data.header = frame.header();
	const auto body = frame.body();
	data.body.assign(body.begin(), body.end());
	return data;
}

} // namespace Wifi
