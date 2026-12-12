#include "Wifi/Management/TimingAdvertisement.h"

namespace Wifi
{

TimingAdvertisement TimingAdvertisement::create(const MacAddress& receiver, const MacAddress& transmitter,
	const MacAddress& bssid)
{
	TimingAdvertisement frame;
	frame.header = MacHeader::management(ManagementSubtype::TimeAdv, receiver, transmitter, bssid);
	frame.timestamp = currentTimestamp();
	return frame;
}

std::vector<uint8_t> TimingAdvertisement::build() const
{
	std::vector<uint8_t> out;
	out.reserve(length());
	ByteWriter w(out);
	header.write(w);
	w.le64(timestamp);
	w.le16(capabilities);
	tags.write(w);
	return out;
}

std::optional<TimingAdvertisement> TimingAdvertisement::parse(const Frame& frame)
{
	if (!frame.is(ManagementSubtype::TimeAdv))
		return std::nullopt;
	ByteReader r(frame.body());
	TimingAdvertisement result;
	result.header = frame.header();
	result.timestamp = r.le64();
	result.capabilities = r.le16();
	if (!r.ok())
		return std::nullopt;
	result.tags = Tags::parse(r.rest());
	return result;
}

} // namespace Wifi
