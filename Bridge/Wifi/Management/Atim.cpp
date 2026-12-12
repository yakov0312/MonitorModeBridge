#include "Wifi/Management/Atim.h"

namespace Wifi
{

Atim Atim::create(const MacAddress& receiver, const MacAddress& transmitter, const MacAddress& bssid)
{
	Atim atim;
	atim.header = MacHeader::management(ManagementSubtype::Atim, receiver, transmitter, bssid);
	return atim;
}

std::vector<uint8_t> Atim::build() const
{
	std::vector<uint8_t> out;
	out.reserve(length());
	ByteWriter w(out);
	header.write(w);
	return out;
}

std::optional<Atim> Atim::parse(const Frame& frame)
{
	if (!frame.is(ManagementSubtype::Atim))
		return std::nullopt;
	Atim atim;
	atim.header = frame.header();
	return atim;
}

} // namespace Wifi
