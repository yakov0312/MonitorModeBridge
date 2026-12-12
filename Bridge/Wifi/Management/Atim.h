// ATIM (Announcement Traffic Indication Message): in an IBSS (ad hoc)
// network, tells a sleeping station to stay awake for buffered frames.
// The frame body is empty.

#pragma once

#include "Wifi/Core/Frame.h"

namespace Wifi
{

class Atim
{
public:
	MacHeader header = MacHeader::management(ManagementSubtype::Atim, {}, {}, {});

	static Atim create(const MacAddress& receiver, const MacAddress& transmitter, const MacAddress& bssid);

	[[nodiscard]] size_t length() const { return header.length(); }
	[[nodiscard]] std::vector<uint8_t> build() const;
	static std::optional<Atim> parse(const Frame& frame);
};

} // namespace Wifi
