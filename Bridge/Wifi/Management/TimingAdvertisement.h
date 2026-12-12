// Timing Advertisement: an AP announces its time (TSF) to stations that are
// not associated (802.11p / OCB). Body: timestamp, capabilities, then
// elements (Country, Power Constraint, Time Advertisement, ...).

#pragma once

#include "Wifi/Core/Frame.h"
#include "Wifi/Core/Tags.h"

namespace Wifi
{

class TimingAdvertisement
{
public:
	static constexpr size_t FIXED_LENGTH = 10; // timestamp (8) + capabilities (2)

	MacHeader header = MacHeader::management(ManagementSubtype::TimeAdv, BROADCAST, {}, {});
	uint64_t timestamp = 0;
	uint16_t capabilities = DEFAULT_AP_CAPABILITIES;
	Tags tags;

	// Current time as the timestamp
	static TimingAdvertisement create(const MacAddress& receiver, const MacAddress& transmitter,
		const MacAddress& bssid);

	[[nodiscard]] size_t length() const { return header.length() + FIXED_LENGTH + tags.length(); }
	[[nodiscard]] std::vector<uint8_t> build() const;
	static std::optional<TimingAdvertisement> parse(const Frame& frame);
};

} // namespace Wifi
