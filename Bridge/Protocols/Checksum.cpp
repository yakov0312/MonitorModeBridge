#include "Checksum.h"

namespace Protocols
{

uint32_t checksumAdd(const std::span<const uint8_t> data, uint32_t sum)
{
	size_t i = 0;
	for (; i + 1 < data.size(); i += 2)
		sum += static_cast<uint32_t>(data[i] << 8 | data[i + 1]);
	if (i < data.size())
		sum += static_cast<uint32_t>(data[i] << 8); // odd length: pad with a zero byte
	return sum;
}

uint16_t checksum(const std::span<const uint8_t> data, const uint32_t initial)
{
	uint32_t sum = checksumAdd(data, initial);
	while (sum >> 16)
		sum = (sum & 0xFFFF) + (sum >> 16);
	return static_cast<uint16_t>(~sum);
}

} // namespace Protocols
