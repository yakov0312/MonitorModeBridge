#include "Wifi/Management/Action.h"

namespace Wifi
{

Action Action::create(const MacAddress& receiver, const MacAddress& transmitter, const MacAddress& bssid,
	const ActionCategory category, const uint8_t action, const std::span<const uint8_t> body, const bool noAck)
{
	Action frame;
	frame.header = MacHeader::management(noAck ? ManagementSubtype::ActionNoAck : ManagementSubtype::Action, receiver,
		transmitter, bssid);
	frame.category = category;
	frame.action = action;
	frame.body.assign(body.begin(), body.end());
	return frame;
}

Action Action::saQuery(const MacAddress& receiver, const MacAddress& transmitter, const MacAddress& bssid,
	const uint8_t action, const uint16_t transactionId)
{
	// The transaction id is two opaque bytes, copied as they are
	const uint8_t id[] = {static_cast<uint8_t>(transactionId & 0xFF), static_cast<uint8_t>(transactionId >> 8)};
	return create(receiver, transmitter, bssid, ActionCategory::SaQuery, action, id);
}

std::vector<uint8_t> Action::build() const
{
	std::vector<uint8_t> out;
	out.reserve(length());
	ByteWriter w(out);
	header.write(w);
	w.u8(static_cast<uint8_t>(category));
	w.u8(action);
	w.bytes(body);
	return out;
}

std::optional<Action> Action::parse(const Frame& frame)
{
	if (!frame.is(ManagementSubtype::Action) && !frame.is(ManagementSubtype::ActionNoAck))
		return std::nullopt;
	ByteReader r(frame.body());
	Action action;
	action.header = frame.header();
	action.category = static_cast<ActionCategory>(r.u8());
	action.action = r.u8();
	if (!r.ok())
		return std::nullopt;
	const auto rest = r.rest();
	action.body.assign(rest.begin(), rest.end());
	return action;
}

} // namespace Wifi
