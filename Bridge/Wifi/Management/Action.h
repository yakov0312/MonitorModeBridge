// Action frames: a category, an action code and a category-specific body.
// Used for Block Ack setup (ADDBA), SA Query (PMF), spectrum management,
// radio measurement, BSS transition and more.

#pragma once

#include "Wifi/Core/Frame.h"

namespace Wifi
{

// 802.11-2020 table 9-51
enum class ActionCategory : uint8_t
{
	SpectrumManagement = 0,
	Qos = 1,
	BlockAck = 3,
	Public = 4,
	RadioMeasurement = 5,
	FastBssTransition = 6,
	Ht = 7,
	SaQuery = 8,
	ProtectedDualOfPublic = 9,
	Wnm = 10,
	UnprotectedWnm = 11,
	Tdls = 12,
	Mesh = 13,
	Multihop = 14,
	SelfProtected = 15,
	Dmg = 16,
	Fst = 18,
	RobustAvStreaming = 19,
	UnprotectedDmg = 20,
	Vht = 21,
	UnprotectedS1g = 22,
	S1g = 23,
	FlowControl = 24,
	ControlResponseMcsNegotiation = 25,
	Fils = 26,
	VendorSpecificProtected = 126,
	VendorSpecific = 127,
};

// Action codes of the categories a station deals with most
namespace BlockAckAction
{
	constexpr uint8_t AddbaRequest = 0;
	constexpr uint8_t AddbaResponse = 1;
	constexpr uint8_t Delba = 2;
}

namespace SaQueryAction
{
	constexpr uint8_t Request = 0;
	constexpr uint8_t Response = 1;
}

class Action
{
public:
	static constexpr size_t FIXED_LENGTH = 2; // category + action

	MacHeader header = MacHeader::management(ManagementSubtype::Action, {}, {}, {});
	ActionCategory category = ActionCategory::Public;
	uint8_t action = 0;
	std::vector<uint8_t> body; // everything after the action code

	// noAck: "Action No Ack" subtype, the receiver does not ACK it
	static Action create(const MacAddress& receiver, const MacAddress& transmitter, const MacAddress& bssid,
		ActionCategory category, uint8_t action, std::span<const uint8_t> body = {}, bool noAck = false);

	// SA Query (protected management frames): the AP checks we are still
	// there; answer a request with a response carrying the same transaction id
	static Action saQuery(const MacAddress& receiver, const MacAddress& transmitter, const MacAddress& bssid,
		uint8_t action, uint16_t transactionId);

	[[nodiscard]] bool isNoAck() const { return header.frameControl.is(ManagementSubtype::ActionNoAck); }
	[[nodiscard]] size_t length() const { return header.length() + FIXED_LENGTH + body.size(); }
	[[nodiscard]] std::vector<uint8_t> build() const;

	// Accepts Action and Action No Ack frames
	static std::optional<Action> parse(const Frame& frame);
};

} // namespace Wifi
