// Checks the C++ Wifi classes:
//  1. generated frames are byte-for-byte what libwifi produced (recorded below)
//  2. every frame of a capture parses to what libwifi parsed (recorded in
//     Tests/WifiConnectionSniff.expected, one line per frame)
//  3. builders and parsers libwifi did not have
//  4. control / action / data frames, CCMP/GCMP and the network layer:
//     expected bytes were checked with Wireshark (tshark), the encryption
//     against the IEEE 802.11 test vectors
//
//   ./WifiTests [capture.pcapng] [capture.expected]
//
// The expected values were recorded from libwifi before it was removed from
// the project, so these tests still prove the replacement matches it.

#include <Wifi/Wifi.h>
#include "Protocols/Checksum.h"
#include "Protocols/Link/Arp.h"
#include "Protocols/Link/EtherType.h"
#include "Protocols/Network/Icmp.h"
#include "Protocols/Transport/Udp.h"
#include "Protocols/Application/Dhcp.h"
#include <Constants/WifiDefenitions.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>

#include <pcap/pcap.h>

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond, what)                                                         \
	do                                                                            \
	{                                                                             \
		g_checks++;                                                               \
		if (!(cond))                                                              \
		{                                                                         \
			g_failures++;                                                         \
			std::cerr << "FAIL " << __LINE__ << ": " << what << std::endl;        \
		}                                                                         \
	} while (0)

static std::string hex(std::span<const uint8_t> data)
{
	std::string out;
	char buf[4];
	for (uint8_t b : data)
	{
		std::snprintf(buf, sizeof(buf), "%02x", b);
		out += buf;
	}
	return out;
}

static void checkBytes(const std::vector<uint8_t>& ours, const std::vector<uint8_t>& theirs, const std::string& what)
{
	CHECK(ours == theirs, what << "\n  ours:     " << hex(ours) << "\n  expected: " << hex(theirs));
}

static const uint8_t AP[6] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
static const uint8_t STA[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee};
static const Wifi::MacAddress AP_MAC = Wifi::toMac(AP);
static const Wifi::MacAddress STA_MAC = Wifi::toMac(STA);

static std::vector<uint8_t> unhex(std::string_view text)
{
	std::vector<uint8_t> out;
	for (size_t i = 0; i + 1 < text.size(); i += 2)
		out.push_back(static_cast<uint8_t>(std::stoi(std::string(text.substr(i, 2)), nullptr, 16)));
	return out;
}

/*------------*/
/* GENERATORS */
/*------------*/

// What libwifi generated for the same calls (libwifi_create_* + libwifi_dump_*)
static void testGenerators()
{
	// Probe request, as ApJoiner::getNetworkInfo builds it
	{
		auto ours = Wifi::Probe::Request::create(STA_MAC, "HomeNet", 1).build();
		checkBytes(ours, unhex("40000000ffffffffffff02aabbccddeeffffffffffff00000007486f6d654e6574030101"), "probe request");
		CHECK(ours.back() == 1, "probe request: channel is the last byte");
	}

	// Authentication, as ApJoiner::authenticateNetwork builds it
	checkBytes(Wifi::Auth::create(AP_MAC, STA_MAC, AP_MAC).build(),
		unhex("b000000010203040506002aabbccddee1020304050600000000001000000"), "auth");

	// Association request with rates + RSN, as associateNetwork builds it
	{
		const std::vector<uint8_t> rates = {0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24};
		const auto expected = unhex("0000000010203040506002aabbccddee1020304050600000010001000007486f6d654e6574030106010882848b"
			"960c12182430140100000fac040100000fac040100000fac000000");
		auto request = Wifi::Assoc::Request::create(AP_MAC, STA_MAC, AP_MAC, "HomeNet", 6);
		request.tags.add(Wifi::TagNumber::SupportedRates, rates);
		request.tags.add(Wifi::TagNumber::Rsn, std::span<const uint8_t>(RSN_WPA2, RSN_INFO_SIZE));
		checkBytes(request.build(), expected, "assoc request");
		CHECK(request.length() == expected.size(), "assoc request length");
	}

	// Reassociation request
	{
		const uint8_t oldAp[6] = {1, 2, 3, 4, 5, 6};
		auto ours = Wifi::Assoc::Request::createReassoc(AP_MAC, STA_MAC, AP_MAC, Wifi::toMac(oldAp), "HomeNet", 11).build();
		checkBytes(ours, unhex("2000000010203040506002aabbccddee1020304050600000010001000102030405060007486f6d654e657403010b"),
			"reassoc request");
	}

	// Association response
	checkBytes(Wifi::Assoc::Response::create(STA_MAC, AP_MAC, AP_MAC, 6).build(),
		unhex("1000000002aabbccddee1020304050601020304050600000010000000000030106010882848b962430486c"), "assoc response");

	// Beacon and probe response (fixed timestamp)
	{
		auto ours = Wifi::Beacon::create(Wifi::BROADCAST, AP_MAC, AP_MAC, "HomeNet", 6);
		ours.fixed.timestamp = 0x1122334455667788ULL;
		checkBytes(ours.build(),
			unhex("80000000ffffffffffff10203040506010203040506000008877665544332211640001000007486f6d654e6574030106"), "beacon");
	}
	{
		auto ours = Wifi::Probe::Response::create(STA_MAC, AP_MAC, AP_MAC, "HomeNet", 6);
		ours.fixed.timestamp = 42;
		checkBytes(ours.build(),
			unhex("5000000002aabbccddee10203040506010203040506000002a00000000000000640001000007486f6d654e6574030106"),
			"probe response");
	}

	// Deauthentication / disassociation
	checkBytes(Wifi::Auth::Deauth::create(AP_MAC, STA_MAC, AP_MAC, Wifi::ReasonCode::StaLeaving).build(),
		unhex("c000000010203040506002aabbccddee10203040506000002400"), "deauth");
	checkBytes(Wifi::Auth::Deauth::create(AP_MAC, STA_MAC, AP_MAC, Wifi::ReasonCode::StaLeavingBss, true).build(),
		unhex("a000000010203040506002aabbccddee10203040506000000800"), "disassoc");

	// Radiotap header, as Radio::sendPacket builds it
	const std::pair<uint8_t, const char*> radiotap[] = {
		{1, "00000e000a00000000006c09a000"},
		{6, "00000e000a00000000008509a000"},
		{13, "00000e000a0000000000a809a000"},
	};
	for (const auto& [channel, expected] : radiotap)
	{
		auto ours = Wifi::Radiotap::buildForChannel(Wifi::channelToFrequency(channel));
		checkBytes(ours, unhex(expected), "radiotap ch " + std::to_string(channel));
		CHECK(ours.size() == RADIO_TAP_HEADER_SIZE, "radiotap size is 14");
	}
}

/*---------------*/
/* EXTRA (OURS)  */
/*---------------*/

static void testBuilders()
{
	// RsnInfo::create gives the same 20 bytes as RSN_WPA2 (AKM PSK, CCMP)
	{
		std::vector<uint8_t> expected(RSN_WPA2, RSN_WPA2 + RSN_INFO_SIZE);
		expected[AKM_TYPE_INDEX] = 2; // what setSecurity writes for AKM PSK
		auto rsn = Wifi::Wpa::RsnInfo::create(Wifi::Wpa::CipherSuite::Ccmp128, Wifi::Wpa::CipherSuite::Ccmp128,
			Wifi::Wpa::AkmSuite::Psk);
		checkBytes(rsn.build(), expected, "RsnInfo::create");

		auto parsed = Wifi::Wpa::RsnInfo::parse(expected);
		CHECK(parsed && parsed->build() == expected, "RsnInfo round trip");
		CHECK(parsed && parsed->flags() == (Wifi::Wpa::Flag::Wpa2 | Wifi::Wpa::Flag::AkmPsk |
			Wifi::Wpa::Flag::GroupCcmp128 | Wifi::Wpa::Flag::PairwiseCcmp128), "RsnInfo flags");
	}

	// EAPOL-Key M2: same bytes as the EapolFrame ApJoiner sends
	{
		EapolFrame eapol{.keyDesc = {.replayCounter = htobe64(7)}};
		eapol.frameHeader.seqControl = static_cast<uint16_t>(0x123 << 4);
		eapol.keyDesc.keyInfo = htons(INFORMATION_FLAG_M2);
		for (size_t i = 0; i < NONCE_SIZE; i++)
			eapol.keyDesc.nonce[i] = static_cast<uint8_t>(i);
		memcpy(eapol.keyDesc.keyData, RSN_WPA2, RSN_INFO_SIZE);
		memset(eapol.keyDesc.mic, 0xAB, sizeof(eapol.keyDesc.mic));
		memcpy(eapol.frameHeader.addr1, AP, 6);
		memcpy(eapol.frameHeader.addr2, STA, 6);
		memcpy(eapol.frameHeader.addr3, AP, 6);
		std::vector<uint8_t> theirs(reinterpret_cast<uint8_t*>(&eapol), reinterpret_cast<uint8_t*>(&eapol) + sizeof(eapol));

		Wifi::Wpa::EapolKey key;
		key.keyInformation = INFORMATION_FLAG_M2;
		key.replayCounter = 7;
		for (size_t i = 0; i < key.nonce.size(); i++)
			key.nonce[i] = static_cast<uint8_t>(i);
		key.mic.assign(16, 0xAB);
		key.keyData = {static_cast<uint8_t>(Wifi::TagNumber::Rsn), RSN_INFO_SIZE};
		key.keyData.insert(key.keyData.end(), RSN_WPA2, RSN_WPA2 + RSN_INFO_SIZE);
		checkBytes(key.buildDataFrame(AP_MAC, STA_MAC, 0x123), theirs, "EAPOL M2 data frame");
		CHECK(key.message() == Wifi::Wpa::HandshakeMessage::M2, "M2 classified");

		// MIC position: what CryptoManager::setMic fills in
		const auto eapolBytes = key.build();
		CHECK(eapolBytes[Wifi::Wpa::EapolKey::micOffset()] == 0xAB &&
			eapolBytes[Wifi::Wpa::EapolKey::micOffset() - 1] == 0, "micOffset");

		// Parse back from a frame with radiotap
		auto raw = key.buildDataFrame(AP_MAC, STA_MAC, 1);
		Wifi::Radiotap::prepend(raw, {});
		auto frame = Wifi::Frame::parse(raw);
		auto back = frame ? Wifi::Wpa::EapolKey::parse(*frame) : std::nullopt;
		CHECK(back && back->build() == key.build(), "EAPOL round trip");
	}

	// Handshake classification for the key info values libwifi knew
	// (EAPOL_KEY_INFO_M1..M4) and its HANDSHAKE_M1..M4 enum values (1, 2, 4, 8)
	{
		const std::tuple<uint16_t, Wifi::Wpa::HandshakeMessage, int> cases[] = {
			{0x008a, Wifi::Wpa::HandshakeMessage::M1, 1},
			{0x010a, Wifi::Wpa::HandshakeMessage::M2, 2},
			{0x13ca, Wifi::Wpa::HandshakeMessage::M3, 4},
			{0x030a, Wifi::Wpa::HandshakeMessage::M4, 8},
		};
		for (auto [info, expected, libwifiValue] : cases)
		{
			Wifi::Wpa::EapolKey key;
			key.keyInformation = info;
			if (expected == Wifi::Wpa::HandshakeMessage::M2)
				key.nonce[0] = 1;
			CHECK(key.message() == expected, "classify key info " << std::hex << info << std::dec);
			CHECK(static_cast<int>(expected) == libwifiValue, "enum values");
		}
	}

	// Radiotap with several presence words and per-antenna namespaces
	// (what mt76 delivers)
	{
		const std::vector<uint8_t> header = {
			0x00, 0x00, 0x24, 0x00,             // version, pad, len 36
			0x2f, 0x40, 0x00, 0xa0,             // TSFT FLAGS RATE CHANNEL ANTSIGNAL RXFLAGS, ns, ext
			0x20, 0x08, 0x00, 0xa0,             // ANTSIGNAL ANTENNA, ns, ext
			0x20, 0x08, 0x00, 0x00,             // ANTSIGNAL ANTENNA
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // pad to 8 + nothing (TSFT at 16)
		};
		std::vector<uint8_t> rt = {0x00, 0x00, 0x00, 0x00, 0x2f, 0x48, 0x00, 0xa0, 0x20, 0x08, 0x00, 0xa0, 0x20, 0x08, 0x00, 0x00};
		Wifi::ByteWriter w(rt);
		w.le64(0x0102030405060708ULL); // TSFT (offset 16, aligned)
		w.u8(0x10);                    // flags: FCS
		w.u8(0x0c);                    // rate 6 Mbps
		w.le16(5180);                  // channel freq
		w.le16(0x0140);                // channel flags
		w.u8(static_cast<uint8_t>(-40)); // signal
		w.u8(0);                       // pad for rx flags
		w.le16(0);                     // rx flags (bit 14)
		w.u8(static_cast<uint8_t>(-42)); w.u8(0); // antenna 0 signal, number
		w.u8(static_cast<uint8_t>(-45)); w.u8(1); // antenna 1 signal, number
		rt[2] = static_cast<uint8_t>(rt.size());
		(void)header;

		auto info = Wifi::Radiotap::parse(rt);
		CHECK(info.has_value(), "multi-namespace radiotap parses");
		if (info)
		{
			CHECK(info->present.size() == 3, "3 presence words");
			CHECK(info->tsft == 0x0102030405060708ULL, "tsft");
			CHECK(info->hasFcs(), "fcs flag");
			CHECK(info->rate == 0x0c, "rate");
			CHECK(info->channel && info->channel->frequency == 5180 && info->channel->number == 36, "channel 36");
			CHECK(info->signal == -40, "combined signal");
			CHECK(info->antennas.size() == 2, "two antennas");
			if (info->antennas.size() == 2)
			{
				CHECK(info->antennas[0].signal == -42 && info->antennas[0].number == 0, "antenna 0");
				CHECK(info->antennas[1].signal == -45 && info->antennas[1].number == 1, "antenna 1");
			}
		}
	}

	// Tags: set replaces in place, remove, vendor lookup, truncation
	{
		Wifi::Tags tags;
		tags.add(Wifi::TagNumber::Ssid, "a");
		tags.add(Wifi::TagNumber::DsParameter, static_cast<uint8_t>(1));
		tags.set(Wifi::TagNumber::Ssid, "bb");
		CHECK(tags.find(Wifi::TagNumber::Ssid)->data.size() == 2 && tags.size() == 2 &&
			(*tags.begin()).is(Wifi::TagNumber::Ssid), "set replaces in place");
		const std::vector<uint8_t> wps = {0x00, 0x50, 0xF2, 0x04, 0x10};
		tags.add(Wifi::TagNumber::VendorSpecific, wps);
		CHECK(tags.findVendor(Wifi::Wpa::OUI_MICROSOFT, Wifi::Wpa::MICROSOFT_TYPE_WPS).has_value(), "vendor lookup");
		CHECK(tags.remove(Wifi::TagNumber::DsParameter) == 1 && !tags.contains(Wifi::TagNumber::DsParameter), "remove");
		auto bytes = tags.serialize();
		bytes.pop_back();
		auto cut = Wifi::Tags::parse(bytes);
		CHECK(!cut.complete() && cut.size() == 1, "truncated tag dropped");
		// set() growing and shrinking a tag in the middle keeps the others intact
		Wifi::Tags t2;
		t2.add(Wifi::TagNumber::Ssid, "abc");
		t2.add(Wifi::TagNumber::DsParameter, static_cast<uint8_t>(6));
		t2.set(Wifi::TagNumber::Ssid, "abcdefgh");
		t2.set(Wifi::TagNumber::Ssid, "x");
		const std::vector<uint8_t> expect = {0x00, 0x01, 'x', 0x03, 0x01, 0x06};
		CHECK(t2.serialize() == expect, "set grow/shrink: " << hex(t2.bytes()));
		t2.add(Wifi::TagNumber::Ssid, "y");
		CHECK(t2.remove(Wifi::TagNumber::Ssid) == 2 && t2.size() == 1 && t2.find(Wifi::TagNumber::DsParameter)->data[0] == 6,
			"remove all occurrences");
		// zero-length SSID (wildcard) is a valid tag
		const std::vector<uint8_t> wildcard = {0x00, 0x00, 0x01, 0x01, 0x82};
		CHECK(Wifi::Tags::parse(wildcard).size() == 2, "zero-length tag kept");
	}
}

/*-------------------------------*/
/* CONTROL / ACTION / DATA FRAMES */
/*-------------------------------*/

// build() -> Frame::parse() -> X::parse()
template <class T>
static std::optional<T> roundTrip(const std::vector<uint8_t>& bytes)
{
	const auto frame = Wifi::Frame::parse(bytes, false);
	return frame ? T::parse(*frame) : std::nullopt;
}

static void testFrames()
{
	using namespace Wifi;

	// Expected bytes: what Wireshark decoded as the intended frame and fields
	{
		const auto ack = Control::Ack::create(STA_MAC).build();
		checkBytes(ack, unhex("d400000002aabbccddee"), "ACK");
		const auto back = roundTrip<Control::Ack>(ack);
		CHECK(back && back->receiver == STA_MAC, "ACK round trip");
	}
	{
		const auto cts = Control::Cts::create(STA_MAC, 44).build();
		checkBytes(cts, unhex("c4002c0002aabbccddee"), "CTS");
		const auto back = roundTrip<Control::Cts>(cts);
		CHECK(back && back->duration == 44, "CTS round trip");
	}
	{
		const auto rts = Control::Rts::create(AP_MAC, STA_MAC, 300).build();
		checkBytes(rts, unhex("b4002c0110203040506002aabbccddee"), "RTS");
		const auto back = roundTrip<Control::Rts>(rts);
		CHECK(back && back->duration == 300 && back->receiver == AP_MAC && back->transmitter == STA_MAC, "RTS round trip");
	}
	{
		const auto poll = Control::PsPoll::create(AP_MAC, STA_MAC, 5).build();
		checkBytes(poll, unhex("a40005c010203040506002aabbccddee"), "PS-Poll");
		const auto back = roundTrip<Control::PsPoll>(poll);
		CHECK(back && back->aid == 5 && back->bssid == AP_MAC, "PS-Poll round trip");
	}
	{
		const auto bar = Control::BlockAckRequest::create(AP_MAC, STA_MAC, 3, 100).build();
		checkBytes(bar, unhex("8400000010203040506002aabbccddee04304006"), "Block Ack Request");
		const auto back = roundTrip<Control::BlockAckRequest>(bar);
		CHECK(back && back->tid() == 3 && back->startingSequence.sequence == 100, "BAR round trip");
	}
	{
		const auto ba = Control::BlockAck::create(STA_MAC, AP_MAC, 3, 100, 0x00000000F0F0F0F0ULL).build();
		checkBytes(ba, unhex("9400000002aabbccddee10203040506004304006f0f0f0f000000000"), "Block Ack");
		const auto back = roundTrip<Control::BlockAck>(ba);
		CHECK(back && back->isCompressed() && back->tid() == 3 && !back->acknowledged(0) && back->acknowledged(4) &&
			!back->acknowledged(32), "Block Ack bitmap");
	}
	{
		const auto query = Action::saQuery(AP_MAC, STA_MAC, AP_MAC, SaQueryAction::Request, 0x1234).build();
		checkBytes(query, unhex("d000000010203040506002aabbccddee102030405060000008003412"), "SA Query");
		const auto back = roundTrip<Action>(query);
		CHECK(back && back->category == ActionCategory::SaQuery && back->action == SaQueryAction::Request &&
			back->body == std::vector<uint8_t>({0x34, 0x12}), "SA Query round trip");
		const auto noAck = Action::create(AP_MAC, STA_MAC, AP_MAC, ActionCategory::Public, 1, {}, true);
		const auto noAckBack = roundTrip<Action>(noAck.build());
		CHECK(noAckBack && noAckBack->isNoAck(), "Action No Ack");
	}
	{
		const auto atim = Atim::create(STA_MAC, AP_MAC, AP_MAC).build();
		checkBytes(atim, unhex("9000000002aabbccddee1020304050601020304050600000"), "ATIM");
		CHECK(roundTrip<Atim>(atim).has_value(), "ATIM round trip");
	}
	{
		auto advertisement = TimingAdvertisement::create(BROADCAST, AP_MAC, AP_MAC);
		advertisement.timestamp = 0x0102030405060708ULL;
		checkBytes(advertisement.build(),
			unhex("60000000ffffffffffff102030405060102030405060000008070605040302010100"), "Timing Advertisement");
		const auto back = roundTrip<TimingAdvertisement>(advertisement.build());
		CHECK(back && back->timestamp == 0x0102030405060708ULL, "Timing Advertisement round trip");
	}

	// Data frames
	{
		const Network::Ipv4Address ip = {192, 168, 1, 50};
		const Network::Ipv4Address gateway = {192, 168, 1, 1};
		const auto arp = Link::Arp::request(STA_MAC, ip, gateway).build();
		const auto data = Data::toAp(AP_MAC, STA_MAC, BROADCAST, static_cast<uint16_t>(Link::EtherType::Arp), arp, 0);
		checkBytes(data.build(), unhex("8801000010203040506002aabbccddeeffffffffffff00000000aaaa03000000080600010800060400"
			"0102aabbccddeec0a80132000000000000c0a80101"), "QoS data (ARP) to the AP");
		const auto back = roundTrip<Data>(data.build());
		CHECK(back && back->isQos() && back->tid() == 0 && back->etherType() == static_cast<uint16_t>(Link::EtherType::Arp) &&
			std::ranges::equal(back->packet(), arp), "data round trip");

		const auto reply = Link::Arp::request(STA_MAC, ip, gateway).reply(AP_MAC).build();
		checkBytes(Data::fromAp(AP_MAC, AP_MAC, STA_MAC, static_cast<uint16_t>(Link::EtherType::Arp), reply).build(),
			unhex("0802000002aabbccddee1020304050601020304050600000aaaa0300000008060001080006040002102030405060c0a801010"
				"2aabbccddeec0a80132"), "data (ARP reply) from the AP");

		checkBytes(Data::null(AP_MAC, STA_MAC, true).build(), unhex("4811000010203040506002aabbccddee1020304050600000"),
			"Null, power save");
		checkBytes(Data::null(AP_MAC, STA_MAC, false, 0).build(),
			unhex("c801000010203040506002aabbccddee10203040506000000000"), "QoS Null");
	}
}

/*-----------*/
/* CCMP/GCMP */
/*-----------*/

static void testCcmp()
{
	using Wifi::Ccmp;
	using Cipher = Wifi::Wpa::CipherSuite;

	struct Vector
	{
		const char* name;
		Cipher cipher;
		const char* tk;
		uint64_t pn;
		const char* plain;
		const char* encrypted; // whole protected MPDU
	};
	const std::string zeros(512, '0');
	const char* const tk128 = "c97c1f67ce371185514a8a19f2bdd52f";
	const char* const tk256 = "c97c1f67ce371185514a8a19f2bdd52f000102030405060708090a0b0c0d0e0f";
	const char* const frameA = "0848c32c0fd2e128a57c5030f1844408abaea5b8fcba8033f8ba1a55d02f85ae967bb62fb6cda8eb7e78a050";
	const char* const frameB = "88480b000fd2e128a57c5030f18444085030f184440880330300"
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627";

	// IEEE 802.11 test vectors (as collected in hostapd's wlantest/test_vectors.c)
	const Vector vectors[] = {
		{"CCMP-128 (802.11-2012 M.6.4)", Cipher::Ccmp128, tk128, 0xB5039776E70CULL, frameA,
			"0848c32c0fd2e128a57c5030f1844408abaea5b8fcba80330ce70020769703b5"
			"f3d0a2fe9a3dbf2342a643e43246e80c3c04d0197845ce0b16f97623"},
		{"CCMP-256 (802.11ac M.6.4)", Cipher::Ccmp256, tk256, 0xB5039776E70CULL, frameA,
			"0848c32c0fd2e128a57c5030f1844408abaea5b8fcba80330ce70020769703b56d155d8832668256d6a92b78e11d8e54495dd174"
			"80aa56c9492e882b97642f80d50fe97b"},
		{"GCMP-128 #2 (802.11ad M.11.1)", Cipher::Gcmp128, tk128, 0x00895F5F2B08ULL, frameB,
			"88480b000fd2e128a57c5030f18444085030f184440880330300082b00205f5f8900"
			"60e9700cc4d40ac6d288b201c38f5bf08b807442640a1596e5dbdad41d1f3623f45d7a12db7afb23"
			"def619c2a374b6df66ffa53b6c69d79e"},
		{"GCMP-256 (802.11ac M.11.1)", Cipher::Gcmp256, tk256, 0x00895F5F2B08ULL, frameB,
			"88480b000fd2e128a57c5030f18444085030f184440880330300082b00205f5f8900658343c8b14447d9211defd46ad89c710c6f"
			"c33333236e3997b9176a5a8be779b21266555e70ad79114316859095473d5b1bd596b3dea3bf"},
	};
	for (const Vector& v : vectors)
	{
		const auto plain = unhex(v.plain);
		const auto tk = unhex(v.tk);
		const auto encrypted = Ccmp::encrypt(plain, tk, v.cipher, v.pn);
		checkBytes(encrypted, unhex(v.encrypted), v.name);
		CHECK(Ccmp::packetNumber(encrypted) == v.pn && Ccmp::keyId(encrypted) == 0, v.name << ": PN / key id");

		auto expectedPlain = plain;
		expectedPlain[1] &= ~0x40; // decrypt clears the Protected bit
		const auto decrypted = Ccmp::decrypt(encrypted, tk, v.cipher);
		CHECK(decrypted && *decrypted == expectedPlain, v.name << ": decrypt");

		auto tampered = encrypted;
		tampered[tampered.size() / 2] ^= 0x01;
		CHECK(!Ccmp::decrypt(tampered, tk, v.cipher), v.name << ": tampered frame rejected");
		auto wrongKey = tk;
		wrongKey[0] ^= 0x01;
		CHECK(!Ccmp::decrypt(encrypted, wrongKey, v.cipher), v.name << ": wrong key rejected");
	}

	// GCMP-128 #1 is a management frame whose input has the Protected bit
	// cleared; the vector's MIC was computed over that header, while 802.11
	// always covers the header with Protected set. The ciphertext still matches.
	{
		// FC, duration, addr1 = 0, addr2 = addr3 = broadcast, sequence 0, 256 zero bytes
		const auto plain = unhex("20020000" "000000000000" "ffffffffffff" "ffffffffffff" "0000" + zeros);
		const auto tk = unhex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
		const auto encrypted = Ccmp::encrypt(plain, tk, Cipher::Gcmp128, 1);
		const auto expected = unhex("5f5578c18f137ad279bf3f2b24c7bd8f277a1be6770da1d98b70c6d28ae01c55");
		CHECK(std::equal(expected.begin(), expected.end(), encrypted.begin() + 24 + 8), "GCMP-128 #1 ciphertext");
	}

	// Frame overload: decrypt a received protected frame (with radiotap)
	{
		const auto data = Wifi::Data::toAp(AP_MAC, STA_MAC, AP_MAC, 0x0800, std::vector<uint8_t>(40, 0x5a), 6);
		const std::vector<uint8_t> tk(16, 0x42);
		auto raw = Ccmp::encrypt(data.build(), tk, Cipher::Ccmp128, 77);
		Wifi::Radiotap::prepend(raw, {});
		const auto frame = Wifi::Frame::parse(raw);
		CHECK(frame && frame->frameControl().isProtected(), "protected frame parses");
		const auto plain = frame ? Ccmp::decrypt(*frame, tk, Cipher::Ccmp128) : std::nullopt;
		const auto back = plain ? Wifi::Data::parse(*plain) : std::nullopt;
		CHECK(back && !back->isProtected() && back->tid() == 6 && back->packet().size() == 40, "decrypt received frame");
	}
}

/*---------------*/
/* NETWORK LAYER */
/*---------------*/

static void testNet()
{
	const Network::Ipv4Address ip = {192, 168, 1, 50};
	const Network::Ipv4Address gateway = {192, 168, 1, 1};

	// Addresses
	CHECK(Network::toString(ip) == "192.168.1.50", "toString");
	CHECK(Network::parseIpv4("192.168.1.50") == ip && !Network::parseIpv4("192.168.1") && !Network::parseIpv4("1.2.3.256") &&
		!Network::parseIpv4("1.2.3.4x"), "parseIpv4");
	CHECK(Network::sameSubnet(ip, gateway, {255, 255, 255, 0}) && !Network::sameSubnet(ip, {10, 0, 0, 1}, {255, 255, 255, 0}),
		"sameSubnet");

	// Internet checksum: the classic example header (Wikipedia "IPv4 header checksum")
	CHECK(Protocols::checksum(unhex("450000730000400040110000c0a80001c0a800c7")) == 0xb861, "IPv4 header checksum");

	// ARP
	{
		const auto request = Link::Arp::request(STA_MAC, ip, gateway);
		const auto parsed = Link::Arp::parse(request.build());
		CHECK(parsed && parsed->isRequest() && parsed->senderIp == ip && parsed->targetIp == gateway &&
			parsed->senderMac == STA_MAC, "ARP request round trip");
		const auto reply = parsed->reply(AP_MAC);
		CHECK(!reply.isRequest() && reply.senderIp == gateway && reply.senderMac == AP_MAC && reply.targetMac == STA_MAC &&
			reply.targetIp == ip, "ARP reply");
	}

	// ICMP echo inside IPv4: the exact bytes Wireshark checked (ip/icmp checksum good)
	{
		const std::string text = "abcdefghijklmnopqrstuvwabcdefghi";
		const auto ping = Network::Icmp::echoRequest(0x4242, 7, std::span(reinterpret_cast<const uint8_t*>(text.data()), text.size()));
		const auto packet = ping.toIpv4(ip, gateway, 3).build();
		checkBytes(packet, unhex("4500003c000340004001b73ac0a80132c0a8010108000b13424200076162636465666768696a6b6c6d6e6f70"
			"71727374757677616263646566676869"), "ICMP echo request");
		const auto ipv4 = Network::Ipv4::parse(packet);
		const auto icmp = ipv4 ? Network::Icmp::parse(*ipv4) : std::nullopt;
		CHECK(icmp && icmp->type == Network::Icmp::Type::EchoRequest && icmp->identifier() == 0x4242 && icmp->sequence() == 7,
			"ICMP round trip");
		CHECK(icmp && Network::Icmp::parse(icmp->echoReply().build())->type == Network::Icmp::Type::EchoReply, "echo reply");

		auto broken = packet;
		broken[12] ^= 0x01; // source address: header checksum no longer matches
		CHECK(!Network::Ipv4::parse(broken), "IPv4 bad checksum rejected");
		auto brokenIcmp = packet;
		brokenIcmp.back() ^= 0x01;
		CHECK(Network::Ipv4::parse(brokenIcmp) && !Network::Icmp::parse(*Network::Ipv4::parse(brokenIcmp)), "ICMP bad checksum rejected");
	}

	// DHCP inside UDP inside IPv4
	{
		const auto discover = Application::Dhcp::discover(STA_MAC, 0xdeadbeef);
		const auto ipv4 = Transport::Udp::create(Application::Dhcp::CLIENT_PORT, Application::Dhcp::SERVER_PORT, discover.build())
			.toIpv4(Network::ANY_ADDRESS, Network::BROADCAST_ADDRESS, 1);
		const auto bytes = ipv4.build();
		const auto parsedIp = Network::Ipv4::parse(bytes);
		const auto udp = parsedIp ? Transport::Udp::parse(*parsedIp) : std::nullopt;
		const auto dhcp = udp ? Application::Dhcp::parse(udp->payload) : std::nullopt;
		CHECK(udp && udp->sourcePort == 68 && udp->destinationPort == 67, "UDP round trip");
		CHECK(dhcp && dhcp->messageType() == Application::Dhcp::MessageType::Discover && dhcp->transactionId == 0xdeadbeef &&
			dhcp->clientMac == STA_MAC && dhcp->flags == Application::Dhcp::FLAG_BROADCAST, "DHCP discover round trip");
		CHECK(discover.build().size() >= 300, "DHCP padded to the BOOTP minimum");

		auto broken = bytes;
		broken.back() ^= 0x01; // inside the UDP payload: IP header still fine, UDP checksum not
		CHECK(Network::Ipv4::parse(broken) && !Transport::Udp::parse(*Network::Ipv4::parse(broken)), "UDP bad checksum rejected");

		// A server's offer: what the client reads out of it
		Application::Dhcp offer;
		offer.op = Application::Dhcp::Op::Reply;
		offer.transactionId = 0xdeadbeef;
		offer.yourIp = ip;
		offer.clientMac = STA_MAC;
		const uint8_t type = static_cast<uint8_t>(Application::Dhcp::MessageType::Offer);
		offer.setOption(Application::Dhcp::Option::MessageType, std::span(&type, 1));
		offer.setOption(Application::Dhcp::Option::ServerId, gateway);
		offer.setOption(Application::Dhcp::Option::SubnetMask, Network::Ipv4Address{255, 255, 255, 0});
		const uint8_t routers[] = {192, 168, 1, 1, 192, 168, 1, 2};
		offer.setOption(Application::Dhcp::Option::Router, routers);
		const uint8_t lease[] = {0x00, 0x01, 0x51, 0x80}; // 86400 s
		offer.setOption(Application::Dhcp::Option::LeaseTime, lease);
		const auto back = Application::Dhcp::parse(offer.build());
		CHECK(back && back->messageType() == Application::Dhcp::MessageType::Offer && back->yourIp == ip &&
			back->serverId() == gateway && back->subnetMask() == Network::Ipv4Address({255, 255, 255, 0}) &&
			back->routers().size() == 2 && back->leaseTime() == 86400u, "DHCP offer options");

		const auto request = Application::Dhcp::parse(Application::Dhcp::request(STA_MAC, 0xdeadbeef, ip, gateway).build());
		CHECK(request && request->messageType() == Application::Dhcp::MessageType::Request &&
			request->ipOption(Application::Dhcp::Option::RequestedIp) == ip && request->serverId() == gateway, "DHCP request");
	}
}

/*-----------------*/
/* CAPTURE COMPARE */
/*-----------------*/

static std::map<std::string, int> g_stats;

static uint64_t fnv1a(std::span<const uint8_t> data)
{
	uint64_t hash = 1469598103934665603ULL;
	for (uint8_t b : data)
	{
		hash ^= b;
		hash *= 1099511628211ULL;
	}
	return hash;
}

static std::string hexOrDash(std::span<const uint8_t> data)
{
	return data.empty() ? "-" : hex(data);
}

// "key=value key=value ..." -> map
static std::map<std::string, std::string> fields(const std::string& line)
{
	std::map<std::string, std::string> out;
	std::istringstream in(line);
	std::string token;
	in >> token; // frame number
	while (in >> token)
	{
		const size_t eq = token.find('=');
		out[eq == std::string::npos ? token : token.substr(0, eq)] = eq == std::string::npos ? "" : token.substr(eq + 1);
	}
	return out;
}

// The same fields the recorder printed from libwifi, computed with the Wifi classes
static std::map<std::string, std::string> describe(const Wifi::Frame& frame)
{
	std::map<std::string, std::string> out;
	out["type"] = std::to_string(static_cast<int>(frame.type()));
	out["subtype"] = std::to_string(frame.subtype());
	out["len"] = std::to_string(frame.length());
	out["retry"] = std::to_string(frame.isRetry());
	if (frame.type() == Wifi::FrameType::Control)
		return out; // libwifi only read frame control + duration of control frames

	out["hdr"] = std::to_string(frame.headerLength());
	out["a1"] = hex(frame.header().addr1);
	out["a2"] = hex(frame.header().addr2);
	out["a3"] = hex(frame.header().addr3);
	out["body"] = std::format("{:016x}", frame.body().empty() ? 0 : fnv1a(frame.body()));

	if (frame.is(Wifi::ManagementSubtype::Beacon) || frame.is(Wifi::ManagementSubtype::ProbeResp))
	{
		const auto bss = Wifi::Bss::parse(frame);
		out["bss"] = std::to_string(bss.has_value());
		if (bss)
		{
			const auto rates = bss->tags.find(Wifi::TagNumber::SupportedRates);
			out["bssid"] = hex(bss->bssid);
			out["ssid"] = hexOrDash(std::span(reinterpret_cast<const uint8_t*>(bss->ssid.data()), bss->ssid.size()));
			out["hidden"] = std::to_string(bss->hidden);
			out["channel"] = std::to_string(bss->channel);
			out["wps"] = std::to_string(bss->wps);
			out["enc"] = std::format("{:x}", bss->encryptionInfo);
			out["tags"] = std::format("{:016x}/{}", fnv1a(bss->tags.bytes()), bss->tags.length());
			out["rates"] = rates ? hexOrDash(rates->data) : "-";
			if (bss->rsn)
				out["rsn"] = std::format("{}/{}/{}", bss->rsn->groupCipher.type, bss->rsn->akmSuites.size(), bss->rsn->capabilities);
		}
	}
	if (const auto auth = Wifi::Auth::parse(frame))
		out["auth"] = std::format("{}/{}", static_cast<uint16_t>(auth->status), auth->transactionSequence);
	if (frame.is(Wifi::ManagementSubtype::AssocResp))
		if (const auto resp = Wifi::Assoc::Response::parse(frame))
			out["assocresp"] = std::format("{}/{}", static_cast<uint16_t>(resp->status), resp->associationId);
	if (frame.is(Wifi::ManagementSubtype::ProbeReq))
	{
		const auto req = Wifi::Probe::Request::parse(frame);
		const std::string ssid = req ? req->ssid() : "";
		out["probereq"] = std::format("{}/{}", static_cast<int>(req.has_value()),
			req ? hexOrDash(std::span(reinterpret_cast<const uint8_t*>(ssid.data()), ssid.size())) : "-");
	}

	out["eapol"] = std::to_string(Wifi::Wpa::isEapol(frame));
	if (const auto key = Wifi::Wpa::EapolKey::parse(frame))
		out["key"] = std::format("{:04x}/{:x}/{}/{}/{}/{}", key->keyInformation, key->replayCounter, hex(key->nonce),
			hex(key->mic), hexOrDash(key->keyData), static_cast<int>(key->message()));
	return out;
}

// Checks that only need our own classes: parse -> build gives the captured bytes
static void checkRebuild(const Wifi::Frame& frame)
{
	if (frame.is(Wifi::ManagementSubtype::Beacon))
	{
		auto beacon = Wifi::Beacon::parse(frame);
		CHECK(beacon && std::ranges::equal(beacon->build(), frame.bytes()), "beacon rebuild");
	}
	if (frame.is(Wifi::ManagementSubtype::ProbeResp))
	{
		auto resp = Wifi::Probe::Response::parse(frame);
		CHECK(resp && std::ranges::equal(resp->build(), frame.bytes()), "probe response rebuild");
	}
	if (frame.is(Wifi::ManagementSubtype::AssocReq) || frame.is(Wifi::ManagementSubtype::AssocResp))
	{
		auto req = Wifi::Assoc::Request::parse(frame);
		auto resp = Wifi::Assoc::Response::parse(frame);
		const auto built = req ? req->build() : resp->build();
		CHECK(std::ranges::equal(built, frame.bytes()), "assoc rebuild");
		if (req)
			CHECK(!req->ssid().empty(), "assoc request ssid");
	}
	if (frame.is(Wifi::ManagementSubtype::Auth))
	{
		auto auth = Wifi::Auth::parse(frame);
		CHECK(auth && std::ranges::equal(auth->build(), frame.bytes()), "auth rebuild");
	}
	if (frame.type() == Wifi::FrameType::Data)
	{
		const auto data = Wifi::Data::parse(frame);
		CHECK(data && std::ranges::equal(data->build(), frame.bytes()), "data rebuild");
		if (Wifi::Wpa::isEapol(frame))
			CHECK(data && data->etherType() == static_cast<uint16_t>(Link::EtherType::Eapol), "EAPOL EtherType");
		g_stats[data && data->isProtected() ? "data (encrypted)" : "data"]++;
	}
	if (frame.type() == Wifi::FrameType::Control)
	{
		// Every control frame of the capture rebuilds from its parsed form
		const auto ack = Wifi::Control::Ack::parse(frame);
		const auto ba = Wifi::Control::BlockAck::parse(frame);
		if (ack)
			CHECK(std::ranges::equal(ack->build(), frame.bytes()), "ACK rebuild");
		if (ba)
			CHECK(std::ranges::equal(ba->build(), frame.bytes()), "Block Ack rebuild");
	}
	if (const auto action = Wifi::Action::parse(frame))
		CHECK(std::ranges::equal(action->build(), frame.bytes()), "action rebuild");
	if (const auto key = Wifi::Wpa::EapolKey::parse(frame))
	{
		const auto eapol = frame.body().subspan(Wifi::Wpa::LLC_SNAP_EAPOL.size());
		const auto rebuilt = key->build();
		CHECK(std::equal(rebuilt.begin(), rebuilt.end(), eapol.begin()), "eapol rebuild");
		g_stats[std::string("eapol ") + Wifi::Wpa::messageName(key->message())]++;
	}
}

static void compareFrame(const uint8_t* data, size_t len, const std::string& expectedLine, int index)
{
	const auto expected = fields(expectedLine);
	const auto ours = Wifi::Frame::parse(std::span(data, len));

	if (expected.contains("rejected"))
	{
		g_stats["libwifi rejected"]++;
		if (ours)
			g_stats["libwifi rejected, ours parsed"]++;
		return;
	}
	CHECK(ours.has_value(), "frame " << index << ": libwifi parsed it but we did not");
	if (!ours)
		return;

	g_stats["frames"]++;
	const auto actual = describe(*ours);
	for (const auto& [key, value] : expected)
	{
		// libwifi printed an (all-zero) RSN summary even for networks without one
		if (key == "rsn" && !actual.contains("rsn"))
			continue;
		// Bss fields only exist when libwifi could parse the BSS
		const auto it = actual.find(key);
		CHECK(it != actual.end() && it->second == value, "frame " << index << " " << key << ": ours "
			<< (it == actual.end() ? "<missing>" : it->second) << ", libwifi " << value);
	}

	const std::string kind = ours->type() == Wifi::FrameType::Control ? "control"
		: ours->is(Wifi::ManagementSubtype::Beacon) ? "beacons"
		: ours->is(Wifi::ManagementSubtype::ProbeResp) ? "probe responses"
		: ours->is(Wifi::ManagementSubtype::ProbeReq) ? "probe requests"
		: ours->is(Wifi::ManagementSubtype::Auth) ? "auth"
		: ours->is(Wifi::ManagementSubtype::AssocReq) ? "assoc requests"
		: ours->is(Wifi::ManagementSubtype::AssocResp) ? "assoc responses"
		: "";
	if (!kind.empty())
		g_stats[kind]++;
	if (actual.contains("eapol") && actual.at("eapol") == "1")
		g_stats["eapol"]++;

	checkRebuild(*ours);
}

static void testCapture(const char* path, const char* expectedPath)
{
	std::ifstream expected(expectedPath);
	if (!expected)
	{
		std::cerr << "cannot open " << expectedPath << std::endl;
		g_failures++;
		return;
	}

	char err[PCAP_ERRBUF_SIZE];
	pcap_t* pcap = pcap_open_offline(path, err);
	if (!pcap)
	{
		std::cerr << "cannot open " << path << ": " << err << std::endl;
		g_failures++;
		return;
	}

	pcap_pkthdr* hdr;
	const u_char* data;
	std::string line;
	int index = 0;
	while (pcap_next_ex(pcap, &hdr, &data) == 1)
	{
		const bool haveLine = static_cast<bool>(std::getline(expected, line));
		CHECK(haveLine, "expected file has fewer frames than the capture");
		if (!haveLine)
			break;
		compareFrame(data, hdr->caplen, line, index++);
	}
	CHECK(!std::getline(expected, line), "expected file has more frames than the capture");
	pcap_close(pcap);
}

int main(int argc, char** argv)
{
	testGenerators();
	testBuilders();
	testFrames();
	testCcmp();
	testNet();
	const char* capture = argc > 1 ? argv[1] : MMB_SOURCE_DIR "/WifiConnectionSniff.pcapng";
	const char* expected = argc > 2 ? argv[2] : MMB_SOURCE_DIR "/Tests/WifiConnectionSniff.expected";
	testCapture(capture, expected);

	for (const auto& [name, count] : g_stats)
		std::cout << "  " << name << ": " << count << std::endl;
	std::cout << g_checks - g_failures << "/" << g_checks << " checks passed" << std::endl;
	return g_failures == 0 ? 0 : 1;
}
