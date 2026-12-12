// Created by yakov on 6/13/25.

#include "Joining/Supplicant.h"

#include <cstring>
#include <format>
#include <iostream>
#include <stdexcept>
#include <vector>
#include <sys/random.h>

#include "Core/Log.h"
#include "Wifi/Management/Assoc.h"
#include "Wifi/Management/Auth.h"
#include "Wifi/Security/Wpa.h"

namespace
{
	constexpr std::string_view LOG_COMPONENT = "Supplicant";
}

Supplicant::Supplicant(SecureWifiLink& link, const Wifi::Bss& bss, const std::string& password) :
	m_bssid(bss.bssid), m_stationMac(link.stationMac()), m_ssid(bss.ssid), m_password(password),
	m_supportedRates(bss.supportedRates()), m_aid(0), m_securityType(0), m_groupSuite(0), m_akmSuite(0),
	m_pairSuite(0), m_sNonce{}, m_eapolFrame{}, m_eapolSequence(0x100), m_state(None),
	m_link(link), m_eapolReceiverId(0), m_interfaceHandler(InterfaceHandler::getInstance()),
	m_radio(Radio::getInstance()), m_cryptoManager()
{

	// Choose the best akm and cipher suit.
	setSecurity(bss);

	// Last: frames can arrive (and call this) as soon as these are registered
	m_link.setManagementHandler([this](const Wifi::Frame& frame){handleManagementFrame(frame);});
	m_eapolReceiverId = m_link.registerPacketReceiver(Link::EtherType::Eapol,
		[this](const Link::EtherType etherType, const Wifi::MacAddress& senderMac, const std::span<const uint8_t> packet)
		{
			handleEapolPacket(etherType, senderMac, packet);
		});
}

Supplicant::~Supplicant()
{
	// First: once these return, no receiver is running or will run again
	m_link.unregisterPacketReceiver(Link::EtherType::Eapol, m_eapolReceiverId);
	m_link.clearManagementHandler();

	// TODO: deauth if we joined
}

void Supplicant::connect()
{
	Log::info(LOG_COMPONENT, std::format("joining '{}' (BSSID {}) as {}", m_ssid, Wifi::macToString(m_bssid),
		Wifi::macToString(m_stationMac)));

	authenticate();
	associate();

	if (m_securityType != NONE_SECURITY)
		waitForHandshake();

	Log::info(LOG_COMPONENT, std::format("joined '{}'", m_ssid));
	printRxStats();
}

void Supplicant::printRxStats() const
{
	const auto [toUs, retries] = m_radio.getRxStats();
	const uint64_t retryPercent = toUs > 0 ? 100 * retries / toUs : 0;
	Log::info(LOG_COMPONENT, std::format("frames received: {}, retransmitted: {} ({}%) [{} ACK]", toUs, retries,
		retryPercent, m_interfaceHandler.hasHardwareAck() ? "hardware" : "software"));
}

void Supplicant::setSecurity(const Wifi::Bss& bss)
{
	using Flag = Wifi::Wpa::Flag;
	using Akm = Wifi::Wpa::AkmSuite;
	using Cipher = Wifi::Wpa::CipherSuite;
	using Capability = Wifi::Wpa::RsnCapability;

	if (bss.isOpen())
	{
		m_securityType = NONE_SECURITY;
		m_rsn.clear();
		Log::info(LOG_COMPONENT, "security: open network, no encryption");
		return;
	}

	if (bss.has(Flag::Wep) || (bss.has(Flag::Wpa) && !bss.has(Flag::Wpa2)) || !bss.rsn)
		throw std::runtime_error("Encryption protocol is too old");

	// AKM suite selection: strongest first
	if (bss.has(Flag::AkmSaeExtKey))
	{
		m_securityType = Flag::Wpa3;
		m_akmSuite = static_cast<uint8_t>(Akm::SaeExtKey);
	}
	else if (bss.has(Flag::AkmSae))
	{
		m_securityType = Flag::Wpa3;
		m_akmSuite = static_cast<uint8_t>(Akm::Sae);
	}
	else if (bss.has(Flag::AkmPskSha384))
	{
		m_securityType = Flag::Wpa3;
		m_akmSuite = static_cast<uint8_t>(Akm::PskSha384);
	}
	else if (bss.has(Flag::AkmPskSha256))
	{
		m_securityType = Flag::Wpa2;
		m_akmSuite = static_cast<uint8_t>(Akm::PskSha256);
	}
	else if (bss.has(Flag::AkmPsk))
	{
		m_securityType = Flag::Wpa2;
		m_akmSuite = static_cast<uint8_t>(Akm::Psk);
	}
	else
		throw std::runtime_error("Given akm suites are not supported yet");

	// Pairwise suite selection: strongest first
	if (bss.has(Flag::PairwiseGcmp256))
		m_pairSuite = static_cast<uint8_t>(Cipher::Gcmp256);
	else if (bss.has(Flag::PairwiseCcmp256))
		m_pairSuite = static_cast<uint8_t>(Cipher::Ccmp256);
	else if (bss.has(Flag::PairwiseGcmp128))
		m_pairSuite = static_cast<uint8_t>(Cipher::Gcmp128);
	else if (bss.has(Flag::PairwiseCcmp128))
		m_pairSuite = static_cast<uint8_t>(Cipher::Ccmp128);
	else
		throw std::runtime_error("Chosen suite is not supported. connection will be dropped");

	// Our RSN element: the AP's group cipher + our choices. WPA3 requires PMF.
	const auto group = static_cast<Cipher>(bss.rsn->groupCipher.type);
	m_groupSuite = static_cast<uint8_t>(group);
	const uint16_t capabilities = m_securityType == Flag::Wpa3 ? Capability::MfpCapable | Capability::MfpRequired : 0;
	m_rsn = Wifi::Wpa::RsnInfo::create(group, static_cast<Cipher>(m_pairSuite), static_cast<Akm>(m_akmSuite),
		capabilities).build();

	Log::info(LOG_COMPONENT, std::format("security: {}, AKM {}, pairwise {}, group {}{}",
		m_securityType == Flag::Wpa3 ? "WPA3" : "WPA2", Wifi::Wpa::akmName(static_cast<Akm>(m_akmSuite)),
		Wifi::Wpa::cipherName(static_cast<Cipher>(m_pairSuite)), Wifi::Wpa::cipherName(group),
		capabilities != 0 ? ", PMF required" : ""));

	// Update the crypto manager to the chosen suit
	m_cryptoManager.setSuit(m_akmSuite, m_pairSuite);
	// Calculate the PMK
	m_cryptoManager.setPmk(m_password, m_ssid);
}

/*----------------------------------*/
/* WAIT FOR ONE ANSWER FROM THE AP  */
/*----------------------------------*/

bool Supplicant::sendAndWait(const std::span<uint8_t> request, const ApState expectedState, const uint8_t attempts)
{
	auto predicate = [this, expectedState]()
	{
		if (expectedState == m_state || m_state == Failed)
			return true;

		return false;
	};

	for (uint i = 0; i < attempts; i++)
	{
		Log::info(LOG_COMPONENT, std::format("waiting for {}: sending request (attempt {}/{})", stateName(expectedState),
			i + 1, attempts));
		m_link.sendManagementFrame(request);

		std::unique_lock lock(m_stateMutex);
		if (m_stateCv.wait_for(lock, std::chrono::milliseconds(MAX_WAITING_TIME), predicate))
		{
			if (m_state == Failed && m_state != expectedState)
				return false;

			return true;
		}

		Log::warning(LOG_COMPONENT, std::format("no answer within {} ms", MAX_WAITING_TIME));
	}

	Log::error(LOG_COMPONENT, std::format("gave up waiting for {} after {} attempts", stateName(expectedState), attempts));
	return false;
}

void Supplicant::handleManagementFrame(const Wifi::Frame& frame)
{
	if (frame.transmitter() != m_bssid)
		return; // not our AP

	switch (static_cast<Wifi::ManagementSubtype>(frame.subtype()))
	{
	case Wifi::ManagementSubtype::Auth:
		onAuth(frame);
		break;
	case Wifi::ManagementSubtype::AssocResp:
		onAssocResponse(frame);
		break;
	case Wifi::ManagementSubtype::Deauth:
	case Wifi::ManagementSubtype::Disassoc:
		onKickedOut(frame);
		break;
	case Wifi::ManagementSubtype::Action:
	case Wifi::ManagementSubtype::ActionNoAck:
		onAction(frame);
		break;
	case Wifi::ManagementSubtype::Beacon:
		onBeacon(frame);
		break;
	default:
		break; // nothing a station needs to react to
	}
}

void Supplicant::onAuth(const Wifi::Frame& frame)
{
	const std::optional<Wifi::Auth> auth = Wifi::Auth::parse(frame);
	if (!auth)
	{
		Log::debug(LOG_COMPONENT, "Auth: malformed, ignored");
		return;
	}

	ApState from;
	ApState to;
	{
		std::lock_guard lock(m_stateMutex);
		if (m_state >= Authed) // state is already passed that
		{
			Log::debug(LOG_COMPONENT, std::format("Auth in state {}: late or duplicate, ignored", stateName(m_state)));
			return;
		}

		from = m_state;
		to = (auth->succeeded()) ? Authed : Failed;
		m_state = to;
	}

	if (auth->succeeded())
		Log::info(LOG_COMPONENT, "Auth: accepted");
	else
		Log::error(LOG_COMPONENT, std::format("Auth: refused, status {}", static_cast<uint16_t>(auth->status)));
	Log::info(LOG_COMPONENT, std::format("state {} -> {}", stateName(from), stateName(to)));

	m_stateCv.notify_all();
}

void Supplicant::onAssocResponse(const Wifi::Frame& frame)
{
	const std::optional<Wifi::Assoc::Response> assoc = Wifi::Assoc::Response::parse(frame);
	if (!assoc)
	{
		Log::debug(LOG_COMPONENT, "AssocResp: malformed, ignored");
		return;
	}

	if (assoc->succeeded())
		Log::info(LOG_COMPONENT, std::format("AssocResp: accepted, AID {}", assoc->aid()));
	else
		Log::error(LOG_COMPONENT, std::format("AssocResp: refused, status {}", static_cast<uint16_t>(assoc->status)));

	changeState((assoc->succeeded()) ? Associated : Failed);
}

void Supplicant::onKickedOut(const Wifi::Frame& frame)
{
	const char* kind = frame.is(Wifi::ManagementSubtype::Deauth) ? "Deauth" : "Disassoc";
	if (const std::optional<Wifi::Auth::Deauth> deauth = Wifi::Auth::Deauth::parse(frame))
		Log::error(LOG_COMPONENT, std::format("{} from the AP, reason {}", kind, static_cast<uint16_t>(deauth->reason)));
	else
		Log::error(LOG_COMPONENT, std::format("{} from the AP (malformed)", kind));

	changeState(Failed);

	//todo implement it more correctly
}

void Supplicant::onAction(const Wifi::Frame& frame)
{
	// TODO: SA Query request: answer it (PMF)
	// TODO: Block Ack request: refuse it
	// TODO: ignore the other categories
}

void Supplicant::onBeacon(const Wifi::Frame& frame)
{
	// todo: implement it, not relevant for now.
	// TODO: while connected: note the AP is still there (beacon loss), watch for channel switch
}

/*-----------------------------*/
/* AUTHENTICATE TO THE NETWORK */
/*-----------------------------*/

void Supplicant::authenticate()
{
	const Wifi::Auth authReq = Wifi::Auth::create(m_bssid, m_stationMac, m_bssid);
	std::vector<uint8_t> request = authReq.build();

	if (!sendAndWait(request, Authed, MAX_AUTH_ATTEMPTS))
		throw std::runtime_error("Failed to auth to the ap");
}

/*--------------------------*/
/* ASSOCIATE TO THE NETWORK */
/*--------------------------*/

void Supplicant::associate()
{
	Wifi::Assoc::Request assocReq = Wifi::Assoc::Request::create(m_bssid, m_stationMac, m_bssid, m_ssid, InterfaceHandler::getInterfaceChannel());

	// Only legacy rates, on purpose: without HT/VHT capabilities the AP
	// treats us as an 802.11a/g station and never sends A-MPDUs. Those would
	// need a BlockAck from a BA session the firmware knows nothing about;
	// single frames are covered by the hardware ACK of active monitor.
	const std::span<const uint8_t> rates(m_supportedRates);
	const size_t basicCount = std::min<size_t>(rates.size(), 8);
	assocReq.setSupportedRates(rates.first(basicCount));
	if (rates.size() > basicCount)
		assocReq.tags.add(Wifi::TagNumber::ExtendedSupportedRates, rates.subspan(basicCount));

	// Add RSN tag if security is present
	if (m_securityType != NONE_SECURITY)
		assocReq.tags.add(Wifi::TagNumber::Rsn, m_rsn);

	std::vector<uint8_t> request = assocReq.build();

	if (!sendAndWait(request, Associated, MAX_ASSOC_ATTEMPTS))
		throw std::runtime_error("Failed to assoc to the ap");
}

/*-----------------------------------------*/
/* PERFORM THE HANDSHAKE AND EXCHANGE KEYS */
/*-----------------------------------------*/

void Supplicant::waitForHandshake()
{
	// The AP resends M1 / M3 about once a second, a few times: this covers all its retries
	constexpr auto HANDSHAKE_TIMEOUT = std::chrono::seconds(5);

	// The handshake runs in handleEapolPacket on the receive thread, this only waits for its end
	std::unique_lock lock(m_stateMutex);
	const bool ended = m_stateCv.wait_for(lock, HANDSHAKE_TIMEOUT,
		[this] { return m_state == Joined || m_state == Failed; });

	if (!ended)
	{
		// Still under the lock: an M3 arriving right now can't move the state to Joined anymore
		Log::error(LOG_COMPONENT, std::format("4-way handshake timed out in state {}", stateName(m_state)));
		Log::info(LOG_COMPONENT, std::format("state {} -> {}", stateName(m_state), stateName(Failed)));
		m_state = Failed;
		throw std::runtime_error("4-way handshake timed out: the AP never finished it (wrong password?)");
	}

	if (m_state == Failed)
		throw std::runtime_error("4-way handshake failed, or the AP disconnected us");
}

void Supplicant::handleEapolPacket(Link::EtherType, const Wifi::MacAddress& senderMac, const std::span<const uint8_t> packet)
{
	using Wifi::Wpa;

	if (senderMac != m_bssid)
		return; // not our AP

	const std::optional<Wpa::EapolKey> key = Wpa::EapolKey::parse(packet);
	if (!key)
	{
		Log::debug(LOG_COMPONENT, "EAPOL: not a valid EAPOL-Key, ignored");
		return;
	}

	const char* message = Wpa::messageName(key->message());

	ApState state;
	{
		std::lock_guard lock(m_stateMutex);
		state = m_state;

		// Only counters of messages with a checked MIC are kept: M1 has no MIC, so anyone could send one
		if (m_lastReplayCounter && key->replayCounter <= *m_lastReplayCounter)
		{
			Log::debug(LOG_COMPONENT, std::format("EAPOL {}: replay counter {} <= {}, ignored", message,
				key->replayCounter, *m_lastReplayCounter));
			return;
		}
	}

	Log::info(LOG_COMPONENT, std::format("EAPOL {} received (replay counter {}) in state {}", message,
		key->replayCounter, stateName(state)));

	// Runs on the receive thread: nothing may escape from here, a failure ends the join instead
	try
	{
		switch (key->message())
		{
		case Wpa::HandshakeMessage::M1:
			// Associated: the first M1. Handshake: the AP resent it because our M2 got lost
			if (state != Associated && state != Handshake)
			{
				Log::debug(LOG_COMPONENT, "EAPOL M1: not expected in this state, ignored");
				return;
			}

			handleM1(*key);
			break;

		case Wpa::HandshakeMessage::M3:
			if (state != Handshake)
			{
				// M3 before any M1 (TODO: answer a resent M3 once joined, our M4 got lost)
				Log::debug(LOG_COMPONENT, "EAPOL M3: not expected in this state, ignored");
				return;
			}

			handleM3(*key);

			{
				std::lock_guard lock(m_stateMutex);
				m_lastReplayCounter = key->replayCounter;
			}
			break;

		case Wpa::HandshakeMessage::GroupM1:
			// TODO: group rekey while joined
			Log::warning(LOG_COMPONENT, "EAPOL group rekey: not supported yet, ignored");
			break;

		default:
			break; // M2 / M4 / invalid: never sent to a station
		}
	}
	catch (const std::exception& error)
	{
		Log::error(LOG_COMPONENT, std::format("EAPOL {}: {}", message, error.what()));
		changeState(Failed);
	}
}

void Supplicant::handleM1(const Wifi::Wpa::EapolKey& m1)
{
	changeState(Handshake);

	// A resent M1 must be answered with the same SNonce: the AP derives the PTK from the
	// first M2 it accepts, so a fresh SNonce here would leave us with a different KEK
	if (!m_hasSNonce)
	{
		if (getrandom(m_sNonce, sizeof(m_sNonce), 0) != sizeof(m_sNonce))
			throw std::invalid_argument("Failed to generate SNonce");
		m_hasSNonce = true;
	}

	m_cryptoManager.setPtk(m1.nonce, m_sNonce, m_bssid, m_stationMac);

	// Size of the EAPOL frame the MIC covers: header + key descriptor
	constexpr size_t EAPOL_FULL_SIZE = sizeof(EAPOLHeader) + sizeof(WPA2KeyDesc);

	// Construct the m2
	m_eapolFrame = { .keyDesc = { .replayCounter = htobe64(m1.replayCounter) }};

	m_eapolFrame.eapolHeader.version = m1.version; // answer with the AP's EAPOL version
	// Each frame needs its own sequence number or the AP drops it as a duplicate
	m_eapolFrame.frameHeader.seqControl = static_cast<uint16_t>(m_eapolSequence++ << 4);
	// Low 3 bits: key descriptor version, 2 for PSK, 3 for PSK-SHA256
	m_eapolFrame.keyDesc.keyInfo = htons((INFORMATION_FLAG_M2 & ~0x7) | m_cryptoManager.keyDescriptorVersion());

	memcpy(m_eapolFrame.keyDesc.nonce, m_sNonce, NONCE_SIZE);
	// Must be byte-identical to the RSN IE of the association request
	memcpy(m_eapolFrame.keyDesc.keyData, m_rsn.data(), std::min<size_t>(m_rsn.size(), RSN_INFO_SIZE));

	m_cryptoManager.setMic(m_eapolFrame, EAPOL_FULL_SIZE);

	memcpy(m_eapolFrame.frameHeader.addr1, m_bssid.data(), MAC_SIZE_BYTES);
	memcpy(m_eapolFrame.frameHeader.addr2, m_stationMac.data(), MAC_SIZE_BYTES);
	memcpy(m_eapolFrame.frameHeader.addr3, m_bssid.data(), MAC_SIZE_BYTES);

	std::vector m2(reinterpret_cast<uint8_t*>(&m_eapolFrame), reinterpret_cast<uint8_t*>(&m_eapolFrame) + sizeof(m_eapolFrame));

	m_radio.sendPacket(m2);
	Log::info(LOG_COMPONENT, "EAPOL Message 2 sent");
}

void Supplicant::handleM3(const Wifi::Wpa::EapolKey& m3)
{
	// TODO: ignore M3 before M1, check its MIC
	// TODO: the AP resends M3 when our M4 got lost: answer it again

	// Size of the EAPOL frame the MIC covers: header + key descriptor
	constexpr size_t EAPOL_FULL_SIZE = sizeof(EAPOLHeader) + sizeof(WPA2KeyDesc);
	// Key data (RSN IE: tag + length + body) only goes in M2
	constexpr size_t KEY_DATA_SIZE = 2 + RSN_INFO_SIZE;

	// Encrypted key data: RSN IE + GTK KDE, AES key-wrapped with the KEK
	const uint8_t keyId = m_cryptoManager.decryptGtk(m3.keyData);
	Log::info(LOG_COMPONENT, std::format("group key received (key id {})", keyId));

	// M4: same replay counter as M3, no nonce, no key data
	m_eapolFrame.frameHeader.seqControl = static_cast<uint16_t>(m_eapolSequence++ << 4);
	m_eapolFrame.keyDesc.keyInfo = htons((INFORMATION_FLAG_M4 & ~0x7) | m_cryptoManager.keyDescriptorVersion());
	m_eapolFrame.keyDesc.replayCounter = htobe64(m3.replayCounter);
	memset(m_eapolFrame.keyDesc.nonce, 0, NONCE_SIZE);
	m_eapolFrame.keyDesc.keyDataLength = 0;
	m_eapolFrame.eapolHeader.length = htons(sizeof(WPA2KeyDesc) - KEY_DATA_SIZE);

	m_cryptoManager.setMic(m_eapolFrame, EAPOL_FULL_SIZE - KEY_DATA_SIZE);

	std::vector m4(reinterpret_cast<uint8_t*>(&m_eapolFrame),
		reinterpret_cast<uint8_t*>(&m_eapolFrame) + sizeof(EapolFrame) - KEY_DATA_SIZE);

	m_radio.sendPacket(m4);
	Log::info(LOG_COMPONENT, "EAPOL Message 4 sent");

	changeState(Joined);
}

bool Supplicant::changeState(const ApState to)
{
	ApState from;
	{
		std::lock_guard lock(m_stateMutex);
		if (m_state >= to)
			return false;

		from = m_state;
		m_state = to;
	}

	Log::info(LOG_COMPONENT, std::format("state {} -> {}", stateName(from), stateName(to)));

	m_stateCv.notify_all();

	return true;
}

void Supplicant::finishJoin()
{
	std::unique_lock lock(m_stateMutex);
	if (m_stateCv.wait_for(lock, std::chrono::milliseconds(MAX_WAITING_TIME)) == std::cv_status::timeout)
		throw std::runtime_error("Handshake message never arrived");

	if (m_state == Failed)
		throw std::runtime_error("Handshake failed");

	if (m_state != Joined)
		throw std::runtime_error("make you msg claude");
}

SessionKeys Supplicant::sessionKeys() const
{
	SessionKeys keys;
	if (m_securityType == NONE_SECURITY)
		return keys; // open network: nothing to encrypt with

	const std::span<const uint8_t> pairwiseKey = m_cryptoManager.tk();
	const std::span<const uint8_t> groupKey = m_cryptoManager.gtk();

	keys.pairwiseCipher = static_cast<Wifi::Wpa::CipherSuite>(m_pairSuite);
	keys.pairwiseKey.assign(pairwiseKey.begin(), pairwiseKey.end());
	keys.groupCipher = static_cast<Wifi::Wpa::CipherSuite>(m_groupSuite);
	keys.groupKey.assign(groupKey.begin(), groupKey.end());
	keys.groupKeyId = m_cryptoManager.gtkKeyId();
	return keys;
}
