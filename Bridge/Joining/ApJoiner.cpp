// Created by yakov on 6/13/25.

#include "ApJoiner.h"
#include "../Encryption/CryptoManager.h"

#include <cstring>
#include <format>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <vector>
#include <openssl/evp.h>
#include <sys/random.h>

#include "Wifi/Assoc.h"
#include "Wifi/Auth.h"
#include "Wifi/Probe.h"
#include "Wifi/Wpa.h"


ApJoiner::ApJoiner(const Wifi::MacAddress& mac, const std::string& ssid, const std::string& password) : m_aid(0), m_securityType(0),
	m_groupSuite(0), m_akmSuite(0), m_pairSuite(0), m_bssid{},
	m_interfaceHandler(InterfaceHandler::getInstance()), m_deviceMac(mac),
	m_radio(Radio::getInstance()), m_cryptoManager(), m_ssid(ssid), m_password(password)
{
	connect();
}

ApJoiner::~ApJoiner()
{
	//todo deauth here for clean up
}

void ApJoiner::connect()
{
	if (m_ssid.size() > SSID_SIZE_BYTES)
		throw std::invalid_argument("Network name is too long");

	if (m_password.empty())
		throw std::invalid_argument("Network name is empty");

	m_radio.toggleSniffing();

	try
	{
		this->getNetworkInfo();
		this->authenticateNetwork();
		this->associateNetwork();

		if (m_securityType != NONE_SECURITY)
			this->performHandshake();

		this->setIp();
	}
	catch (...)
	{
		printRxStats();
		throw;
	}

	printRxStats();
}

Wifi::MacAddress ApJoiner::getApMac() const
{
	return m_bssid;
}

void ApJoiner::printRxStats() const
{
	const auto [toUs, retries] = m_radio.getRxStats();
	std::cout << "Frames to us: " << toUs << ", retransmitted by the AP: " << retries;
	if (toUs > 0)
		std::cout << " (" << (100 * retries / toUs) << "%)";
	std::cout << (m_interfaceHandler.hasHardwareAck() ? " [hardware ACK]" : " [software ACK]")
		<< std::endl;
}

/*-------------------------------*/
/* GATHER DATA ABOUT THE NETWORK */
/*-------------------------------*/

void ApJoiner::getNetworkInfo()
{
	uint8_t channel = 0;

	Wifi::Probe::Request req = Wifi::Probe::Request::create(m_deviceMac, m_ssid, 1);

	// Iterate over all the channels and probe for the network
	for (channel = 1; channel <= CHANNELS; channel++)
	{
		if (!m_interfaceHandler.setInterfaceChannel(channel))
		{
			std::cerr << "Cannot set interface channel " << channel << std::endl;
			continue;
		}

		for (int i = 0; i < PROBE_COUNT; i++)
		{
			m_radio.sendPacket(req.build());

			while (m_radio.waitForPacket(MAX_WAITING_TIME, Radio::frameKey(Wifi::ManagementSubtype::ProbeResp)))
			{
				auto ret = m_radio.getPacket(Radio::frameKey(Wifi::ManagementSubtype::ProbeResp));
				if (!ret.has_value())
					break;

				auto& frame = *ret;

				auto bss = Wifi::Bss::parse(frame);
				if (!bss)
					continue; // truncated / malformed

				// Analyze the packet and update the info about the network
				if (bss->ssid != m_ssid)
					continue;

				const bool found = this->parseNetworkInfo(*bss);
				m_radio.changeMacAp(bss->bssid);

				if (found)
					return;
			}
		}

		req.setChannel(channel + 1);
	}

	throw std::invalid_argument("cannot find specified network");
}

bool ApJoiner::parseNetworkInfo(const Wifi::Bss &bss)
{
	// Validate the network name
	m_bssid = bss.bssid;

	// Choose the best akm and cipher suit.
	setSecurity(bss);

	m_supportedRates = bss.supportedRates();

	return true;
}

void ApJoiner::setSecurity(const Wifi::Bss& bss)
{
	using Flag = Wifi::Wpa::Flag;
	using Akm = Wifi::Wpa::AkmSuite;
	using Cipher = Wifi::Wpa::CipherSuite;
	using Capability = Wifi::Wpa::RsnCapability;

	if (bss.isOpen())
	{
		m_securityType = NONE_SECURITY;
		m_rsn.clear();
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

	// Update the crypto manager to the chosen suit
	m_cryptoManager.setSuit(m_akmSuite, m_pairSuite);
	// Calculate the PMK
	m_cryptoManager.setPmk(m_password, m_ssid);
}

/*-----------------------------*/
/* AUTHENTICATE TO THE NETWORK */
/*-----------------------------*/

void ApJoiner::authenticateNetwork()
{
	Wifi::Auth authReq = Wifi::Auth::create(m_bssid, m_deviceMac, m_bssid);

	m_radio.emptyQueue(Radio::frameKey(Wifi::ManagementSubtype::Auth));

	// Send auth frame to the AP and retry up to MAX_AUTH_ATTEMPTS times
	for (uint8_t counter = 0; counter < MAX_AUTH_ATTEMPTS; counter++)
	{
		m_radio.sendPacket(authReq.build());

		while (m_radio.waitForPacket(MAX_WAITING_TIME, Radio::frameKey(Wifi::ManagementSubtype::Auth)))
		{
			auto frame = m_radio.getPacket(Radio::frameKey(Wifi::ManagementSubtype::Auth));
			if (!frame)
				break;

			const auto authResp = Wifi::Auth::parse(*frame);
			if (!authResp)
				continue;

			// Check the status code
			if (!authResp->succeeded())
				throw std::runtime_error("Auth: Ap returned status failed to authenticate. If the network is busy please try again later");

			return;
		}
	}

	throw std::runtime_error("Cannot authenticate to the network. Please check connection and signal strength");
}

/*--------------------------*/
/* ASSOCIATE TO THE NETWORK */
/*--------------------------*/

void ApJoiner::associateNetwork()
{
	Wifi::Assoc::Request assocReq = Wifi::Assoc::Request::create(m_bssid, m_deviceMac, m_bssid, m_ssid, m_interfaceHandler.getInterfaceChannel());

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

	m_radio.emptyQueue(Radio::frameKey(Wifi::ManagementSubtype::AssocResp));

	for (uint8_t counter = 0; counter < MAX_ASSOC_ATTEMPTS; counter++)
	{
		m_radio.sendPacket(assocReq.build());

		while (m_radio.waitForPacket(MAX_WAITING_TIME, Radio::frameKey(Wifi::ManagementSubtype::AssocResp)))
		{
			auto frame = m_radio.getPacket(Radio::frameKey(Wifi::ManagementSubtype::AssocResp));
			if (!frame)
				break;

			auto assocResp = Wifi::Assoc::Response::parse(*frame);
			if (!assocResp)
				continue; // truncated / malformed

			// Check the status code
			if (!assocResp->succeeded())
				throw std::runtime_error("Ap returned status failed to assoc. If the network is busy please try again later");

			m_aid = assocResp->aid();
			return;
		}
	}

	throw std::runtime_error("Assoc: Ap is not responding please try again later the network might be busy");
}

/*-----------------------------------------*/
/* PERFORM THE HANDSHAKE AND EXCHANGE KEYS */
/*-----------------------------------------*/

void ApJoiner::performHandshake()
{
	if (m_securityType == Wifi::Wpa::Flag::Wpa2 || m_akmSuite == static_cast<uint8_t>(Wifi::Wpa::AkmSuite::PskSha384))
		performHandshakeNonSAE(); // Connection using normal psk calculations
	else
		performHandshakeSAE(); // Connection using SAE (wpa3)
}

void ApJoiner::performHandshakeNonSAE()
{
	using Wifi::Wpa;

	const Wpa::EapolKey m1 = getHandshakePacketNonSAE();
	if (m1.message() != Wpa::HandshakeMessage::M1)
		throw std::runtime_error("Invalid wpa data");

	uint8_t sNonce[NONCE_SIZE];
	if (getrandom(sNonce, sizeof(sNonce), 0) != sizeof(sNonce))
		throw std::invalid_argument("Failed to generate SNonce");

	m_cryptoManager.setPtk(m1.nonce, sNonce, m_bssid, m_deviceMac);

	// Size of the EAPOL frame the MIC covers: header + key descriptor
	constexpr size_t EAPOL_FULL_SIZE = sizeof(EAPOLHeader) + sizeof(WPA2KeyDesc);
	// Key data (RSN IE: tag + length + body) only goes in M2
	constexpr size_t KEY_DATA_SIZE = 2 + RSN_INFO_SIZE;

	// Each frame needs its own sequence number or the AP drops it as a duplicate
	static uint16_t eapolSeq = 0x100;

	// Construct the m2
	EapolFrame eapol { .keyDesc = { .replayCounter = htobe64(m1.replayCounter) }};

	eapol.eapolHeader.version = m1.version; // answer with the AP's EAPOL version
	eapol.frameHeader.seqControl = static_cast<uint16_t>(eapolSeq++ << 4);
	// Low 3 bits: key descriptor version, 2 for PSK, 3 for PSK-SHA256
	eapol.keyDesc.keyInfo = htons((INFORMATION_FLAG_M2 & ~0x7) | m_cryptoManager.keyDescriptorVersion());

	memcpy(eapol.keyDesc.nonce, sNonce, NONCE_SIZE);
	// Must be byte-identical to the RSN IE of the association request
	memcpy(eapol.keyDesc.keyData, m_rsn.data(), std::min<size_t>(m_rsn.size(), RSN_INFO_SIZE));

	m_cryptoManager.setMic(eapol, EAPOL_FULL_SIZE);

	memcpy(eapol.frameHeader.addr1, m_bssid.data(), MAC_SIZE_BYTES);
	memcpy(eapol.frameHeader.addr2, m_deviceMac.data(), MAC_SIZE_BYTES);
	memcpy(eapol.frameHeader.addr3, m_bssid.data(), MAC_SIZE_BYTES);

	std::vector m2(reinterpret_cast<uint8_t*>(&eapol), reinterpret_cast<uint8_t*>(&eapol) + sizeof(eapol));

	m_radio.sendPacket(m2);

	// Wait for M3. A repeated M1 (the AP retrying before our M2 arrived)
	// is skipped instead of aborting the handshake.
	Wpa::EapolKey m3;
	for (int attempt = 0;; attempt++)
	{
		m3 = getHandshakePacketNonSAE();
		const Wpa::HandshakeMessage message = m3.message();

		if (message == Wpa::HandshakeMessage::M3)
			break;

		if (message != Wpa::HandshakeMessage::M1 || attempt >= MAX_EAPOL_RECEIVE)
			throw std::runtime_error("Expected EAPOL M3, got message " + std::to_string(static_cast<int>(message)));
	}

	// Encrypted key data: RSN IE + GTK KDE, AES key-wrapped with the KEK
	const uint8_t keyId = m_cryptoManager.decryptGtk(m3.keyData);
	std::cout << "GTK installed (key id " << static_cast<int>(keyId) << ")" << std::endl;

	// M4: same replay counter as M3, no nonce, no key data
	eapol.frameHeader.seqControl = static_cast<uint16_t>(eapolSeq++ << 4);
	eapol.keyDesc.keyInfo = htons((INFORMATION_FLAG_M4 & ~0x7) | m_cryptoManager.keyDescriptorVersion());
	eapol.keyDesc.replayCounter = htobe64(m3.replayCounter);
	memset(eapol.keyDesc.nonce, 0, NONCE_SIZE);
	eapol.keyDesc.keyDataLength = 0;
	eapol.eapolHeader.length = htons(sizeof(WPA2KeyDesc) - KEY_DATA_SIZE);

	m_cryptoManager.setMic(eapol, EAPOL_FULL_SIZE - KEY_DATA_SIZE);

	std::vector m4(reinterpret_cast<uint8_t*>(&eapol),
		reinterpret_cast<uint8_t*>(&eapol) + sizeof(EapolFrame) - KEY_DATA_SIZE);

	m_radio.sendPacket(m4);

	// Handshake finished(no SAE)
	std::cout << "finished EAPOL" << std::endl;
}

void ApJoiner::performHandshakeSAE()
{
}

Wifi::Wpa::EapolKey ApJoiner::getHandshakePacketNonSAE()
{
	for (int i = 0; i <= MAX_EAPOL_RECEIVE; i++)
	{
		while (m_radio.waitForPacket(MAX_WAITING_TIME, Radio::EAPOL_KEY))
		{
			const std::optional<Wifi::Frame> frame = m_radio.getPacket(Radio::EAPOL_KEY);
			if (!frame)
				break;

			// The EAPOL queue only holds EAPOL frames; skip ones that are not a valid EAPOL-Key
			if (std::optional<Wifi::Wpa::EapolKey> key = Wifi::Wpa::EapolKey::parse(*frame))
				return std::move(*key);
		}
	}

	throw std::runtime_error("Ap is not starting the EAPOL handshake");
}

void ApJoiner::setIp()
{
	
}

SessionKeys ApJoiner::sessionKeys() const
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
