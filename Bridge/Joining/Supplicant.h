// Created by yakov on 6/13/25.
//
// Supplicant: joins one AP that NetworkResolver already found:
// Authentication -> Association -> 4-way handshake.
//
// Gets its frames from the connection's SecureWifiLink, never from Radio:
//   every management frame -> handleManagementFrame -> on...() by subtype
//   EAPOL (EtherType 0x888E) -> handleEapolPacket
//
// The link doesn't look at subtypes: this class routes them, because only it
// knows the state, and the state decides what a frame means (an Auth while
// connected is junk, a Deauth always ends the connection).
//
//   Auth / Assoc:    we ask, the AP answers. sendAndWait() sends the request,
//                    waits for the one expected answer and resends on timeout.
//   4-way handshake: the AP drives it (it resends M1 / M3 itself), so the EAPOL
//                    receiver answers each message as it arrives, no waiting.
//
// Registers on the link in the constructor and unregisters in the destructor,
// so the link must outlive the joiner (declare it before the joiner).

#pragma once

#include <Constants/WifiDefenitions.h>
#include <Encryption/CryptoManager.h>
#include <Encryption/SessionKeys.h>
#include <Interface/InterfaceHandler.h>
#include <Radio/Radio.h>

#include <condition_variable>
#include <mutex>
#include <span>
#include <vector>

#include "Protocols/Link/EtherType.h"
#include "Stack/Link/SecureWifiLink.h"
#include "Wifi/Management/Bss.h"
#include "Wifi/Security/Wpa.h"

enum ApState : uint8_t
{
	None = 0,
	Authed = 1,
	Associated = 2,
	Handshake = 3,
	Joined = 4,
	Failed = 5,
};

// For logs
constexpr const char* stateName(const ApState state)
{
	switch (state)
	{
	case None: return "None";
	case Authed: return "Authed";
	case Associated: return "Associated";
	case Handshake: return "Handshake";
	case Joined: return "Joined";
	case Failed: return "Failed";
	}
	return "Unknown";
}

class Supplicant
{
public:
	// bss: the AP from NetworkResolver. The radio must already be on its channel.
	Supplicant(SecureWifiLink& link, const Wifi::Bss& bss, const std::string& password);
	~Supplicant();

	// The receivers hold this
	Supplicant(const Supplicant&) = delete;
	Supplicant& operator=(const Supplicant&) = delete;

	// Blocks until joined. Throws when the AP refuses, doesn't answer, or kicks us out.
	void connect();

	// The keys from the 4-way handshake (valid once connect() finished).
	// Open network: empty keys, frames are sent and received unencrypted.
	[[nodiscard]] SessionKeys sessionKeys() const;

private:
	// Steps of connect()
	void authenticate();
	void associate();
	void waitForHandshake();

	// Sends request and waits for expectedSubtype from the AP, resending on timeout.
	// nullopt: no answer after every attempt.
	bool sendAndWait(std::span<uint8_t> request,
	                 ApState expectedState, uint8_t attempts);

	// Receivers: run on the Radio receive thread, must never block
	void handleManagementFrame(const Wifi::Frame& frame);
	void handleEapolPacket(Link::EtherType etherType, const Wifi::MacAddress& senderMac, std::span<const uint8_t> packet);

	// Management frames by subtype, called by handleManagementFrame
	void onAuth(const Wifi::Frame& frame);
	void onAssocResponse(const Wifi::Frame& frame);
	void onKickedOut(const Wifi::Frame& frame); // Deauth / Disassoc
	void onAction(const Wifi::Frame& frame);    // Action / Action No Ack
	void onBeacon(const Wifi::Frame& frame);

	// 4-way handshake steps, called by handleEapolPacket
	void handleM1(const Wifi::Wpa::EapolKey& m1);
	void handleM3(const Wifi::Wpa::EapolKey& m3);

	// Moves from -> to and wakes every wait. Does nothing if the state isn't from anymore.
	bool changeState(ApState to);

	// Ends the join, wakes connect()
	void finishJoin();

	// Helpers
	void setSecurity(const Wifi::Bss& bss);
	void printRxStats() const;

	// Network
	Wifi::MacAddress m_bssid;
	Wifi::MacAddress m_stationMac;
	std::string m_ssid;
	std::string m_password;
	std::vector<uint8_t> m_supportedRates;

	// Security
	uint16_t m_aid;
	uint64_t m_securityType;
	std::vector<uint8_t> m_rsn; // Our RSN element body, empty for open networks
	uint64_t m_groupSuite;
	uint64_t m_akmSuite;
	uint64_t m_pairSuite;

	// The one answer sendAndWait is waiting for
	ApState m_state;
	std::mutex m_stateMutex;
	std::condition_variable m_stateCv;

	// 4-way handshake, kept between M1 and M3
	// Replay counter of the last EAPOL-Key with a checked MIC (M3, group M1); older or equal ones are replays
	std::optional<uint64_t> m_lastReplayCounter;
	uint8_t m_sNonce[NONCE_SIZE];
	bool m_hasSNonce = false; // one SNonce per handshake: every M2 must carry the same one
	EapolFrame m_eapolFrame;
	uint16_t m_eapolSequence;

	SecureWifiLink& m_link;
	SecureWifiLink::ReceiverId m_eapolReceiverId;

	InterfaceHandler& m_interfaceHandler;
	Radio& m_radio;
	CryptoManager m_cryptoManager;
};
