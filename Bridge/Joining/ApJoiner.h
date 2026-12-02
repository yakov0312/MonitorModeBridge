// Created by yakov on 6/13/25.

#pragma once

#include <Constants/WifiDefenitions.h>
#include <Encryption/CryptoManager.h>
#include <Encryption/SessionKeys.h>
#include <Interface/InterfaceHandler.h>
#include <Radio/Radio.h>

#include <vector>

#include "Wifi/Bss.h"
#include "Wifi/Wpa.h"

constexpr uint8_t MAX_TIMEOUTS = 5;

class ApJoiner
{
public:
	ApJoiner(const Wifi::MacAddress& mac, const std::string& ssid, const std::string& password);
	~ApJoiner();
	void connect();

	[[nodiscard]] Wifi::MacAddress getApMac() const;
	// The keys from the 4-way handshake (valid once connect() finished).
	// Open network: empty keys, frames are sent and received unencrypted.
	[[nodiscard]] SessionKeys sessionKeys() const;

private:
	void getNetworkInfo();
	bool parseNetworkInfo(const Wifi::Bss& bss);
	void authenticateNetwork();
	void associateNetwork();
	void performHandshake();
	void setIp(); // Use dhcp

	// Handshake related
	Wifi::Wpa::EapolKey getHandshakePacketNonSAE();

	void printRxStats() const;
	void performHandshakeNonSAE();
	void performHandshakeSAE();

	// Helpers
	void setSecurity(const Wifi::Bss& bss);

	uint16_t m_aid;
	uint64_t m_securityType;
	std::vector<uint8_t> m_rsn; // Our RSN element body, empty for open networks
	uint64_t m_groupSuite;
	uint64_t m_akmSuite;
	uint64_t m_pairSuite;
	Wifi::MacAddress m_bssid;
	std::string m_ssid;

	InterfaceHandler& m_interfaceHandler;

	// AP
	std::string m_password;
	std::vector<uint8_t> m_supportedRates;

	Wifi::MacAddress m_deviceMac;

	Radio& m_radio;
	CryptoManager m_cryptoManager;
};
