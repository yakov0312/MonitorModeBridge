// The keys a connection uses after the 4-way handshake: Supplicant hands them
// out, SecureWifiLink encrypts and decrypts with them.

#pragma once

#include "Wifi/Security/Wpa.h"

#include <cstdint>
#include <vector>

// Keys from the 4-way handshake (CryptoManager)
struct SessionKeys
{
	// Pairwise key (TK): unicast frames between us and the AP. Key id 0 in the CCMP header.
	Wifi::Wpa::CipherSuite pairwiseCipher = Wifi::Wpa::CipherSuite::Ccmp128;
	std::vector<uint8_t> pairwiseKey;

	// Group key (GTK): broadcast / multicast frames from the AP. Key id 1-3 in the CCMP header.
	Wifi::Wpa::CipherSuite groupCipher = Wifi::Wpa::CipherSuite::Ccmp128;
	std::vector<uint8_t> groupKey;
	uint8_t groupKeyId = 0;
};
