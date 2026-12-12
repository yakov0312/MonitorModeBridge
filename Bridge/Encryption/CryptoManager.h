// Created by yakov on 6/16/25.

#pragma once

#include "../Constants/WifiDefenitions.h"
#include "Wifi/Core/Common.h"

#include <array>
#include <span>
#include <string>
#include <vector>

#include <openssl/types.h>

// Keys of the 4-way handshake. Supported:
//   AKM 2 (PSK):        PRF-SHA1,   HMAC-SHA1-128 MIC, key descriptor version 2
//   AKM 6 (PSK-SHA256): KDF-SHA256, AES-128-CMAC MIC,  key descriptor version 3
// with CCMP-128/256 and GCMP-128/256 as the pairwise cipher.
class CryptoManager
{
public:
	CryptoManager() = default;
	~CryptoManager(); // Wipes the keys from memory

	CryptoManager(const CryptoManager&) = delete;
	CryptoManager& operator=(const CryptoManager&) = delete;

	// Suite type numbers (Wifi::Wpa::AkmSuite / CipherSuite values)
	void setSuit(uint64_t akmSuit, uint64_t cipherSuit);
	void setPmk(const std::string& password, const std::string& ssid);
	// aa = AP MAC, spa = our MAC. Nonce order does not matter.
	void setPtk(std::span<const uint8_t, NONCE_SIZE> aNonce, std::span<const uint8_t, NONCE_SIZE> sNonce,
		const Wifi::MacAddress& aa, const Wifi::MacAddress& spa);

	// eapol: the EAPOL frame from the EAPOL header on. The MIC field at
	// micOffset is zeroed, the MIC is computed over everything and written there.
	void setMic(std::span<uint8_t> eapol, size_t micOffset) const;
	// Same for the hand-built EapolFrame: eapolLength bytes from the EAPOL header
	void setMic(EapolFrame& eapol, size_t eapolLength) const;
	// Checks the MIC of a received EAPOL frame (M3). False = wrong password or forged.
	[[nodiscard]] bool checkMic(std::span<const uint8_t> eapol, size_t micOffset) const;

	// Unwrap M3's encrypted key data (AES key wrap with the KEK) and take the
	// GTK out of its GTK KDE. Returns the GTK key id.
	uint8_t decryptGtk(std::span<const uint8_t> keyData);

	// Key information "version" bits the EAPOL-Key frames we send must carry
	[[nodiscard]] uint8_t keyDescriptorVersion() const { return m_akm.descriptorVersion; }
	[[nodiscard]] size_t micSize() const { return m_akm.micSize; }
	[[nodiscard]] std::span<const uint8_t> tk() const;
	[[nodiscard]] std::span<const uint8_t> gtk() const { return m_gtk; }
	[[nodiscard]] uint8_t gtkKeyId() const { return m_gtkKeyId; }

	static void printPacketDebug(const u_char* packet, uint32_t length);

private:
	enum class MicType : uint8_t
	{
		HmacSha1,
		AesCmac,
	};

	struct Akm
	{
		uint64_t suit = 0;
		const EVP_MD* kdfDigest = nullptr; // SHA1 = 802.11 PRF, else 802.11 KDF
		MicType micType = MicType::HmacSha1;
		uint8_t descriptorVersion = 0;
		uint8_t kckSize = 0;
		uint8_t kekSize = 0;
		uint8_t micSize = 0;
	};

	// PTK = KCK || KEK || TK
	void derivePtk(std::span<const uint8_t> data);
	void computeMic(std::span<const uint8_t> eapol, size_t micOffset, uint8_t* out) const;
	void requireSuite() const;
	void requirePtk() const;

	Akm m_akm;
	uint64_t m_cipherSuit = 0;
	uint8_t m_tkSize = 0;

	std::vector<uint8_t> m_pmk;
	std::vector<uint8_t> m_ptk;
	std::vector<uint8_t> m_gtk;
	uint8_t m_gtkKeyId = 0;
};
