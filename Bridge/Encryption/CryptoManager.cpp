// Created by yakov on 6/16/25.

#include "CryptoManager.h"
#include "Wifi/Security/Wpa.h"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <memory>
#include <stdexcept>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

using AkmSuite = Wifi::Wpa::AkmSuite;
using CipherSuite = Wifi::Wpa::CipherSuite;

constexpr uint16_t PSK_SIZE = 32; // PBKDF2 output = PMK for PSK AKMs
constexpr uint8_t KCK_SIZE = 16;
constexpr uint8_t KEK_SIZE = 16;
constexpr uint8_t MIC_SIZE = 16;

constexpr uint8_t TK128_SIZE = 16; // CCMP-128 / GCMP-128
constexpr uint8_t TK256_SIZE = 32; // CCMP-256 / GCMP-256

constexpr std::string_view PTK_LABEL = "Pairwise key expansion";
// Min(AA,SPA) || Max(AA,SPA) || Min(ANonce,SNonce) || Max(ANonce,SNonce)
constexpr size_t PTK_DATA_SIZE = 2 * MAC_SIZE_BYTES + 2 * NONCE_SIZE;

CryptoManager::~CryptoManager()
{
	OPENSSL_cleanse(m_pmk.data(), m_pmk.size());
	OPENSSL_cleanse(m_ptk.data(), m_ptk.size());
	OPENSSL_cleanse(m_gtk.data(), m_gtk.size());
}

void CryptoManager::setSuit(const uint64_t akmSuit, const uint64_t cipherSuit)
{
	Akm akm{};
	akm.suit = akmSuit;
	akm.kckSize = KCK_SIZE;
	akm.kekSize = KEK_SIZE;
	akm.micSize = MIC_SIZE;

	// 802.11-2020 12.7.3, table 12-11
	if (akmSuit == static_cast<uint8_t>(AkmSuite::Psk))
	{
		akm.kdfDigest = EVP_sha1();
		akm.micType = MicType::HmacSha1;
		akm.descriptorVersion = 2;
	}
	else if (akmSuit == static_cast<uint8_t>(AkmSuite::PskSha256))
	{
		akm.kdfDigest = EVP_sha256();
		akm.micType = MicType::AesCmac;
		akm.descriptorVersion = 3;
	}
	else
		throw std::invalid_argument("AKM " + std::to_string(akmSuit) + " is not supported yet (PSK and PSK-SHA256 are)");

	if (cipherSuit == static_cast<uint8_t>(CipherSuite::Ccmp128) || cipherSuit == static_cast<uint8_t>(CipherSuite::Gcmp128))
		m_tkSize = TK128_SIZE;
	else if (cipherSuit == static_cast<uint8_t>(CipherSuite::Ccmp256) || cipherSuit == static_cast<uint8_t>(CipherSuite::Gcmp256))
		m_tkSize = TK256_SIZE;
	else
		throw std::invalid_argument("Cipher " + std::to_string(cipherSuit) + " is not supported");

	m_akm = akm;
	m_cipherSuit = cipherSuit;
	m_ptk.clear(); // Keys of the previous suite are no longer valid
}

void CryptoManager::setPmk(const std::string& password, const std::string& ssid)
{
	requireSuite();

	// Passphrase -> PSK is always PBKDF2-HMAC-SHA1, 4096 rounds, 256 bits
	// (802.11-2020 J.4), whatever hash the AKM uses later.
	m_pmk.resize(PSK_SIZE);
	if (!PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
			reinterpret_cast<const unsigned char*>(ssid.data()), static_cast<int>(ssid.size()), PMK_ITERATIONS,
			EVP_sha1(), static_cast<int>(m_pmk.size()), m_pmk.data()))
		throw std::runtime_error("PBKDF2 failed");
}

void CryptoManager::setPtk(const std::span<const uint8_t, NONCE_SIZE> aNonce,
	const std::span<const uint8_t, NONCE_SIZE> sNonce, const Wifi::MacAddress& aa, const Wifi::MacAddress& spa)
{
	requireSuite();
	if (m_pmk.empty())
		throw std::logic_error("setPmk must be called before setPtk");

	// Both sides must build the exact same input, so order by value
	const bool macsSwapped = std::ranges::lexicographical_compare(spa, aa);
	const Wifi::MacAddress& minMac = macsSwapped ? spa : aa;
	const Wifi::MacAddress& maxMac = macsSwapped ? aa : spa;

	const bool noncesSwapped = std::ranges::lexicographical_compare(sNonce, aNonce);
	const auto minNonce = noncesSwapped ? sNonce : aNonce;
	const auto maxNonce = noncesSwapped ? aNonce : sNonce;

	std::array<uint8_t, PTK_DATA_SIZE> data{};
	auto out = data.begin();
	out = std::ranges::copy(minMac, out).out;
	out = std::ranges::copy(maxMac, out).out;
	out = std::ranges::copy(minNonce, out).out;
	std::ranges::copy(maxNonce, out);

	derivePtk(data);
}

void CryptoManager::derivePtk(const std::span<const uint8_t> data)
{
	const size_t ptkSize = m_akm.kckSize + m_akm.kekSize + m_tkSize;
	m_ptk.assign(ptkSize, 0);

	std::vector<uint8_t> input;
	uint8_t digest[EVP_MAX_MD_SIZE];
	unsigned int digestSize = 0;
	size_t offset = 0;

	if (m_akm.kdfDigest == EVP_sha1())
	{
		// PRF-n (802.11-2020 12.7.1.2): HMAC-SHA1(PMK, label || 0x00 || data || i), i = 0, 1, ...
		input.assign(PTK_LABEL.begin(), PTK_LABEL.end());
		input.push_back(0x00);
		input.insert(input.end(), data.begin(), data.end());
		input.push_back(0);

		for (uint8_t i = 0; offset < ptkSize; i++)
		{
			input.back() = i;
			if (!HMAC(m_akm.kdfDigest, m_pmk.data(), static_cast<int>(m_pmk.size()), input.data(), input.size(), digest,
					&digestSize))
				throw std::runtime_error("HMAC failed during PTK derivation");

			const size_t count = std::min<size_t>(ptkSize - offset, digestSize);
			std::copy_n(digest, count, m_ptk.begin() + static_cast<long>(offset));
			offset += count;
		}
	}
	else
	{
		// KDF-Hash-Length (802.11-2020 12.7.1.6.2):
		// HMAC-Hash(PMK, i || label || data || Length), i = 1, 2, ... and Length
		// in bits, both 16-bit little endian
		const uint16_t lengthBits = static_cast<uint16_t>(ptkSize * 8);

		input.assign(2, 0);
		input.insert(input.end(), PTK_LABEL.begin(), PTK_LABEL.end());
		input.insert(input.end(), data.begin(), data.end());
		input.push_back(lengthBits & 0xFF);
		input.push_back(lengthBits >> 8);

		for (uint16_t i = 1; offset < ptkSize; i++)
		{
			input[0] = i & 0xFF;
			input[1] = i >> 8;
			if (!HMAC(m_akm.kdfDigest, m_pmk.data(), static_cast<int>(m_pmk.size()), input.data(), input.size(), digest,
					&digestSize))
				throw std::runtime_error("HMAC failed during PTK derivation");

			const size_t count = std::min<size_t>(ptkSize - offset, digestSize);
			std::copy_n(digest, count, m_ptk.begin() + static_cast<long>(offset));
			offset += count;
		}
	}

	OPENSSL_cleanse(digest, sizeof(digest));
	OPENSSL_cleanse(input.data(), input.size());
}

std::span<const uint8_t> CryptoManager::tk() const
{
	requirePtk();
	return std::span(m_ptk).subspan(m_akm.kckSize + m_akm.kekSize, m_tkSize);
}

void CryptoManager::computeMic(const std::span<const uint8_t> eapol, const size_t micOffset, uint8_t* out) const
{
	requirePtk();
	if (micOffset + m_akm.micSize > eapol.size())
		throw std::invalid_argument("MIC offset is outside the EAPOL frame");

	// The MIC is computed with the MIC field set to zero
	std::vector<uint8_t> zeroed(eapol.begin(), eapol.end());
	std::fill_n(zeroed.begin() + static_cast<long>(micOffset), m_akm.micSize, 0);

	const uint8_t* kck = m_ptk.data();

	if (m_akm.micType == MicType::HmacSha1)
	{
		// HMAC-SHA1 gives 20 bytes; the MIC field takes the first 16
		uint8_t digest[EVP_MAX_MD_SIZE];
		unsigned int digestSize = 0;
		if (!HMAC(EVP_sha1(), kck, m_akm.kckSize, zeroed.data(), zeroed.size(), digest, &digestSize))
			throw std::runtime_error("HMAC calculation failed");
		std::copy_n(digest, m_akm.micSize, out);
		return;
	}

	// AES-128-CMAC with the KCK
	std::unique_ptr<EVP_MAC, decltype(&EVP_MAC_free)> mac(EVP_MAC_fetch(nullptr, "CMAC", nullptr), EVP_MAC_free);
	if (!mac)
		throw std::runtime_error("CMAC is not available in OpenSSL");
	std::unique_ptr<EVP_MAC_CTX, decltype(&EVP_MAC_CTX_free)> ctx(EVP_MAC_CTX_new(mac.get()), EVP_MAC_CTX_free);
	if (!ctx)
		throw std::runtime_error("EVP_MAC_CTX_new failed");

	char cipherName[] = "AES-128-CBC";
	const OSSL_PARAM params[] = {
		OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, cipherName, 0),
		OSSL_PARAM_construct_end(),
	};

	size_t outSize = 0;
	if (!EVP_MAC_init(ctx.get(), kck, m_akm.kckSize, params) ||
		!EVP_MAC_update(ctx.get(), zeroed.data(), zeroed.size()) ||
		!EVP_MAC_final(ctx.get(), out, &outSize, m_akm.micSize) || outSize != m_akm.micSize)
		throw std::runtime_error("AES-CMAC calculation failed");
}

void CryptoManager::setMic(const std::span<uint8_t> eapol, const size_t micOffset) const
{
	uint8_t mic[EVP_MAX_MD_SIZE];
	computeMic(eapol, micOffset, mic);
	std::copy_n(mic, m_akm.micSize, eapol.begin() + static_cast<long>(micOffset));
}

void CryptoManager::setMic(EapolFrame& eapol, const size_t eapolLength) const
{
	constexpr size_t MIC_OFFSET = offsetof(EapolFrame, keyDesc) + offsetof(WPA2KeyDesc, mic) -
		offsetof(EapolFrame, eapolHeader);
	if (m_akm.micSize != sizeof(eapol.keyDesc.mic))
		throw std::logic_error("EapolFrame only has room for a 16-byte MIC");

	setMic(std::span(reinterpret_cast<uint8_t*>(&eapol.eapolHeader), eapolLength), MIC_OFFSET);
}

bool CryptoManager::checkMic(const std::span<const uint8_t> eapol, const size_t micOffset) const
{
	uint8_t expected[EVP_MAX_MD_SIZE];
	computeMic(eapol, micOffset, expected);
	// Constant time, so the comparison does not leak how many bytes matched
	return CRYPTO_memcmp(expected, eapol.data() + micOffset, m_akm.micSize) == 0;
}

uint8_t CryptoManager::decryptGtk(const std::span<const uint8_t> keyData)
{
	requirePtk();

	// AES key wrap (RFC 3394): input is n*8 bytes incl. the 8-byte integrity
	// block, output 8 bytes shorter. The integrity check covers the whole
	// block, so all of it must be unwrapped at once.
	if (keyData.size() < 16 || keyData.size() % 8 != 0)
		throw std::runtime_error("M3: invalid encrypted key data length " + std::to_string(keyData.size()));

	const uint8_t* kek = m_ptk.data() + m_akm.kckSize;
	const EVP_CIPHER* cipher = (m_akm.kekSize == 16) ? EVP_aes_128_wrap() : EVP_aes_256_wrap();

	std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
	if (!ctx)
		throw std::runtime_error("EVP_CIPHER_CTX_new failed");

	// OpenSSL refuses wrap modes through EVP unless explicitly allowed
	EVP_CIPHER_CTX_set_flags(ctx.get(), EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);

	if (!EVP_DecryptInit_ex(ctx.get(), cipher, nullptr, kek, nullptr))
		throw std::runtime_error("EVP_DecryptInit_ex failed");

	std::vector<uint8_t> plain(keyData.size()); // unwrap writes size - 8
	int outLen = 0;
	int finalLen = 0;
	if (!EVP_DecryptUpdate(ctx.get(), plain.data(), &outLen, keyData.data(), static_cast<int>(keyData.size())) ||
		!EVP_DecryptFinal_ex(ctx.get(), plain.data() + outLen, &finalLen))
		throw std::runtime_error("M3: key data unwrap failed (wrong KEK?)");
	plain.resize(outLen + finalLen);

	// Walk the elements: RSN IE (0x30), KDEs (0xdd len OUI type data...),
	// padding (0xdd followed by zeros). GTK KDE: 0xdd len 00-0f-ac 01
	// keyid/tx reserved GTK.
	constexpr uint8_t KDE_TYPE = 0xdd;
	constexpr uint8_t GTK_KDE_HEADER[] = {0x00, 0x0f, 0xac, 0x01};
	constexpr size_t GTK_KDE_PREFIX = sizeof(GTK_KDE_HEADER) + 2; // OUI+type, keyid/tx, reserved

	uint8_t keyId = 0;
	bool found = false;
	for (size_t i = 0; i + 2 <= plain.size();)
	{
		const uint8_t type = plain[i];
		const uint8_t len = plain[i + 1];

		if (type == KDE_TYPE && len == 0)
			break; // padding
		if (i + 2 + len > plain.size())
			break;

		const uint8_t* body = plain.data() + i + 2;
		if (type == KDE_TYPE && len > GTK_KDE_PREFIX && memcmp(body, GTK_KDE_HEADER, sizeof(GTK_KDE_HEADER)) == 0)
		{
			OPENSSL_cleanse(m_gtk.data(), m_gtk.size());
			m_gtk.assign(body + GTK_KDE_PREFIX, body + len);
			keyId = body[sizeof(GTK_KDE_HEADER)] & 0x03;
			found = true;
			break;
		}

		i += 2 + len;
	}

	OPENSSL_cleanse(plain.data(), plain.size());
	if (!found)
		throw std::runtime_error("M3: no GTK KDE in key data");

	m_gtkKeyId = keyId;
	return keyId;
}

void CryptoManager::requireSuite() const
{
	if (m_akm.suit == 0)
		throw std::logic_error("setSuit must be called first");
}

void CryptoManager::requirePtk() const
{
	if (m_ptk.empty())
		throw std::logic_error("setPtk must be called first");
}

void CryptoManager::printPacketDebug(const u_char* packet, const uint32_t length)
{
	std::cout << std::hex << std::setfill('0');

	for (size_t i = 0; i < length; ++i)
		std::cout << std::setw(2) << static_cast<unsigned>(packet[i]) << ' ';

	std::cout << std::dec << std::endl;
}
