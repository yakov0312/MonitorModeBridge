#include "Wifi/Security/Ccmp.h"

#include <memory>
#include <stdexcept>

#include <openssl/evp.h>

namespace Wifi
{

using Cipher = Wpa::CipherSuite;

constexpr uint8_t EXT_IV = 0x20;
constexpr size_t CCM_NONCE_LENGTH = 13;
constexpr size_t GCM_NONCE_LENGTH = 12;
constexpr size_t MAX_AAD_LENGTH = 30; // FC + 3 addresses + SC + addr4 + QoS

// Frame control bits (as a little-endian 16-bit value)
constexpr uint16_t FC_SUBTYPE_LOW_BITS = 0x0070; // subtype bits 4-6, the QoS bit (7) stays
constexpr uint16_t FC_RETRY = 0x0800;
constexpr uint16_t FC_POWER_MANAGEMENT = 0x1000;
constexpr uint16_t FC_MORE_DATA = 0x2000;
constexpr uint16_t FC_PROTECTED = 0x4000;
constexpr uint16_t FC_ORDER = 0x8000;

namespace
{
	struct Layout
	{
		size_t headerLength = 0;
		std::vector<uint8_t> aad;
		uint8_t nonceFlags = 0; // CCMP only: priority, management bit
	};

	bool isGcmp(const Cipher cipher)
	{
		return cipher == Cipher::Gcmp128 || cipher == Cipher::Gcmp256;
	}

	size_t keyLength(const Cipher cipher)
	{
		return cipher == Cipher::Ccmp128 || cipher == Cipher::Gcmp128 ? 16 : 32;
	}

	const EVP_CIPHER* evpCipher(const Cipher cipher)
	{
		switch (cipher)
		{
		case Cipher::Ccmp128:
			return EVP_aes_128_ccm();
		case Cipher::Ccmp256:
			return EVP_aes_256_ccm();
		case Cipher::Gcmp128:
			return EVP_aes_128_gcm();
		case Cipher::Gcmp256:
			return EVP_aes_256_gcm();
		default:
			throw std::invalid_argument("Cipher is not CCMP/GCMP");
		}
	}

	// AAD and nonce flags, 802.11-2020 12.5.3.3.3 (also used by GCMP)
	std::optional<Layout> layout(const std::span<const uint8_t> mpdu)
	{
		Layout out;
		const auto header = MacHeader::parse(mpdu, out.headerLength);
		if (!header || header->frameControl.type == FrameType::Control)
			return std::nullopt;

		uint16_t fc = static_cast<uint16_t>(mpdu[0] | mpdu[1] << 8);
		const bool qos = header->qosControl.has_value();
		if (header->frameControl.type == FrameType::Data)
		{
			fc &= ~FC_SUBTYPE_LOW_BITS;
			if (qos)
			{
				fc &= ~FC_ORDER;
				out.nonceFlags = *header->qosControl & 0x0F; // priority
			}
		}
		else
			out.nonceFlags = 0x10; // management frame

		fc &= ~(FC_RETRY | FC_POWER_MANAGEMENT | FC_MORE_DATA);
		fc |= FC_PROTECTED;

		out.aad.reserve(MAX_AAD_LENGTH);
		ByteWriter w(out.aad);
		w.le16(fc);
		w.bytes(mpdu.subspan(4, 3 * MAC_LENGTH));                  // addr1-3
		w.le16(static_cast<uint16_t>((mpdu[22] | mpdu[23] << 8) & 0x000F)); // fragment number only
		if (header->addr4)
			w.bytes(*header->addr4);
		if (qos)
		{
			// TID and the low bits only: EOSP, ack policy and A-MSDU are masked
			w.u8(static_cast<uint8_t>(*header->qosControl & 0x0F));
			w.u8(0);
		}
		return out;
	}

	// The PN is written least significant byte first in the CCMP header, most
	// significant first in the nonce
	void writeNonce(uint8_t* nonce, const Cipher cipher, const Layout& layout, const std::span<const uint8_t> mpdu,
		const uint64_t pn)
	{
		size_t i = 0;
		if (!isGcmp(cipher))
			nonce[i++] = layout.nonceFlags;
		for (size_t a = 0; a < MAC_LENGTH; a++)
			nonce[i++] = mpdu[10 + a]; // addr2 (transmitter)
		for (int shift = 40; shift >= 0; shift -= 8)
			nonce[i++] = static_cast<uint8_t>(pn >> shift);
	}

	using CipherContext = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

	CipherContext newContext()
	{
		CipherContext ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
		if (!ctx)
			throw std::runtime_error("EVP_CIPHER_CTX_new failed");
		return ctx;
	}
}

bool Ccmp::supports(const Cipher cipher)
{
	return cipher == Cipher::Ccmp128 || cipher == Cipher::Ccmp256 || cipher == Cipher::Gcmp128 ||
		cipher == Cipher::Gcmp256;
}

size_t Ccmp::micLength(const Cipher cipher)
{
	return cipher == Cipher::Ccmp128 ? 8 : 16;
}

std::vector<uint8_t> Ccmp::encrypt(const std::span<const uint8_t> mpdu, const std::span<const uint8_t> tk,
	const Cipher cipher, const uint64_t pn, const uint8_t keyId)
{
	if (!supports(cipher) || tk.size() != keyLength(cipher))
		throw std::invalid_argument("CCMP/GCMP: wrong cipher or key length");
	const auto layoutResult = layout(mpdu);
	if (!layoutResult)
		throw std::invalid_argument("CCMP/GCMP: not a data or management frame");
	const Layout& l = *layoutResult;

	const auto plaintext = mpdu.subspan(l.headerLength);
	const size_t micLen = micLength(cipher);
	const bool gcm = isGcmp(cipher);

	std::vector<uint8_t> out;
	out.reserve(mpdu.size() + HEADER_LENGTH + micLen);
	out.assign(mpdu.begin(), mpdu.begin() + static_cast<long>(l.headerLength));
	out[1] |= FC_PROTECTED >> 8;

	// CCMP/GCMP header: PN0 PN1 reserved (ExtIV | key id) PN2 PN3 PN4 PN5
	out.push_back(static_cast<uint8_t>(pn));
	out.push_back(static_cast<uint8_t>(pn >> 8));
	out.push_back(0);
	out.push_back(static_cast<uint8_t>(EXT_IV | (keyId & 0x03) << 6));
	for (int shift = 16; shift <= 40; shift += 8)
		out.push_back(static_cast<uint8_t>(pn >> shift));

	uint8_t nonce[CCM_NONCE_LENGTH];
	writeNonce(nonce, cipher, l, mpdu, pn);

	const auto ctx = newContext();
	int len = 0;
	const int nonceLen = gcm ? GCM_NONCE_LENGTH : CCM_NONCE_LENGTH;
	bool ok = EVP_EncryptInit_ex(ctx.get(), evpCipher(cipher), nullptr, nullptr, nullptr) &&
		EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, nonceLen, nullptr);
	if (ok && !gcm)
		ok = EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, static_cast<int>(micLen), nullptr);
	ok = ok && EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, tk.data(), nonce);
	// CCM needs the total length before the AAD
	if (ok && !gcm)
		ok = EVP_EncryptUpdate(ctx.get(), nullptr, &len, nullptr, static_cast<int>(plaintext.size()));
	ok = ok && EVP_EncryptUpdate(ctx.get(), nullptr, &len, l.aad.data(), static_cast<int>(l.aad.size()));

	const size_t cipherOffset = out.size();
	out.resize(cipherOffset + plaintext.size() + micLen);
	ok = ok && EVP_EncryptUpdate(ctx.get(), out.data() + cipherOffset, &len, plaintext.data(),
		static_cast<int>(plaintext.size()));
	int finalLen = 0;
	ok = ok && EVP_EncryptFinal_ex(ctx.get(), out.data() + cipherOffset + len, &finalLen);
	ok = ok && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, static_cast<int>(micLen),
		out.data() + cipherOffset + plaintext.size());
	if (!ok)
		throw std::runtime_error("CCMP/GCMP encryption failed");
	return out;
}

std::optional<std::vector<uint8_t>> Ccmp::decrypt(const std::span<const uint8_t> mpdu,
	const std::span<const uint8_t> tk, const Cipher cipher)
{
	if (!supports(cipher) || tk.size() != keyLength(cipher))
		throw std::invalid_argument("CCMP/GCMP: wrong cipher or key length");
	const auto layoutResult = layout(mpdu);
	if (!layoutResult)
		return std::nullopt;
	const Layout& l = *layoutResult;

	const size_t micLen = micLength(cipher);
	if (!(mpdu[1] & FC_PROTECTED >> 8) || mpdu.size() < l.headerLength + HEADER_LENGTH + micLen)
		return std::nullopt;

	const auto pn = packetNumber(mpdu);
	if (!pn)
		return std::nullopt;

	const auto ciphertext = mpdu.subspan(l.headerLength + HEADER_LENGTH, mpdu.size() - l.headerLength - HEADER_LENGTH - micLen);
	const auto mic = mpdu.last(micLen);
	const bool gcm = isGcmp(cipher);

	uint8_t nonce[CCM_NONCE_LENGTH];
	writeNonce(nonce, cipher, l, mpdu, *pn);

	std::vector<uint8_t> out(mpdu.begin(), mpdu.begin() + static_cast<long>(l.headerLength));
	out[1] &= ~(FC_PROTECTED >> 8);
	const size_t plainOffset = out.size();
	out.resize(plainOffset + ciphertext.size());

	const auto ctx = newContext();
	int len = 0;
	const int nonceLen = gcm ? GCM_NONCE_LENGTH : CCM_NONCE_LENGTH;
	// The tag is passed as non-const by the OpenSSL API but not modified
	auto* tag = const_cast<uint8_t*>(mic.data());
	bool ok = EVP_DecryptInit_ex(ctx.get(), evpCipher(cipher), nullptr, nullptr, nullptr) &&
		EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, nonceLen, nullptr);
	if (ok && !gcm)
		ok = EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, static_cast<int>(micLen), tag);
	ok = ok && EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, tk.data(), nonce);
	if (ok && !gcm)
		ok = EVP_DecryptUpdate(ctx.get(), nullptr, &len, nullptr, static_cast<int>(ciphertext.size()));
	ok = ok && EVP_DecryptUpdate(ctx.get(), nullptr, &len, l.aad.data(), static_cast<int>(l.aad.size()));
	if (!ok)
		throw std::runtime_error("CCMP/GCMP decryption setup failed");

	// CCM checks the MIC in the last update, GCM in the final call
	if (EVP_DecryptUpdate(ctx.get(), out.data() + plainOffset, &len, ciphertext.data(),
			static_cast<int>(ciphertext.size())) <= 0)
		return std::nullopt;
	if (gcm)
	{
		int finalLen = 0;
		if (!EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, static_cast<int>(micLen), tag) ||
			EVP_DecryptFinal_ex(ctx.get(), out.data() + plainOffset + len, &finalLen) <= 0)
			return std::nullopt;
	}
	return out;
}

std::optional<Frame> Ccmp::decrypt(const Frame& frame, const std::span<const uint8_t> tk, const Cipher cipher)
{
	const auto plain = decrypt(frame.bytes(), tk, cipher);
	if (!plain)
		return std::nullopt;
	return Frame::parse(*plain, false);
}

std::optional<uint64_t> Ccmp::packetNumber(const std::span<const uint8_t> mpdu)
{
	size_t headerLength = 0;
	if (!MacHeader::parse(mpdu, headerLength) || mpdu.size() < headerLength + HEADER_LENGTH)
		return std::nullopt;
	const auto h = mpdu.subspan(headerLength, HEADER_LENGTH);
	if (!(h[3] & EXT_IV))
		return std::nullopt;
	return static_cast<uint64_t>(h[0]) | static_cast<uint64_t>(h[1]) << 8 | static_cast<uint64_t>(h[4]) << 16 |
		static_cast<uint64_t>(h[5]) << 24 | static_cast<uint64_t>(h[6]) << 32 | static_cast<uint64_t>(h[7]) << 40;
}

std::optional<uint8_t> Ccmp::keyId(const std::span<const uint8_t> mpdu)
{
	size_t headerLength = 0;
	if (!MacHeader::parse(mpdu, headerLength) || mpdu.size() < headerLength + HEADER_LENGTH)
		return std::nullopt;
	return static_cast<uint8_t>(mpdu[headerLength + 3] >> 6);
}

} // namespace Wifi
