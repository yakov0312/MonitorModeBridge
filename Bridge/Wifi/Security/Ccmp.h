// Frame protection with the temporal key (TK) from the 4-way handshake:
// CCMP-128/256 (AES-CCM) and GCMP-128/256 (AES-GCM), 802.11-2020 12.5.3/12.5.5.
//
// Both use the same framing: after the 802.11 header comes an 8-byte header
// with the packet number (PN) and key id, then the ciphertext, then the MIC.
// Every frame sent with a key needs a new, higher PN; the receiver drops
// frames whose PN is not higher than the last one it accepted (replays).

#pragma once

#include "Wifi/Core/Frame.h"
#include "Wifi/Security/Wpa.h"

namespace Wifi
{

class Ccmp
{
public:
	static constexpr size_t HEADER_LENGTH = 8;

	[[nodiscard]] static bool supports(Wpa::CipherSuite cipher);
	// 8 for CCMP-128, 16 for the others
	[[nodiscard]] static size_t micLength(Wpa::CipherSuite cipher);
	// Bytes the protection adds to a frame: header + MIC
	[[nodiscard]] static size_t overhead(Wpa::CipherSuite cipher) { return HEADER_LENGTH + micLength(cipher); }

	// mpdu: 802.11 header + plaintext body, without FCS. Returns the protected
	// MPDU (Protected bit set). keyId: 0 for the pairwise key, the GTK id for
	// group addressed frames. Throws on a wrong key length or cipher.
	static std::vector<uint8_t> encrypt(std::span<const uint8_t> mpdu, std::span<const uint8_t> tk,
		Wpa::CipherSuite cipher, uint64_t pn, uint8_t keyId = 0);

	// Returns the MPDU with the plaintext body and the Protected bit cleared,
	// or nullopt when the MIC does not match (wrong key, corrupted, forged).
	static std::optional<std::vector<uint8_t>> decrypt(std::span<const uint8_t> mpdu, std::span<const uint8_t> tk,
		Wpa::CipherSuite cipher);
	// Same for a received frame; the result has no radiotap header
	static std::optional<Frame> decrypt(const Frame& frame, std::span<const uint8_t> tk, Wpa::CipherSuite cipher);

	// From the CCMP/GCMP header of a protected MPDU (for replay checks)
	static std::optional<uint64_t> packetNumber(std::span<const uint8_t> mpdu);
	static std::optional<uint8_t> keyId(std::span<const uint8_t> mpdu);
};

} // namespace Wifi
