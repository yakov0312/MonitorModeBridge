// SecureWifiLink: the WiFi data frames of ONE connection (one AP + one
// station MAC), after the 4-way handshake.
//
//   sending:   packet -> 802.11 data frame -> encrypt with the pairwise key -> radio
//   receiving: frame  -> decrypt (pairwise or group key) -> replay check
//              -> LLC/SNAP -> (etherType, packet) to the packet receiver
//
// Knows keys and frames, knows nothing about IP addresses.

#pragma once

#include "Encryption/SessionKeys.h"
#include "Protocols/Link/EtherType.h"
#include "Wifi/Core/Frame.h"
#include "Wifi/Security/Wpa.h"

#include <concepts>
#include <functional>
#include <mutex>
#include <shared_mutex>
#include <span>
#include <unordered_map>
#include <vector>

class Radio;

class SecureWifiLink
{
public:
	// Called for every packet that arrived and passed decryption + replay check.
	//   etherType: what the packet is (IPv4, ARP, ...). Receivers for all types (TAP) need it.
	//   senderMac: the device that originally sent it (frame.source(), not the AP)
	//   packet:    the bytes after LLC/SNAP
	using PacketReceiver = std::function<void(Link::EtherType etherType, const Wifi::MacAddress& senderMac,
		std::span<const uint8_t> packet)>;
	using ManagementReceiver = std::function<void(const Wifi::Frame& frame)>;

	// Returned when registering, needed to unregister (std::function can't be compared)
	using ReceiverId = uint32_t;

	SecureWifiLink(Radio& radio, const Wifi::MacAddress& accessPointMac, const Wifi::MacAddress& stationMac);
	// Registers with / unregisters from FrameDispatcher, which only keeps a pointer: it must not outlive this
	~SecureWifiLink();

	void setKeys(const SessionKeys& keys);

	// Every received packet goes to all receivers of its EtherType, then to all receivers of every type.
	// Thread safe. Once unregister returns, that receiver is not running and is never called again.
	// A receiver must not register or unregister from inside its own call (deadlock).
	ReceiverId registerPacketReceiver(Link::EtherType type, PacketReceiver packetReceiver);
	void unregisterPacketReceiver(Link::EtherType type, ReceiverId receiverId);

	void setManagementHandler(const ManagementReceiver& receiver);
	void clearManagementHandler();

	// For every packet, whatever its EtherType (e.g. a TAP device)
	ReceiverId registerPacketReceiverAll(PacketReceiver packetReceiver);
	void unregisterPacketReceiverAll(ReceiverId receiverId);

	// Removes every receiver (per type and for all types). When this returns, none is running.
	void unregisterAllPacketReceivers();
	
	// Wraps a packet in a data frame to destinationMac (through the AP), encrypts and sends it. Thread safe.
	void sendPacket(Link::EtherType etherType, const Wifi::MacAddress& destinationMac, std::span<const uint8_t> packet);

	void sendManagementFrame(std::span<uint8_t> packet);

	// A data frame that belongs to this connection: decrypt, check, give the packet to the packet receiver
	void handleReceivedFrame(const Wifi::Frame& frame);

	[[nodiscard]] const Wifi::MacAddress& stationMac() const { return m_stationMac; }
	[[nodiscard]] const Wifi::MacAddress& accessPointMac() const { return m_accessPointMac; }

private:
	// Decrypts with the pairwise or the group key (by the key id in the frame).
	// nullopt: MIC failure, unknown key or replay.
	std::optional<Wifi::Frame> decryptFrame(const Wifi::Frame& frame);
	// Replay check: the packet number must be higher than the last one received with that key
	bool passesReplayCheck(uint64_t packetNumber, bool usesGroupKey);
	// Calls the receivers of etherType, then the receivers of every type
	void deliverPacket(Link::EtherType etherType, const Wifi::MacAddress& senderMac, std::span<const uint8_t> packet);

	struct ReceiverEntry
	{
		ReceiverId id = 0;
		PacketReceiver receiver;
	};

	Radio& m_radio;
	Wifi::MacAddress m_accessPointMac; // BSSID
	Wifi::MacAddress m_stationMac;     // our MAC on this connection

	// shared: delivering (receive thread), exclusive: register / unregister
	std::shared_mutex m_receiversMutex;
	std::unordered_map<Link::EtherType, std::vector<ReceiverEntry>> m_packetReceivers;
	std::vector<ReceiverEntry> m_packetReceiversAll;
	ReceiverId m_nextReceiverId = 1;

	std::mutex m_managementMutex;
	ManagementReceiver m_managementHandler;

	std::mutex m_keysMutex; // keys and all counters below
	SessionKeys m_keys;
	uint64_t m_nextSendPacketNumber = 1; // packet number of the next frame WE send
	uint16_t m_nextSequenceNumber = 0;   // 802.11 sequence number of the next frame WE send
	uint64_t m_lastReceivedPairwisePacketNumber = 0;
	uint64_t m_lastReceivedGroupPacketNumber = 0;
};