// Created by yakov on 8/1/25.

#pragma once

#include "../Interface/InterfaceHandler.h"
#include "Wifi/Frame.h"

#include <atomic>
#include <condition_variable>
#include <thread>
#include <optional>
#include <queue>
#include <span>
#include <unordered_map>

class Radio
{

public:
	// One receive thread per socket: everyone shares this instance
	static Radio& getInstance();

	Radio(const Radio&) = delete;
	Radio& operator=(const Radio&) = delete;

	~Radio();

	// Receive related
	bool waitForPacket(uint16_t timeout, uint8_t key); // In ms
	void toggleSniffing();

	std::optional<Wifi::Frame> getPacket(uint8_t key);

	// Send related
	// Puts a radiotap header in front of the 802.11 frame and sends it. frame is not changed.
	void sendPacket(std::span<const uint8_t> frame) const;

	// Queue related
	void emptyQueue(uint8_t key);

	// Maintain connection
	[[nodiscard]] std::optional<Wifi::MacAddress> getSender(const Wifi::Frame& frame) const;

	// AP related
	void changeMacAp(const Wifi::MacAddress &mac);

	// Frames addressed to us, and how many of them were retransmissions
	struct RxStats
	{
		uint64_t toUs;
		uint64_t retries;
	};
	[[nodiscard]] RxStats getRxStats() const;

	static uint8_t frameKey(Wifi::FrameType type, uint8_t subtype);

	static uint8_t frameKey(Wifi::ManagementSubtype s);

	static uint8_t frameKey(Wifi::DataSubtype s);

	// Data frames carrying EAPOL (handshake). Above 63, so no real frame type uses it
	static constexpr uint8_t EAPOL_KEY = 0xFF;

private:
	Radio();

	void parsePackets(const u_char* packet, size_t size);

	std::atomic<bool> m_isSniffing;
	std::thread m_sniffer;

	std::condition_variable m_cv;
	std::mutex m_mutex;
	std::unordered_map<uint8_t, std::queue<Wifi::Frame>> m_packets;

	InterfaceHandler& m_interfaceHandler;
	int m_socket;
	Wifi::MacAddress m_deviceMac;
	bool m_hardwareAck;

	std::atomic<uint64_t> m_rxToUs{0};
	std::atomic<uint64_t> m_rxRetries{0};

	uint16_t m_maxQueuedPackets;

	Wifi::MacAddress m_apMac{};

};
