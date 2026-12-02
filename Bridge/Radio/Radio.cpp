// Created by yakov on 8/1/25.

#include "Radio.h"
#include "Wifi/Wpa.h"

#include <iostream>
#include <mutex>
#include <sys/ioctl.h>

#include "Constants/WifiDefenitions.h"

constexpr uint8_t RADIOTAP_HEADER_MIN_LENGTH = 12;
constexpr uint8_t CHANNEL_FREQ_OFFSET = 10;
constexpr uint16_t MAX_QUEUED_PACKETS = 128;

Radio& Radio::getInstance()
{
	static Radio instance;
	return instance;
}

Radio::Radio() :
	m_isSniffing(false), m_interfaceHandler(InterfaceHandler::getInstance()),
	m_socket(m_interfaceHandler.getSocket()), m_deviceMac(m_interfaceHandler.getInterfaceMac()),
	m_hardwareAck(m_interfaceHandler.hasHardwareAck()), m_maxQueuedPackets(MAX_QUEUED_PACKETS)
{
}


Radio::~Radio()
{
	// A joinable std::thread in a destructor calls std::terminate
	if (m_isSniffing)
		toggleSniffing();
	else if (m_sniffer.joinable())
		m_sniffer.join();
}

bool Radio::waitForPacket(const uint16_t timeout, uint8_t key)
{
	std::unique_lock lock(m_mutex);

	return m_cv.wait_for(lock, std::chrono::milliseconds(timeout), [this, key] {
		return !m_packets[key].empty();
	});
}

void Radio::toggleSniffing()
{
	if (!m_isSniffing)
	{
		// Wake up recv() regularly so toggling sniffing off can join the thread
		constexpr timeval RECV_TIMEOUT = { .tv_sec = 0, .tv_usec = 200000 };
		setsockopt(m_socket, SOL_SOCKET, SO_RCVTIMEO, &RECV_TIMEOUT, sizeof(RECV_TIMEOUT));

		m_isSniffing = true;
		auto startLoop = [this]()
		{
			constexpr sched_param sch = { .sched_priority = 98 };

			// Real-time priority helps, but is not required (needs CAP_SYS_NICE)
			if (pthread_setschedparam(pthread_self(), SCHED_FIFO, &sch) != 0)
				std::cerr << "Warning: could not set real-time priority for the receive thread" << std::endl;

			uint8_t buffer[MAX_PACKET_SIZE];

			while (m_isSniffing)
			{
				const ssize_t len = recv(m_socket, buffer, MAX_PACKET_SIZE, 0);
				if (len < 0)
				{
					if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
						continue; // Interrupted by signal or timeout
					std::cerr << "Recv failed with code " << errno << std::endl;
					m_isSniffing = false;
					break;
				}

				// An exception escaping this thread would terminate the process
				try
				{
					this->parsePackets(buffer, len);
				}
				catch (const std::exception& e)
				{
					std::cerr << "Packet handling failed: " << e.what() << std::endl;
				}
			}
		};

		m_sniffer = std::thread(startLoop);
		return;
	}

	m_isSniffing = false;
	if (m_sniffer.joinable())
		m_sniffer.join();
}

std::optional<Wifi::Frame> Radio::getPacket(const uint8_t key)
{
	std::lock_guard lock(m_mutex);

	const auto it = m_packets.find(key);
	if (it == m_packets.end())
		return std::nullopt;

	auto& queue = it->second;
	if (!queue.empty())
	{
		auto frame = queue.front();
		queue.pop();
		return frame;
	}

	return std::nullopt;
}

void Radio::parsePackets(const u_char* packet, const size_t size)
{
	auto ret = Wifi::Frame::parse({packet, size});
	if (!ret)
		return;

	Wifi::Frame& frame = *ret;

	const std::optional<Wifi::MacAddress> receiver = getSender(frame); // This ensures the packet was not broadcasted
	if (!receiver)
		return;

	++m_rxToUs;
	if (frame.isRetry())
		++m_rxRetries; // The sender did not get our ACK for an earlier copy


	if (frame.is(Wifi::DataSubtype::Null) || frame.is(Wifi::DataSubtype::QosNull))
		return; // No payload, we dont want to store it

	uint8_t key;
	if (Wifi::Wpa::isEapol(frame))
		key = EAPOL_KEY; // Plain or QoS data, the handshake waits on one queue
	else if (frame.is(Wifi::DataSubtype::QosData))
		key = frameKey(Wifi::DataSubtype::Data); // QoS or not, it's the same data
	else
		key = frameKey(frame.type(), frame.subtype());

	std::lock_guard lock(m_mutex);
	auto& queue = m_packets[key];
	if (queue.size() >= m_maxQueuedPackets)
		queue.pop();

	queue.push(std::move(frame));
	m_cv.notify_all();
}

void Radio::sendPacket(const std::span<const uint8_t> frame) const
{
	const uint16_t frequency = Wifi::channelToFrequency(InterfaceHandler::getInterfaceChannel());

	std::vector<uint8_t> packet = Wifi::Radiotap::buildForChannel(frequency);
	packet.insert(packet.end(), frame.begin(), frame.end());

	if (send(m_socket, packet.data(), packet.size(), 0) <= 0)
		throw std::runtime_error("Cannot reach the specified network");
}

void Radio::emptyQueue(const uint8_t key)
{
	std::lock_guard lock(m_mutex);
	const auto it = m_packets.find(key);
	if (it == m_packets.end())
		return;

	auto& queue = it->second;
	while (!queue.empty())
		queue.pop();
}

std::optional<Wifi::MacAddress> Radio::getSender(const Wifi::Frame& frame) const
{
	if (frame.type() == Wifi::FrameType::Control || frame.receiver() != m_deviceMac)
		return std::nullopt;

	return frame.transmitter();
}

void Radio::changeMacAp(const Wifi::MacAddress& mac)
{
	m_apMac = mac;
}

Radio::RxStats Radio::getRxStats() const
{
	return {m_rxToUs.load(), m_rxRetries.load()};
}

uint8_t Radio::frameKey(const Wifi::FrameType type, const uint8_t subtype)
{
	return static_cast<uint8_t>(type) << 4 | subtype;
}

uint8_t Radio::frameKey(const Wifi::ManagementSubtype s)
{
	return frameKey(Wifi::FrameType::Management, static_cast<uint8_t>(s));
}

uint8_t Radio::frameKey(const Wifi::DataSubtype s)
{
	return frameKey(Wifi::FrameType::Data, static_cast<uint8_t>(s));
}