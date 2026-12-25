// Created by yakov on 8/1/25.

#include "Radio.h"
#include "Wifi/Security/Wpa.h"

#include <atomic>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <format>
#include <mutex>
#include <sys/ioctl.h>

#include "Constants/WifiDefenitions.h"
#include "Core/Log.h"
#include "Stack/Link/FrameDispatcher.h"

constexpr uint8_t RADIOTAP_HEADER_MIN_LENGTH = 12;
constexpr uint8_t CHANNEL_FREQ_OFFSET = 10;
constexpr uint16_t MAX_QUEUED_PACKETS = 128;

Radio& Radio::getInstance()
{
	static Radio instance;
	return instance;
}

Radio::Radio() :
	m_isSniffing(false), m_interfaceHandler(WifiDevice::getInstance()),
	m_socket(m_interfaceHandler.getSocket()),
	m_hardwareAck(m_interfaceHandler.hasHardwareAck()), m_maxQueuedPackets(MAX_QUEUED_PACKETS)
{
}


Radio::~Radio()
{
	// A joinable std::thread in a destructor calls std::terminate
	stop();
}

void Radio::runIfNot()
{
	if (!m_isSniffing)
	{
		// Wake up recv() regularly so toggling sniffing off can join the thread
		constexpr timeval RECV_TIMEOUT = { .tv_sec = 0, .tv_usec = 200000 };
		setsockopt(m_socket, SOL_SOCKET, SO_RCVTIMEO, &RECV_TIMEOUT, sizeof(RECV_TIMEOUT));

		m_isSniffing = true;
		auto startLoop = [this]()
		{
			// Every log line from this thread shows "rx": the receivers / callbacks run here
			Log::setThreadName("rx");
			Log::info("Radio", "receive thread started");

			constexpr sched_param sch = { .sched_priority = 98 };

			// Real-time priority helps, but is not required (needs CAP_SYS_NICE)
			if (pthread_setschedparam(pthread_self(), SCHED_FIFO, &sch) != 0)
				Log::warning("Radio", "could not set real-time priority for the receive thread");

			uint8_t buffer[MAX_PACKET_SIZE];

			while (m_isSniffing)
			{
				const ssize_t len = recv(m_socket, buffer, MAX_PACKET_SIZE, 0);
				if (len < 0)
				{
					if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
						continue; // Interrupted by signal or timeout
					Log::error("Radio", std::format("recv failed with errno {}, receive thread stops", errno));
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
					Log::error("Radio", std::format("frame handling failed: {}", e.what()));
				}
			}
		};

		m_sniffer = std::thread(startLoop);
	}
}

void Radio::stop()
{
	m_isSniffing = false;
	if (m_sniffer.joinable())
	{
		m_sniffer.join();
		Log::info("Radio", "receive thread stopped");
	}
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

	FrameDispatcher::getInstance().dispatchFrame(frame);
}

void Radio::sendPacket(const std::span<const uint8_t> frame) const
{
	const uint16_t frequency = Wifi::channelToFrequency(m_interfaceHandler.channel());

	std::vector<uint8_t> packet = Wifi::Radiotap::buildForChannel(frequency);
	packet.insert(packet.end(), frame.begin(), frame.end());

	// Best-effort: a failed transmit must never abort. Some callers (the TAP reader
	// thread) don't catch, so a throw would end in std::terminate / SIGABRT. Drop the
	// frame and carry on. Report the real errno, at most once a second.
	if (send(m_socket, packet.data(), packet.size(), 0) <= 0)
	{
		const int err = errno;
		static std::atomic<uint64_t> dropped{0};
		static std::atomic<time_t> lastLog{0};
		const uint64_t total = ++dropped;
		time_t prev = lastLog.load(std::memory_order_relaxed);
		const time_t now = time(nullptr);
		if (now != prev && lastLog.compare_exchange_strong(prev, now, std::memory_order_relaxed))
			Log::warning("Radio",
				std::format("frame transmit failing: {} ({} dropped so far)", std::strerror(err), total));
	}
}


std::optional<Wifi::MacAddress> Radio::getSender(const Wifi::Frame& frame) const
{
	if (frame.type() == Wifi::FrameType::Control)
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