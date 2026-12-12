#include "Discovery/NetworkResolver.h"

#include <chrono>
#include <condition_variable>
#include <format>
#include <mutex>
#include <optional>
#include <stdexcept>

#include "Constants/WifiDefenitions.h"
#include "Core/Log.h"
#include "Interface/InterfaceHandler.h"
#include "Radio/Radio.h"
#include "Stack/Link/FrameDispatcher.h"
#include "Wifi/Management/Probe.h"

namespace
{
	constexpr std::string_view LOG_COMPONENT = "Resolver";

	// Unregisters the discovery receiver on every way out of resolve() (exceptions too),
	// so it never runs after the locals it captured are gone
	class DiscoveryRegistration
	{
	public:
		explicit DiscoveryRegistration(FrameDispatcher::PacketReceiver receiver)
			: m_receiverId(FrameDispatcher::getInstance().registerDiscoveryReceiver(std::move(receiver)))
		{
		}

		~DiscoveryRegistration()
		{
			FrameDispatcher::getInstance().unregisterDiscoveryReceiver(m_receiverId);
		}

		DiscoveryRegistration(const DiscoveryRegistration&) = delete;
		DiscoveryRegistration& operator=(const DiscoveryRegistration&) = delete;

	private:
		FrameDispatcher::ReceiverId m_receiverId;
	};
}

NetworkResolver::NetworkResolver(const Wifi::MacAddress& probeMac) : m_probeMac(probeMac),
	m_radio(Radio::getInstance()), m_interfaceHandler(InterfaceHandler::getInstance())
{
}

Wifi::Bss NetworkResolver::resolve(const std::string& ssid)
{
	if (ssid.size() > SSID_SIZE_BYTES)
		throw std::invalid_argument("Network name is too long");

	Log::info(LOG_COMPONENT, std::format("looking for '{}', probing from {}", ssid, Wifi::macToString(m_probeMac)));

	// Declared before the registration, so they are destroyed after it
	std::mutex foundMutex;
	std::condition_variable foundCv;
	std::optional<Wifi::Bss> found;

	// Runs on the Radio receive thread for every beacon / probe response
	const DiscoveryRegistration registration([&](const Wifi::Frame& frame)
	{
		std::optional<Wifi::Bss> bss = Wifi::Bss::parse(frame);
		if (!bss || bss->ssid != ssid)
			return; // malformed, or another network

		std::lock_guard lock(foundMutex);
		if (found)
			return; // keep the first answer

		found = std::move(*bss);
		foundCv.notify_one();
	});

	Wifi::Probe::Request request = Wifi::Probe::Request::create(m_probeMac, ssid, 1);

	// Iterate over all the channels and probe for the network
	for (uint8_t channel = 1; channel <= CHANNELS; channel++)
	{
		if (!m_interfaceHandler.setInterfaceChannel(channel))
		{
			Log::warning(LOG_COMPONENT, std::format("cannot switch to channel {}, skipped", channel));
			continue;
		}

		Log::debug(LOG_COMPONENT, std::format("probing channel {}", channel));

		request.setChannel(channel);

		for (uint8_t attempt = 0; attempt < PROBE_COUNT; attempt++)
		{
			m_radio.sendPacket(request.build());

			std::unique_lock lock(foundMutex);
			if (!foundCv.wait_for(lock, std::chrono::milliseconds(MAX_WAITING_TIME), [&] { return found.has_value(); }))
				continue;

			Log::info(LOG_COMPONENT, std::format("found '{}': BSSID {}, channel {}{}", ssid, Wifi::macToString(found->bssid),
				found->channel, found->isOpen() ? ", open" : ", secured"));

			// 2.4 GHz channels overlap, so the answer can come from a neighbouring channel
			if (found->channel != 0 && found->channel != channel)
			{
				Log::info(LOG_COMPONENT, std::format("heard it on channel {}, moving to its channel {}", channel, found->channel));
				if (!m_interfaceHandler.setInterfaceChannel(found->channel))
					throw std::runtime_error("Cannot set interface channel to the network's channel");
			}

			return *found;
		}
	}

	Log::error(LOG_COMPONENT, std::format("'{}' did not answer on any channel", ssid));
	throw std::invalid_argument("cannot find specified network");
}
