#include "NetworkScanner.h"

#include <ranges>

#include "Constants/WifiDefenitions.h"
#include "Radio/Radio.h"
#include "Wifi/Bss.h"

constexpr uint32_t MAX_STALE = 30;

NetworkScanner::NetworkScanner() : m_scannerThread(&NetworkScanner::scanner, this), m_radio(Radio::getInstance())
{
}

NetworkScanner::~NetworkScanner()
{
	m_scan.store(false);
	if (m_scannerThread.joinable())
		m_scannerThread.join();
}

std::vector<NetworkEntry> NetworkScanner::networks()
{
	std::lock_guard lock(m_networksMutex);

	return m_networks | std::views::values | std::ranges::to<std::vector<NetworkEntry>>();
}

std::vector<NetworkEntry> NetworkScanner::find(const std::string& ssid) const
{
	std::vector<NetworkEntry> result;
	{
		std::lock_guard lock(m_networksMutex);
		for (const auto& entry: m_networks | std::views::values)
			if (entry.bss.ssid == ssid)
				result.push_back(entry);
	}

	std::ranges::sort(result, [](const NetworkEntry& a, const NetworkEntry& b) {
			return a.signal.value_or(-128) > b.signal.value_or(-128);
	});

	return result;
}

void NetworkScanner::update(const Wifi::Frame& frame)
{
	std::optional<Wifi::Bss> bss = Wifi::Bss::parse(frame);
	if (!bss)
		return;

	NetworkEntry& entry = m_networks[bss->bssid]; // creates it the first time
	entry.bss = std::move(*bss);

	if (const std::optional<int8_t> signal = frame.signal())
		entry.signal = signal;

	entry.lastSeen = std::chrono::steady_clock::now();
}

void NetworkScanner::removeStale()
{
	using namespace std::chrono_literals;

	for (auto it = m_networks.begin(); it != m_networks.end();)
	{
		const auto age = std::chrono::steady_clock::now() - it->second.lastSeen;
		if (age > 30s)
			it = m_networks.erase(it);
	}
}

void NetworkScanner::scanner()
{
	while (true)
	{
		{
			std::unique_lock lock(m_mutex);
			m_cv.wait(lock, [this]() { return m_scan.load() || m_exit.load(); });
		}

		if (m_exit.load())
			return;

		while (m_radio.waitForPacket(MAX_WAITING_TIME, Radio::frameKey(Wifi::ManagementSubtype::AssocResp)))
		{
			auto frame = m_radio.getPacket(Radio::frameKey(Wifi::ManagementSubtype::AssocResp));
			if (!frame)
				break;

			update(*frame);
			removeStale();
		}
	}
}
