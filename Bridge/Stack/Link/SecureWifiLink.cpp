#include "Stack/Link/SecureWifiLink.h"

#include <format>

#include "Core/Log.h"
#include "Radio/Radio.h"
#include "Stack/Link/FrameDispatcher.h"
#include "Wifi/Core/MacHeaderView.h"
#include "Wifi/Security/Ccmp.h"
#include "Wifi/Data/Data.h"

namespace
{
	constexpr std::string_view LOG_COMPONENT = "WifiLink";
}

SecureWifiLink::SecureWifiLink(Radio& radio, const Wifi::MacAddress& accessPointMac,
	const Wifi::MacAddress& stationMac) :
	m_radio(radio), m_accessPointMac(accessPointMac), m_stationMac(stationMac)
{
	Log::info(LOG_COMPONENT, std::format("link {} <-> AP {}", Wifi::macToString(m_stationMac),
		Wifi::macToString(m_accessPointMac)));

	// Last: once registered, the receive thread can route frames to this link
	FrameDispatcher::getInstance().registerLink({m_accessPointMac, m_stationMac}, *this);
}

SecureWifiLink::~SecureWifiLink()
{
	// First: once this returns, no frame is dispatched to this link anymore
	FrameDispatcher::getInstance().unregisterLink({m_accessPointMac, m_stationMac});
}

void SecureWifiLink::setKeys(const SessionKeys& keys)
{
	{
		std::lock_guard lock(m_keysMutex);
		m_keys = keys;
		m_nextSendPacketNumber = 1;
		m_lastReceivedPairwisePacketNumber = 0;
		m_lastReceivedGroupPacketNumber = 0;
	}

	if (keys.pairwiseKey.empty())
		Log::info(LOG_COMPONENT, "no keys: frames are sent and received unencrypted");
	else
		Log::info(LOG_COMPONENT, std::format("keys installed: pairwise {}, group {} (key id {})",
			Wifi::Wpa::cipherName(keys.pairwiseCipher), Wifi::Wpa::cipherName(keys.groupCipher), keys.groupKeyId));
}

SecureWifiLink::ReceiverId SecureWifiLink::registerPacketReceiver(const Link::EtherType type,
	PacketReceiver packetReceiver)
{
	std::unique_lock lock(m_receiversMutex);
	const ReceiverId receiverId = m_nextReceiverId++;
	m_packetReceivers[type].push_back({receiverId, std::move(packetReceiver)});
	return receiverId;
}

void SecureWifiLink::unregisterPacketReceiver(const Link::EtherType type, const ReceiverId receiverId)
{
	std::unique_lock lock(m_receiversMutex);
	const auto it = m_packetReceivers.find(type);
	if (it == m_packetReceivers.end())
		return;

	std::erase_if(it->second, [receiverId](const ReceiverEntry& entry) { return entry.id == receiverId; });
	if (it->second.empty())
		m_packetReceivers.erase(it);
}

void SecureWifiLink::setManagementHandler(const ManagementReceiver& receiver)
{
	std::lock_guard lock(m_managementMutex);
	m_managementHandler = receiver;
}

void SecureWifiLink::clearManagementHandler()
{
	std::lock_guard lock(m_managementMutex);
	m_managementHandler = nullptr;
}

SecureWifiLink::ReceiverId SecureWifiLink::registerPacketReceiverAll(PacketReceiver packetReceiver)
{
	std::unique_lock lock(m_receiversMutex);
	const ReceiverId receiverId = m_nextReceiverId++;
	m_packetReceiversAll.push_back({receiverId, std::move(packetReceiver)});
	return receiverId;
}

void SecureWifiLink::unregisterPacketReceiverAll(const ReceiverId receiverId)
{
	std::unique_lock lock(m_receiversMutex);
	std::erase_if(m_packetReceiversAll, [receiverId](const ReceiverEntry& entry) { return entry.id == receiverId; });
}

void SecureWifiLink::unregisterAllPacketReceivers()
{
	std::unique_lock lock(m_receiversMutex);
	m_packetReceivers.clear();
	m_packetReceiversAll.clear();
}

void SecureWifiLink::deliverPacket(const Link::EtherType etherType, const Wifi::MacAddress& senderMac,
	const std::span<const uint8_t> packet)
{
	// Held during the calls: unregister waits until no receiver is running
	std::shared_lock lock(m_receiversMutex);

	const auto it = m_packetReceivers.find(etherType);
	if (it != m_packetReceivers.end())
	{
		for (const ReceiverEntry& entry : it->second)
			entry.receiver(etherType, senderMac, packet);
	}

	for (const ReceiverEntry& entry : m_packetReceiversAll)
		entry.receiver(etherType, senderMac, packet);
}

void SecureWifiLink::sendPacket(Link::EtherType etherType, const Wifi::MacAddress& destinationMac,
	const std::span<const uint8_t> packet)
{
	auto dataFrame = Wifi::Data::toAp(m_accessPointMac, m_stationMac, destinationMac,
		static_cast<uint16_t>(etherType), packet);

	std::lock_guard lock(m_keysMutex);

	dataFrame.setSequence(m_nextSequenceNumber++);

	std::vector<uint8_t> frameBytes;
	if (!m_keys.pairwiseKey.empty())
		frameBytes = Wifi::Ccmp::encrypt(dataFrame.build(), m_keys.pairwiseKey, m_keys.pairwiseCipher,
			m_nextSendPacketNumber++);
	else
		frameBytes = dataFrame.build();

	m_radio.sendPacket(frameBytes);
}

void SecureWifiLink::handleReceivedFrame(const Wifi::Frame& frame)
{
	if (frame.type() == Wifi::FrameType::Management)
	{
		std::lock_guard lock(m_managementMutex);
		if (m_managementHandler)
			m_managementHandler(frame);
		return;
	}

	{
		// Once keys are set, everything must arrive encrypted
		std::lock_guard lock(m_keysMutex);
		if (!frame.frameControl().isProtected() && !m_keys.pairwiseKey.empty())
		{
			if (Log::isEnabled(Log::Level::Debug))
				Log::debug(LOG_COMPONENT, "unencrypted data frame after keys were set, dropped");
			return;
		}
	}

	const auto decryptedFrame = decryptFrame(frame);
	if (!decryptedFrame)
		return;

	const auto dataFrame = Wifi::Data::parse(*decryptedFrame);
	if (!dataFrame)
		return;

	const auto etherType = dataFrame->etherType();
	if (!etherType)                                 // no LLC/SNAP
		return;

	if (decryptedFrame->source() == m_stationMac)   // our own broadcast, echoed back by the AP
		return;

	deliverPacket(static_cast<Link::EtherType>(*etherType), decryptedFrame->source(), dataFrame->packet());
}

std::optional<Wifi::Frame> SecureWifiLink::decryptFrame(const Wifi::Frame& frame)
{
	if (!frame.frameControl().isProtected())
		return frame;

	const bool usesGroupKey = Wifi::Ccmp::keyId(frame.bytes()) != 0;

	std::optional<Wifi::Frame> decryptedFrame;

	{
		std::lock_guard lock(m_keysMutex);

		decryptedFrame = usesGroupKey ? Wifi::Ccmp::decrypt(frame, m_keys.groupKey, m_keys.groupCipher) : Wifi::Ccmp::decrypt(frame, m_keys.pairwiseKey, m_keys.pairwiseCipher);
		if (!decryptedFrame)
		{
			if (Log::isEnabled(Log::Level::Debug))
				Log::debug(LOG_COMPONENT, std::format("decryption failed ({} key), dropped", usesGroupKey ? "group" : "pairwise"));
			return std::nullopt;
		}
	}

	const auto packetNumber = Wifi::Ccmp::packetNumber(frame.bytes());
	if (!packetNumber)
		return std::nullopt;

	if (passesReplayCheck(*packetNumber, usesGroupKey))
		return decryptedFrame;

	return std::nullopt;
}

bool SecureWifiLink::passesReplayCheck(const uint64_t packetNumber, const bool usesGroupKey)
{
	std::lock_guard lock(m_keysMutex);

	uint64_t& lastReceivedPacketNumber = (usesGroupKey) ? m_lastReceivedGroupPacketNumber : m_lastReceivedPairwisePacketNumber;

	if (packetNumber <= lastReceivedPacketNumber)
	{
		if (Log::isEnabled(Log::Level::Debug))
			Log::debug(LOG_COMPONENT, std::format("replayed frame dropped: PN {} <= {}", packetNumber, lastReceivedPacketNumber));
		return false;
	}

	lastReceivedPacketNumber = packetNumber;

	return true;
}

void SecureWifiLink::sendManagementFrame(const std::span<uint8_t> packet)
{
	{
		// One counter for management and data frames, guarded with the keys
		std::optional<Wifi::MacHeaderView> header = Wifi::MacHeaderView::of(packet);
		if (!header)
			return; // shorter than 24 bytes, not a real frame

		std::lock_guard lock(m_keysMutex);

		header->setSequence(m_nextSequenceNumber++);
	}

	m_radio.sendPacket(packet);
}
