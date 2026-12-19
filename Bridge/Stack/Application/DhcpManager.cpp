#include "Stack/Application/DhcpManager.h"

#include "Stack/Transport/UdpLayer.h"

#include <algorithm>
#include <format>
#include <random>

#include "Core/Log.h"

namespace
{
	constexpr std::string_view LOG_COMPONENT = "DHCP";
}

DhcpManager::DhcpManager(UdpLayer& udpLayer, const Wifi::MacAddress& stationMac) :
	m_udpLayer(udpLayer), m_stationMac(stationMac)
{
	m_portReceiverId = m_udpLayer.registerPortReceiver(Application::Dhcp::CLIENT_PORT,
		[this](const Transport::Udp& udpDatagram, const Network::Ipv4&, const Wifi::MacAddress&)
		{
			handleDhcpReply(udpDatagram);
		});
}

DhcpManager::~DhcpManager()
{
	m_udpLayer.unregisterPortReceiver(Application::Dhcp::CLIENT_PORT, m_portReceiverId);
}

void DhcpManager::setLeaseChangedCallback(LeaseChangedCallback leaseChangedCallback)
{
	m_leaseChangedCallback = std::move(leaseChangedCallback);
}

std::optional<DhcpManager::Lease> DhcpManager::requestAddress(const std::chrono::milliseconds timeout)
{
	if (m_listenOnly) // Not allowed to send packets
		return std::nullopt;

	using Clock = std::chrono::steady_clock;
	constexpr std::chrono::seconds FIRST_RETRY_INTERVAL{2};
	constexpr std::chrono::seconds MAX_RETRY_INTERVAL{16};

	const Clock::time_point deadline = Clock::now() + timeout;

	// Sends, then waits until replyArrived() is true. No reply: sends again, waiting twice as long
	// each time (2s, 4s, 8s...), never past the deadline. false = the deadline passed.
	const auto sendAndWait = [&](const auto& send, const auto& replyArrived)
	{
		std::chrono::seconds retryInterval = FIRST_RETRY_INTERVAL;
		while (true)
		{
			send(); // without the lock: the receive thread needs it to store the reply

			std::unique_lock lock(m_stateMutex);
			const Clock::time_point attemptDeadline = std::min(Clock::now() + retryInterval, deadline);
			if (m_replyReceived.wait_until(lock, attemptDeadline, replyArrived))
				return true;
			if (Clock::now() >= deadline)
				return false;

			retryInterval = std::min(retryInterval * 2, MAX_RETRY_INTERVAL);
		}
	};

	while (Clock::now() < deadline)
	{
		// New exchange: new transaction id, forget any old offer
		{
			std::lock_guard lock(m_stateMutex);
			m_transactionId = newTransactionId();
			m_receivedOffer.reset();
			m_state = State::WaitingForOffer;
		}

		// 1. Discover -> Offer
		Log::info(LOG_COMPONENT, "sending Discover, waiting for an Offer");
		if (!sendAndWait([this] { sendDiscover(); }, [this] { return m_receivedOffer.has_value(); }))
		{
			Log::warning(LOG_COMPONENT, "no Offer before the deadline");
			break;
		}

		// Copy what we need from the offer while locked, then send without the lock
		Network::Ipv4Address offeredIp;
		Network::Ipv4Address dhcpServerIp;
		{
			std::lock_guard lock(m_stateMutex);
			offeredIp = m_receivedOffer->yourIp;
			dhcpServerIp = *m_receivedOffer->serverId(); // handleDhcpReply only keeps offers that have one
			m_state = State::WaitingForAck;
		}

		// 2. Request -> Ack (state becomes HasAddress) or Nak (state becomes NoAddress)
		Log::info(LOG_COMPONENT, std::format("requesting {} from server {}", Network::toString(offeredIp),
			Network::toString(dhcpServerIp)));
		if (!sendAndWait([&] { sendRequest(offeredIp, dhcpServerIp); },
				[this] { return m_state != State::WaitingForAck; }))
		{
			Log::warning(LOG_COMPONENT, "no Ack before the deadline");
			break;
		}

		std::lock_guard lock(m_stateMutex);
		if (m_state == State::HasAddress)
			return m_currentLease;
		// Nak: the server refused, start over with a new Discover
		Log::warning(LOG_COMPONENT, "server refused (Nak), starting over");
	}

	std::lock_guard lock(m_stateMutex);
	m_state = State::NoAddress;
	return std::nullopt;
}

void DhcpManager::handleDhcpReply(const Transport::Udp& udpDatagram)
{
	const auto reply = Application::Dhcp::parse(udpDatagram.payload);
	if (!reply)
		return;

	if (reply->op != Application::Dhcp::Op::Reply || reply->clientMac != m_stationMac)
		return; // not a server reply, or for another device

	const auto messageType = reply->messageType();
	if (!messageType)
		return;

	bool leaseChanged = false;
	std::optional<Lease> changedLease;
	{
		std::lock_guard lock(m_stateMutex);
		if (reply->transactionId != m_transactionId)
			return; // an old exchange, or someone else's

		const bool waitingForAck =
			m_state == State::WaitingForAck || m_state == State::Renewing || m_state == State::Rebinding;

		if (*messageType == Application::Dhcp::MessageType::Offer && m_state == State::WaitingForOffer)
		{
			if (!reply->serverId() || m_receivedOffer)
				return; // no server id (can't Request it), or we already took the first offer
			m_receivedOffer = *reply;
			Log::info(LOG_COMPONENT, std::format("Offer: {} from server {}", Network::toString(reply->yourIp),
				Network::toString(*reply->serverId())));
		}
		else if (*messageType == Application::Dhcp::MessageType::Ack && waitingForAck)
		{
			m_currentLease = leaseFromAck(*reply);
			m_state = State::HasAddress;
			Log::info(LOG_COMPONENT, std::format("Ack: {} for {} s (renew after {} s)",
				Network::toString(m_currentLease->stationIp), m_currentLease->leaseDuration.count(),
				m_currentLease->renewAfter.count()));
			leaseChanged = true;
			changedLease = m_currentLease;
		}
		else if (*messageType == Application::Dhcp::MessageType::Nak && waitingForAck)
		{
			leaseChanged = m_currentLease.has_value(); // a Nak during renew takes our address away
			m_currentLease.reset();
			m_state = State::NoAddress;
			Log::warning(LOG_COMPONENT, "Nak: the server refused the address");
		}
		else
			return; // not what we are waiting for: nobody to wake
	}

	m_replyReceived.notify_all();
	if (leaseChanged)
		reportLeaseChanged(changedLease);
}

void DhcpManager::renewLeaseIfNeeded()
{
	if (m_listenOnly) // Not allowed to send packets
		return;

	Application::Dhcp renewRequest;
	Network::Ipv4Address destinationIp;
	bool leaseExpired = false;
	{
		std::lock_guard lock(m_stateMutex);
		if (!m_currentLease)
			return;
		if (m_state == State::WaitingForOffer || m_state == State::WaitingForAck)
			return; // requestAddress() is running

		const auto leaseAge = std::chrono::steady_clock::now() - m_currentLease->obtainedAt;
		if (leaseAge >= m_currentLease->leaseDuration)
		{
			// Expired without an answer: the address is no longer ours
			m_currentLease.reset();
			m_state = State::NoAddress;
			leaseExpired = true;
			Log::error(LOG_COMPONENT, "lease expired without a renewal, address lost");
		}
		else if (leaseAge >= m_currentLease->rebindAfter)
		{
			// T2: our server didn't answer, ask any server (broadcast)
			if (m_state != State::Rebinding)
			{
				m_transactionId = newTransactionId();
				Log::warning(LOG_COMPONENT, "no answer from our server, rebinding with any server");
			}
			m_state = State::Rebinding;
			destinationIp = Network::BROADCAST_ADDRESS;
		}
		else if (leaseAge >= m_currentLease->renewAfter)
		{
			// T1: ask the server that gave us the address (unicast)
			if (m_state != State::Renewing)
			{
				m_transactionId = newTransactionId();
				Log::info(LOG_COMPONENT, "renewing the lease");
			}
			m_state = State::Renewing;
			destinationIp = m_currentLease->dhcpServerIp;
		}
		else
			return; // not time yet

		if (!leaseExpired)
			renewRequest = Application::Dhcp::renew(m_stationMac, m_transactionId, m_currentLease->stationIp);
	}

	if (leaseExpired)
	{
		m_replyReceived.notify_all();
		reportLeaseChanged(std::nullopt);
		return;
	}

	// Sent again on every call until an Ack / Nak arrives (handleDhcpReply)
	sendDhcpMessage(renewRequest, destinationIp);
}

void DhcpManager::releaseAddress()
{
	if (m_listenOnly) // Not allowed to send packets, so we hold on to the lease for now to release it later.
		return;

	Application::Dhcp release;
	Lease releasedLease;
	{
		std::lock_guard lock(m_stateMutex);
		if (!m_currentLease)
			return;

		releasedLease = *m_currentLease;
		m_transactionId = newTransactionId();
		release = Application::Dhcp::release(m_stationMac, m_transactionId, releasedLease.stationIp,
			releasedLease.dhcpServerIp);
	}

	// Sent while the address is still ours: IpLayer needs it to send unicast. No reply comes back.
	Log::info(LOG_COMPONENT, std::format("releasing {}", Network::toString(releasedLease.stationIp)));
	sendDhcpMessage(release, releasedLease.dhcpServerIp);

	{
		std::lock_guard lock(m_stateMutex);
		m_currentLease.reset();
		m_state = State::NoAddress;
	}
	reportLeaseChanged(std::nullopt);
}

DhcpManager::State DhcpManager::currentState() const
{
	std::lock_guard lock(m_stateMutex);
	return m_state;
}

std::optional<DhcpManager::Lease> DhcpManager::currentLease() const
{
	std::lock_guard lock(m_stateMutex);
	return m_currentLease;
}

void DhcpManager::setListenOnly(const bool listenOnly)
{
	m_listenOnly = listenOnly;
}

void DhcpManager::sendDiscover() const
{
	// We have no IP yet and don't know the server: to everyone (UdpLayer sends it from 0.0.0.0)
	sendDhcpMessage(Application::Dhcp::discover(m_stationMac, m_transactionId), Network::BROADCAST_ADDRESS);
}

void DhcpManager::sendRequest(const Network::Ipv4Address& requestedIp, const Network::Ipv4Address& dhcpServerIp) const
{
	// Broadcast too, so the servers we didn't pick see it and drop their offers
	sendDhcpMessage(Application::Dhcp::request(m_stationMac, m_transactionId, requestedIp, dhcpServerIp),
		Network::BROADCAST_ADDRESS);
}

void DhcpManager::sendDhcpMessage(const Application::Dhcp& message, const Network::Ipv4Address& destinationIp) const
{
	m_udpLayer.sendUdp(destinationIp, Application::Dhcp::CLIENT_PORT, Application::Dhcp::SERVER_PORT, message.build());
}

void DhcpManager::reportLeaseChanged(const std::optional<Lease>& lease) const
{
	if (m_leaseChangedCallback)
		m_leaseChangedCallback(lease);
}

uint32_t DhcpManager::newTransactionId()
{
	return std::random_device{}();
}

DhcpManager::Lease DhcpManager::leaseFromAck(const Application::Dhcp& ack)
{
	// Used when the server leaves an option out (it may, every option is optional)
	constexpr std::chrono::seconds DEFAULT_LEASE_DURATION = std::chrono::hours(1);
	constexpr Network::Ipv4Address DEFAULT_SUBNET_MASK = {255, 255, 255, 0};

	Lease lease;
	lease.stationIp = ack.yourIp;
	lease.subnetMask = ack.subnetMask().value_or(DEFAULT_SUBNET_MASK);
	lease.dhcpServerIp = ack.serverId().value_or(Network::ANY_ADDRESS); // option 54, not the siaddr field

	const auto routers = ack.routers();
	if (!routers.empty())
		lease.gatewayIp = routers.front(); // none: local network only, gatewayIp stays 0.0.0.0

	lease.dnsServers = ack.dnsServers();

	const auto leaseSeconds = ack.leaseTime();
	lease.leaseDuration = leaseSeconds ? std::chrono::seconds(*leaseSeconds) : DEFAULT_LEASE_DURATION;

	// T1 / T2: from the server if it sent them, otherwise the RFC 2131 defaults
	const auto renewSeconds = ack.uint32Option(Application::Dhcp::Option::RenewalTime);
	const auto rebindSeconds = ack.uint32Option(Application::Dhcp::Option::RebindingTime);
	lease.renewAfter = renewSeconds ? std::chrono::seconds(*renewSeconds) : lease.leaseDuration / 2;
	lease.rebindAfter = rebindSeconds ? std::chrono::seconds(*rebindSeconds) : lease.leaseDuration * 7 / 8;

	lease.obtainedAt = std::chrono::steady_clock::now();
	return lease;
}
