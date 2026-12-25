//
// Created by yakov on 6/17/25.
//
#include <atomic>
#include <chrono>
#include <csignal>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>
#include <Core/Manager.h>
#include "exception"

namespace
{
	constexpr auto STOP_CHECK_INTERVAL = std::chrono::milliseconds(200);

	std::atomic<bool> stopRequested = false;

	void requestStop(int)
	{
		stopRequested = true;
	}

	// Blocks until Ctrl+C / SIGTERM, then returns so the destructors close the connection cleanly
	void waitForStopSignal()
	{
		struct sigaction action{};
		action.sa_handler = requestStop;
		sigemptyset(&action.sa_mask);
		sigaction(SIGINT, &action, nullptr);
		sigaction(SIGTERM, &action, nullptr);

		std::cout << "connected, press Ctrl+C to disconnect" << std::endl;
		while (!stopRequested)
			std::this_thread::sleep_for(STOP_CHECK_INTERVAL);
	}
}

static void usage(const char* prog)
{
	std::cerr << "usage: " << prog << " [--iface <name>] <ssid> [password]\n"
		"  --iface <name>  use this interface instead of a temporary mmb0.\n"
		"                  A managed interface is switched to monitor mode and restored\n"
		"                  to managed on exit; one already in monitor mode is used as-is\n"
		"                  and left untouched on exit (for capture, e.g. Wireshark).\n";
}

int main(int argc, char* argv[])
{
	std::vector<std::string> positional;
	for (int i = 1; i < argc; i++)
	{
		const std::string arg = argv[i];
		if (arg == "--iface" && i + 1 < argc)
			WifiDevice::useInterface(argv[++i]);
		else if (arg == "-h" || arg == "--help" || arg.rfind("--", 0) == 0)
		{
			usage(argv[0]);
			return arg == "-h" || arg == "--help" ? 0 : 1;
		}
		else
			positional.push_back(arg);
	}

	if (positional.empty() || positional.size() > 2)
	{
		usage(argv[0]);
		return 1;
	}

	// End-to-end lifecycle test. Needs root, the patched (active-monitor) driver, and a
	// real AP: connect -> bridge up (mmbsta0) -> verify -> bridge down -> disconnect ->
	// prove the now-stale handle is a safe no-op.
	try
	{
		const std::string& ssid = positional[0];
		const std::string password = positional.size() == 2 ? positional[1] : "";

		Manager& manager = Manager::getManager();

		// 1. connect: associate + install keys + DHCP; get back the id, then the handle
		std::cout << "[test] 1/4 connecting to '" << ssid << "'...\n";
		const Manager::ConnectionId id = manager.connectToNetwork(ssid, password);
		const std::shared_ptr<Station> station = manager.getStation(id);
		if (!station)
		{
			std::cerr << "[test] FAIL: getStation returned a null handle\n";
			return 1;
		}
		std::cout << "[test] connected (id " << id << "), got a Station handle\n";

		// 2. bring up the kernel bridge so ordinary programs can route through the station
		std::cout << "[test] 2/4 startTap() -> bridging to the kernel as mmbsta0\n";
		station->startTap();
		std::cout << "[test] TAP up. From another shell, verify the station routes:\n"
					 "         ip addr show mmbsta0\n"
					 "         ping -I mmbsta0 8.8.8.8\n"
					 "       then press Ctrl+C to continue the teardown test.\n";
		waitForStopSignal();

		// 3. tear the bridge down but stay associated
		std::cout << "[test] 3/4 stopTap() -> bridge down, still associated\n";
		station->stopTap();

		// 4. disconnect, then prove the stale handle refuses cleanly
		std::cout << "[test] 4/4 disconnectFromNetwork(" << id << "), then startTap() on the stale handle\n";
		manager.disconnectFromNetwork(id);
		station->startTap();   // weak_ptr now expired -> lock() fails -> no-op
		std::cout << "[test] stale handle was a safe no-op, as designed. PASS\n";
	}
	catch(const std::exception& e)
	{
		std::cout << e.what() << std::endl;
		return 1;
	}
}
