// Log: one line per event, safe from any thread, lines never mix:
//
//   14:02:11.532 INFO  rx   [Supplicant] state Associated -> Handshake
//   time         level thread component message
//
// The thread column shows names set with setThreadName ("rx" = Radio's
// receive thread), so callbacks and the code waiting for them are easy to tell apart.
//
// Build the message with std::format at the call site:
//   Log::info("Supplicant", std::format("Auth refused, status {}", status));
//
// Info shows the flow (states, steps, results). Debug adds every frame decision
// (ignored, replayed, dropped). Start with MMB_LOG_LEVEL=debug in the environment
// to see Debug lines, or call setMinimumLevel.

#pragma once

#include <cstdint>
#include <string_view>

namespace Log
{
	enum class Level : uint8_t
	{
		Debug,
		Info,
		Warning,
		Error,
	};

	// Lines below this level are dropped. Info unless MMB_LOG_LEVEL says otherwise.
	void setMinimumLevel(Level level);
	[[nodiscard]] bool isEnabled(Level level);

	// Shown in the thread column for every line logged from the calling thread
	void setThreadName(std::string_view name);

	void debug(std::string_view component, std::string_view message);
	void info(std::string_view component, std::string_view message);
	void warning(std::string_view component, std::string_view message);
	void error(std::string_view component, std::string_view message);
}
