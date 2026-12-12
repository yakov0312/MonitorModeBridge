#include "Core/Log.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <format>
#include <mutex>
#include <string>

namespace Log
{
	namespace
	{
		constexpr std::string_view LEVEL_ENVIRONMENT_VARIABLE = "MMB_LOG_LEVEL";
		constexpr size_t THREAD_COLUMN_WIDTH = 4;
		constexpr std::string_view NO_COLOR_ENVIRONMENT_VARIABLE = "NO_COLOR"; // https://no-color.org

		// ANSI escape sequences
		constexpr std::string_view COLOR_RESET = "\033[0m";
		constexpr std::string_view COLOR_DEBUG = "\033[90m"; // gray
		constexpr std::string_view COLOR_INFO = "\033[32m"; // green
		constexpr std::string_view COLOR_WARNING = "\033[33m"; // yellow
		constexpr std::string_view COLOR_ERROR = "\033[1;31m"; // bold red

		Level levelFromEnvironment()
		{
			const char* value = std::getenv(LEVEL_ENVIRONMENT_VARIABLE.data());
			if (!value)
				return Level::Info;

			const std::string_view name(value);
			if (name == "debug")
				return Level::Debug;
			if (name == "warning")
				return Level::Warning;
			if (name == "error")
				return Level::Error;
			return Level::Info;
		}

		const bool colorsEnabled = std::getenv(NO_COLOR_ENVIRONMENT_VARIABLE.data()) == nullptr;
		std::atomic<Level> minimumLevel = levelFromEnvironment();
		std::mutex outputMutex; // one line at a time
		thread_local std::string threadName;

		std::string_view levelName(const Level level)
		{
			switch (level)
			{
			case Level::Debug: return "DEBUG";
			case Level::Info: return "INFO ";
			case Level::Warning: return "WARN ";
			case Level::Error: return "ERROR";
			}
			return "?????";
		}

		std::string_view levelColor(const Level level)
		{
			switch (level)
			{
			case Level::Debug: return COLOR_DEBUG;
			case Level::Info: return COLOR_INFO;
			case Level::Warning: return COLOR_WARNING;
			case Level::Error: return COLOR_ERROR;
			}
			return COLOR_RESET;
		}

		// Local wall-clock time with milliseconds: 14:02:11.532
		std::string timestamp()
		{
			using namespace std::chrono;

			const auto now = system_clock::now();
			const std::time_t seconds = system_clock::to_time_t(now);
			const auto milliseconds = duration_cast<std::chrono::milliseconds>(now.time_since_epoch()) % 1000;

			std::tm localTime{};
			localtime_r(&seconds, &localTime);
			return std::format("{:02}:{:02}:{:02}.{:03}", localTime.tm_hour, localTime.tm_min, localTime.tm_sec,
				milliseconds.count());
		}

		void write(const Level level, const std::string_view component, const std::string_view message)
		{
			if (!isEnabled(level))
				return;

			const std::string_view color = colorsEnabled ? levelColor(level) : "";
			const std::string_view reset = colorsEnabled ? COLOR_RESET : "";

			// Built before locking, so the lock only covers the write itself
			const std::string line = std::format("{}{} {} {:<{}} [{}] {}{}\n", color, timestamp(), levelName(level),
				threadName, THREAD_COLUMN_WIDTH, component, message, reset);

			// stdout, so the IDE doesn't paint every line red as stderr
			std::lock_guard lock(outputMutex);
			std::fwrite(line.data(), 1, line.size(), stdout);
			std::fflush(stdout);
		}
	}

	void setMinimumLevel(const Level level)
	{
		minimumLevel = level;
	}

	bool isEnabled(const Level level)
	{
		return level >= minimumLevel.load();
	}

	void setThreadName(const std::string_view name)
	{
		threadName = name;
	}

	void debug(const std::string_view component, const std::string_view message) { write(Level::Debug, component, message); }
	void info(const std::string_view component, const std::string_view message) { write(Level::Info, component, message); }
	void warning(const std::string_view component, const std::string_view message) { write(Level::Warning, component, message); }
	void error(const std::string_view component, const std::string_view message) { write(Level::Error, component, message); }
}
