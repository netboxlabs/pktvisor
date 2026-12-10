/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#pragma once

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include <spdlog/sinks/base_sink.h>
#include <spdlog/spdlog.h>

namespace visor::test {

// Keeps what a logger logs, from any thread, so a test can wait for a line.
class CaptureSink : public spdlog::sinks::base_sink<std::mutex>
{
    std::vector<std::string> _lines;
    std::vector<spdlog::level::level_enum> _levels;
    std::condition_variable _logged;

    size_t count_locked(const std::string &text) const
    {
        return static_cast<size_t>(std::count_if(_lines.begin(), _lines.end(), [&text](const std::string &line) { return line.find(text) != std::string::npos; }));
    }

protected:
    void sink_it_(const spdlog::details::log_msg &msg) override
    {
        _lines.emplace_back(msg.payload.data(), msg.payload.size());
        _levels.push_back(msg.level);
        _logged.notify_all();
    }

    void flush_() override
    {
    }

public:
    // whether a line that holds text is logged within timeout
    bool wait_for(const std::string &text, std::chrono::milliseconds timeout)
    {
        std::unique_lock lock(mutex_);
        return _logged.wait_for(lock, timeout, [this, &text] { return count_locked(text) > 0; });
    }

    // how many lines logged so far hold text
    size_t count(const std::string &text)
    {
        std::lock_guard lock(mutex_);
        return count_locked(text);
    }

    // how many lines logged so far at level hold text
    size_t count(spdlog::level::level_enum level, const std::string &text)
    {
        std::lock_guard lock(mutex_);
        size_t n = 0;
        for (size_t i = 0; i < _lines.size(); ++i) {
            n += _levels[i] == level && _lines[i].find(text) != std::string::npos;
        }
        return n;
    }

    // a logger that logs to a new sink
    static std::pair<std::shared_ptr<spdlog::logger>, std::shared_ptr<CaptureSink>> logger()
    {
        auto sink = std::make_shared<CaptureSink>();
        return {std::make_shared<spdlog::logger>("capture", sink), sink};
    }
};

}
