#include "MockInputStream.h"

#include <atomic>
#include <chrono>
#include <future>
#include <thread>

#include <catch2/catch_test_macros.hpp>
#include <spdlog/sinks/null_sink.h>

using namespace visor;
using namespace visor::input::mock;

static void quiet_logger()
{
    if (!spdlog::get("visor")) {
        spdlog::null_logger_mt("visor");
    }
}

// The input sends from its timer thread, so it can be stopped, and then freed, while a send is in progress.
TEST_CASE("Stopping a mock input waits for the send in progress", "[mock][threads]")
{
    quiet_logger();
    MockInputStream input("mock");
    auto proxy = static_cast<MockInputEventProxy *>(input.add_event_proxy(Configurable{}));
    std::atomic<bool> first{true};
    std::promise<void> entered;
    std::promise<void> release;
    std::atomic<bool> finished{false};
    proxy->random_int_signal.connect([&first, &entered, released = release.get_future().share(), &finished](uint64_t) {
        if (!first.exchange(false)) {
            return;
        }
        entered.set_value();
        released.wait();
        finished = true;
    });
    input.start();
    entered.get_future().wait();
    bool finished_when_stopped = false;
    std::thread stopper([&input, &finished, &finished_when_stopped] {
        input.stop();
        finished_when_stopped = finished;
    });
    // time for a stop that does not wait to return before the send finishes
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    release.set_value();
    stopper.join();
    CHECK(finished_when_stopped);
}

TEST_CASE("A mock input started again after a stop sends again", "[mock]")
{
    quiet_logger();
    MockInputStream input("mock");
    auto proxy = static_cast<MockInputEventProxy *>(input.add_event_proxy(Configurable{}));
    std::atomic<int> sent{0};
    proxy->random_int_signal.connect([&sent](uint64_t) { ++sent; });
    auto sends_within = [&sent](int after) {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (sent <= after && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        return sent > after;
    };
    input.start();
    REQUIRE(sends_within(0));
    input.stop();
    int before = sent;
    input.start();
    CHECK(sends_within(before));
    input.stop();
}
