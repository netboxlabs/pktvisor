#include <catch2/catch_test_macros.hpp>

#include "WriterFirstSharedMutex.h"

#include <chrono>
#include <future>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>
#include <vector>

using namespace visor;
using namespace std::chrono_literals;

// The threads these tests start are detached and share the state with the test, so a mutex that blocks one for good
// fails the test, rather than hanging it, and the thread can still use the state if it gets in later.

TEST_CASE("A WriterFirstSharedMutex lets a waiting writer in before a reader that arrives after it", "[mutex]")
{
    struct State {
        WriterFirstSharedMutex mutex;
        std::mutex order_mutex;
        std::vector<std::string> order;
        void record(const std::string &who)
        {
            std::lock_guard lock(order_mutex);
            order.push_back(who);
        }
    };
    auto state = std::make_shared<State>();

    std::shared_lock first_reader(state->mutex);
    std::promise<void> writer_done;
    auto writer_finished = writer_done.get_future();
    std::thread([state, done = std::move(writer_done)]() mutable {
        std::unique_lock lock(state->mutex);
        state->record("writer");
        done.set_value();
    }).detach();
    auto deadline = std::chrono::steady_clock::now() + 5s;
    while (state->mutex.writers_waiting() == 0 && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(1ms);
    }
    REQUIRE(state->mutex.writers_waiting() > 0);
    std::promise<void> reader_done;
    auto reader_finished = reader_done.get_future();
    std::thread([state, done = std::move(reader_done)]() mutable {
        std::shared_lock lock(state->mutex);
        state->record("reader");
        done.set_value();
    }).detach();

    // glibc's and musl's std::shared_mutex let this reader in at once, beside the first one
    std::this_thread::sleep_for(200ms);
    {
        std::lock_guard lock(state->order_mutex);
        CHECK(state->order.empty());
    }

    first_reader.unlock();
    REQUIRE(writer_finished.wait_for(5s) == std::future_status::ready);
    REQUIRE(reader_finished.wait_for(5s) == std::future_status::ready);
    std::lock_guard lock(state->order_mutex);
    CHECK(state->order == std::vector<std::string>{"writer", "reader"});
}

TEST_CASE("A WriterFirstSharedMutex lets readers share it while no writer waits", "[mutex]")
{
    auto mutex = std::make_shared<WriterFirstSharedMutex>();
    std::shared_lock first(*mutex);
    std::promise<void> got_in;
    auto second_got_in = got_in.get_future();
    std::thread([mutex, got_in = std::move(got_in)]() mutable {
        std::shared_lock second(*mutex);
        got_in.set_value();
    }).detach();
    CHECK(second_got_in.wait_for(5s) == std::future_status::ready);
}
