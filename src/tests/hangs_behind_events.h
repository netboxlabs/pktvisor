#pragma once

#include "AbstractMetricsManager.h"

#include <atomic>
#include <chrono>
#include <memory>
#include <thread>

namespace visor::test {

// Runs read over and over for about a second while another thread records events on bucket, and says whether the
// two hung: a read that holds the bucket's lock shared and takes it again hangs behind an event waiting for it
// exclusively, wherever a waiting writer keeps new readers out (libc++, MSVC; glibc and musl let readers in first, so
// there it never hangs). When they hang, both threads are left blocked, and the caller must not free what they use.
template <typename Read>
bool hangs_behind_events(AbstractMetricsBucket *bucket, Read read)
{
    struct State {
        std::atomic<bool> stop{false};
        std::atomic<int> done{0};
    };
    auto state = std::make_shared<State>();
    std::thread events([bucket, state] {
        while (!state->stop) {
            bucket->new_event(false);
        }
        ++state->done;
    });
    std::thread reader([read, state]() mutable {
        while (!state->stop) {
            read();
        }
        ++state->done;
    });
    std::this_thread::sleep_for(std::chrono::seconds(1));
    state->stop = true;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (state->done < 2 && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    if (state->done < 2) {
        events.detach();
        reader.detach();
        return true;
    }
    events.join();
    reader.join();
    return false;
}

}
