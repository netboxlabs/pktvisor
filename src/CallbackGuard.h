/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#pragma once

#include <chrono>
#include <memory>
#include <mutex>

namespace visor {

/**
 * Wraps a callback that another thread runs, such as a timer's, so that it does not run once cancel() has returned:
 * cancel() waits for a call in progress. A timer's own cancel only stops the calls that have not started, so a
 * callback that uses its owner could otherwise still be running when the owner is freed.
 */
class CallbackGuard
{
    struct State {
        std::timed_mutex mutex;
        bool cancelled{false};
    };
    std::shared_ptr<State> _state = std::make_shared<State>();

public:
    template <typename F>
    auto wrap(F f) const
    {
        return [state = _state, f = std::move(f)]() mutable {
            std::lock_guard lock(state->mutex);
            if (!state->cancelled) {
                f();
            }
        };
    }

    // not from inside the callback: it waits for the callback to return
    void cancel()
    {
        std::lock_guard lock(_state->mutex);
        _state->cancelled = true;
    }

    // cancel(), unless a call is still in progress after timeout: then it returns false and cancels nothing
    bool try_cancel_for(std::chrono::milliseconds timeout)
    {
        std::unique_lock lock(_state->mutex, timeout);
        if (!lock.owns_lock()) {
            return false;
        }
        _state->cancelled = true;
        return true;
    }
};

}
