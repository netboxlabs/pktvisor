/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#pragma once

#include <algorithm>
#include <atomic>
#include <cassert>
#include <mutex>
#include <shared_mutex>
#include <vector>

namespace visor {

/**
 * A shared mutex that lets a waiting writer in before any reader that arrives after it, on every platform.
 * std::shared_mutex leaves that to the platform: libc++ and MSVC make new readers wait behind a waiting writer, but
 * glibc and musl let them in first, so readers that keep taking it one after another can keep a writer out for as
 * long as they keep coming.
 *
 * A thread must not take it shared while it already holds it: once a writer waits between the two, both wait for
 * each other, as they do with std::shared_mutex on libc++. Debug builds assert that no thread does.
 */
class WriterFirstSharedMutex
{
    std::shared_mutex _mutex;
    // a writer holds it from before it waits until it has the lock, and readers that see a writer waiting queue on it
    std::mutex _turnstile;
    std::atomic<int> _writers_waiting{0};

#ifndef NDEBUG
    static std::vector<const WriterFirstSharedMutex *> &held_shared()
    {
        static thread_local std::vector<const WriterFirstSharedMutex *> held;
        return held;
    }
#endif

public:
    void lock()
    {
        std::lock_guard turnstile(_turnstile);
        ++_writers_waiting;
        _mutex.lock();
        --_writers_waiting;
    }

    void unlock()
    {
        _mutex.unlock();
    }

    void lock_shared()
    {
#ifndef NDEBUG
        auto &held = held_shared();
        assert(std::find(held.begin(), held.end(), this) == held.end() && "this thread already holds it shared");
#endif
        if (_writers_waiting.load()) {
            std::lock_guard turnstile(_turnstile);
        }
        _mutex.lock_shared();
#ifndef NDEBUG
        held.push_back(this);
#endif
    }

    void unlock_shared()
    {
#ifndef NDEBUG
        auto &held = held_shared();
        auto it = std::find(held.begin(), held.end(), this);
        assert(it != held.end() && "this thread does not hold it shared");
        held.erase(it);
#endif
        _mutex.unlock_shared();
    }

    // writers waiting for the lock; for tests
    int writers_waiting() const
    {
        return _writers_waiting.load();
    }
};

}
