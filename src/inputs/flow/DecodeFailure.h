/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace visor::input::flow {

// why a datagram could not be decoded. A label of the flow handler's datagrams_failed takes its values from here, so
// the set stays small and fixed: never add one that carries what a datagram said
enum class DecodeFailure : uint8_t {
    // the datagram ends before the data it declares
    Truncated,
    // a version the input does not decode: usually another protocol, such as NetFlow sent to an sFlow input
    UnsupportedVersion,
    // anything else that does not follow the protocol
    Malformed,
};

// the reason label's value of each DecodeFailure, in the enum's order
static constexpr std::array<const char *, 3> DECODE_FAILURE_REASONS{"truncated", "unsupported_version", "malformed"};

constexpr size_t decode_failure_index(DecodeFailure failure)
{
    return static_cast<size_t>(failure);
}

}
