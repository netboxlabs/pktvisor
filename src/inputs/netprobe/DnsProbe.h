/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#pragma once

#include "NetProbe.h"

#include <chrono>
#include <functional>
#include <optional>
#include <random>
#include <uvw/timer.h>
#include <uvw/udp.h>

namespace visor::input::netprobe {

// rcode, parse_ok, rtt_us, name, stamp
using DnsResultCallback = std::function<void(uint8_t, bool, uint64_t, const std::string &, timespec)>;

// One DNS query over UDP to a resolver each interval. Each attempt has its own socket, connected to the
// resolver, and ends in exactly one result or one failure.
class DnsProbe final : public NetProbe
{
    uint32_t _dst_port;
    std::string _qname;
    std::string _qtype;
    std::optional<bool> _force_ipv6;
    DnsResultCallback _dns_result;
    bool _init{false};
    std::string _ip_str;
    std::string _query_wire; // built in start(), with transaction ID 0
    std::string _wire_qname; // "" for the root ("."), else _qname
    uint16_t _qtype_code{0};
    // mixed into each transaction ID, so the IDs still vary if reading the OS's entropy fails
    std::mt19937 _rng;
    // the current attempt's transaction ID, and whether it waits for its reply
    uint16_t _xid{0};
    bool _pending{false};
    // set by stop(), which a callback of the probe's can call: no attempt starts after it
    bool _stopped{false};
    std::chrono::steady_clock::time_point _attempt_start;
    std::shared_ptr<uvw::timer_handle> _interval_timer;
    std::shared_ptr<uvw::timer_handle> _timeout_timer;
    std::shared_ptr<uvw::udp_handle> _client;

    // ends the previous attempt, or returns false and puts the tick off while that attempt is younger than timeout_msec
    bool _drop_attempt();
    void _perform_dns_query();
    // sends the query with a new transaction ID on the connected socket, and starts the attempt's clock
    bool _send_query();
    // reports the attempt's timeout, or puts the timer off while the attempt is younger than timeout_msec
    void _on_timeout();
    // stops the timeout timer and closes the attempt's socket
    void _close_attempt();
    void _on_datagram(const char *data, size_t len);

public:
    DnsProbe(uint16_t id, const std::string &name, const pcpp::IPAddress &ip, const std::string &dns, uint32_t port,
        std::string qname, std::string qtype, DnsResultCallback dns_result, std::optional<bool> force_ipv6 = std::nullopt)
        : NetProbe(id, name, ip, dns)
        , _dst_port(port)
        , _qname(std::move(qname))
        , _qtype(std::move(qtype))
        , _force_ipv6(force_ipv6)
        , _dns_result(std::move(dns_result)) {};
    ~DnsProbe() = default;
    bool start(std::shared_ptr<uvw::loop> io_loop) override;
    bool stop() override;
};
}
