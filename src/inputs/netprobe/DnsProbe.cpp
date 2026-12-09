/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#include "DnsProbe.h"

#include "DnsMessage.h"
#include "dns.h"
#ifdef __GNUC__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wzero-as-null-pointer-constant"
#endif
#include <pcapplusplus/DnsLayer.h>
#ifdef __GNUC__
#pragma GCC diagnostic pop
#endif
#include <cstring>
#include <memory>

namespace visor::input::netprobe {

bool DnsProbe::start(std::shared_ptr<uvw::loop> io_loop)
{
    if (_init || ((_ip.isIPv4() ? _ip.getIPv4() == pcpp::IPv4Address::Zero : _ip.getIPv6() == pcpp::IPv6Address::Zero) && _dns.empty())) {
        return false;
    }

    // qname and qtype were validated with the config
    _qtype_code = visor::lib::dns::QTypeNumbers.at(_qtype);
    _wire_qname = dns_wire_qname(_qname);
    _query_wire = build_dns_query(_wire_qname, _qtype_code);

    // the OS's entropy, read by libuv, rather than std::random_device, which can fault on some hardware; the clock and
    // this probe's address keep the seed apart if that read fails
    uint64_t entropy{0};
    uv_random(nullptr, nullptr, &entropy, sizeof(entropy), 0, nullptr);
    uint64_t seed = static_cast<uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count()) ^ reinterpret_cast<uintptr_t>(this) ^ entropy;
    _rng.seed(static_cast<std::mt19937::result_type>(seed ^ (seed >> 32)));

    if (_dns.empty()) {
        _ip_str = _ip.toString();
    }

    _io_loop = io_loop;
    // uvw's resource() is null only when the handle's init fails, which uv_timer_init cannot
    _interval_timer = _io_loop->resource<uvw::timer_handle>();
    _timeout_timer = _io_loop->resource<uvw::timer_handle>();

    _timeout_timer->on<uvw::timer_event>([this](const auto &, auto &) {
        // an attempt's end stops this timer and stop() closes it, so it fires for a pending attempt; the check keeps
        // one outcome per attempt all the same
        if (!_stopped && _pending) {
            _on_timeout();
        }
    });

    _interval_timer->on<uvw::timer_event>([this](const auto &, auto &) {
        // the callback that took the previous attempt's timeout can have stopped the probe
        if (!_drop_attempt() || _stopped) {
            return;
        }
        if (!_dns.empty()) {
            bool first_match = !_force_ipv6.has_value();
            bool want_ipv4 = _force_ipv6.has_value() && !*_force_ipv6;
            _ip_str = _resolve_dns(first_match, want_ipv4).first;
            if (_ip_str.empty()) {
                _fail(ErrorType::DnsLookupFailure, TestType::DNS, _name);
                return;
            }
        }
        _perform_dns_query();
    });

    _interval_timer->start(uvw::timer_handle::time{0}, uvw::timer_handle::time{_config.interval_msec});
    _init = true;
    return true;
}

bool DnsProbe::_drop_attempt()
{
    if (_pending) {
        // a tick can come early for an attempt that started late, behind a blocked loop or a slow lookup of the
        // target's name: the tick is put off until that attempt has run for timeout_msec
        auto timeout = std::chrono::milliseconds(static_cast<std::chrono::milliseconds::rep>(_config.timeout_msec));
        auto age = std::chrono::steady_clock::now() - _attempt_start;
        if (age < timeout) {
            auto wait = std::chrono::ceil<std::chrono::milliseconds>(timeout - age);
            _interval_timer->start(uvw::timer_handle::time{static_cast<uint64_t>(wait.count())}, uvw::timer_handle::time{_config.interval_msec});
            return false;
        }
        // its timeout timer is due in the same pass of the loop, after this tick
        _pending = false;
        _fail(ErrorType::Timeout, TestType::DNS, _name);
    }
    _close_attempt();
    return true;
}

void DnsProbe::_on_timeout()
{
    // the loop clock can lag the attempt's start, so the timer can fire before the attempt has run for
    // timeout_msec: it is put off until then
    auto timeout = std::chrono::milliseconds(static_cast<std::chrono::milliseconds::rep>(_config.timeout_msec));
    auto age = std::chrono::steady_clock::now() - _attempt_start;
    if (age < timeout) {
        auto wait = std::chrono::ceil<std::chrono::milliseconds>(timeout - age);
        _timeout_timer->start(uvw::timer_handle::time{static_cast<uint64_t>(wait.count())}, uvw::timer_handle::time{0});
        return;
    }
    _pending = false;
    _close_attempt();
    _fail(ErrorType::Timeout, TestType::DNS, _name);
}

void DnsProbe::_close_attempt()
{
    if (_timeout_timer && !_timeout_timer->closing()) {
        _timeout_timer->stop();
    }
    if (_client && !_client->closing()) {
        _client->close();
    }
}

void DnsProbe::_perform_dns_query()
{
    // built here rather than by uvw's connect(ip, port), which cuts an IPv6 address down to a 16-byte sockaddr. The
    // address comes from pcpp's toString() or inet_ntop(), so it parses; one that did not would leave the unspecified
    // address, which a connect takes as this host, so it fails the attempt below instead
    sockaddr_storage addr{};
    bool parsed = uv_ip4_addr(_ip_str.c_str(), static_cast<int>(_dst_port), reinterpret_cast<sockaddr_in *>(&addr)) == 0
        || uv_ip6_addr(_ip_str.c_str(), static_cast<int>(_dst_port), reinterpret_cast<sockaddr_in6 *>(&addr)) == 0;

    // a socket per attempt: a fresh source port, and a reply to an earlier attempt never reaches this one. uv_udp_init
    // creates no socket yet and cannot fail, so uvw's resource() returns the handle.
    _client = _io_loop->resource<uvw::udp_handle>();
    _client->on<uvw::udp_data_event>([this](const uvw::udp_data_event &event, uvw::udp_handle &handle) {
        if (_pending && &handle == _client.get()) {
            _on_datagram(event.data.get(), event.length);
        }
    });
    // the socket is connected, so on Linux and macOS an ICMP port unreachable from the resolver comes back as an
    // error; other unreachables can end as a timeout, and libuv on Windows drops the refusal, so a closed port times out.
    // Every attempt's socket is closed when the attempt ends, so an error comes only before the outcome.
    _client->on<uvw::error_event>([this](const uvw::error_event &, uvw::udp_handle &handle) {
        if (_pending && &handle == _client.get()) {
            _pending = false;
            _close_attempt();
            _fail(ErrorType::ConnectFailure, TestType::DNS, _name);
        }
    });

    // connected, so the kernel passes on only datagrams from the resolver's address and port. An address the socket
    // cannot reach fails the connect or the send, such as a link-local one with no interface.
    if (!parsed || _client->connect(reinterpret_cast<const sockaddr &>(addr)) != 0 || _client->recv() != 0 || !_send_query()) {
        _client->close();
        _fail(parsed ? ErrorType::ConnectFailure : ErrorType::InvalidIp, TestType::DNS, _name);
        return;
    }
    _pending = true;
    _timeout_timer->start(uvw::timer_handle::time{_config.timeout_msec}, uvw::timer_handle::time{0});
}

bool DnsProbe::_send_query()
{
    // the OS's entropy, mixed with the generator, so the ID still varies if that read fails
    uint16_t entropy{0};
    uv_random(nullptr, nullptr, &entropy, sizeof(entropy), 0, nullptr);
    _xid = static_cast<uint16_t>(entropy ^ _rng());
    std::string query = _query_wire;
    query[0] = static_cast<char>(_xid >> 8);
    query[1] = static_cast<char>(_xid & 0xff);
    uv_buf_t buf = uv_buf_init(query.data(), static_cast<unsigned int>(query.size()));
    _attempt_start = std::chrono::steady_clock::now();
    // uvw's send() always passes an address, which a connected socket refuses
    return uv_udp_try_send(_client->raw(), &buf, 1, nullptr) >= 0;
}

void DnsProbe::_on_datagram(const char *data, size_t len)
{
    auto received = std::chrono::steady_clock::now();
    // anything but the reply to this attempt's query is ignored, and the attempt keeps waiting for it
    if (len < sizeof(pcpp::dnshdr)) {
        return;
    }
    uint16_t xid = static_cast<uint16_t>((static_cast<uint8_t>(data[0]) << 8) | static_cast<uint8_t>(data[1]));
    if (xid != _xid) {
        return;
    }
    // a detached pcpp::DnsLayer owns its buffer and delete[]s it, so it gets a new[] copy
    auto rawbuf = std::make_unique<uint8_t[]>(len);
    std::memcpy(rawbuf.get(), data, len);
    pcpp::DnsLayer dns(rawbuf.release(), len, nullptr, nullptr);
    auto *header = dns.getDnsHeader();
    if (header->queryOrResponse != 1) {
        return;
    }
    // a resolver that refuses or cannot parse a query can send its error with only the header; any other reply
    // must echo the question
    bool error_without_question = dns.getQueryCount() == 0 && header->responseCode != 0;
    if (!error_without_question && !dns_question_matches(dns, _wire_qname, _qtype_code)) {
        return;
    }
    auto rtt = received - _attempt_start;
    _pending = false;
    _close_attempt();
    // read after timeout_msec, as behind a blocked loop: a timeout, as ping counts a reply past its TTL
    if (rtt >= std::chrono::milliseconds(static_cast<std::chrono::milliseconds::rep>(_config.timeout_msec))) {
        _fail(ErrorType::Timeout, TestType::DNS, _name);
        return;
    }
    // a truncated reply (TC) is an answer with its rcode, though its sections are incomplete
    bool parse_ok = header->truncation || dns_response_fully_parsed(dns);
    uint8_t rcode = parse_ok ? static_cast<uint8_t>(header->responseCode) : 0;
    auto rtt_us = std::chrono::duration_cast<std::chrono::microseconds>(rtt).count();

    timespec stamp;
    std::timespec_get(&stamp, TIME_UTC);
    _dns_result(rcode, parse_ok, static_cast<uint64_t>(rtt_us), _name, stamp);
}

bool DnsProbe::stop()
{
    // Called on the loop thread (from NetProbeInputStream's async stop callback),
    // so closing the handles here is safe and leaves the loop quiescent for close().
    _stopped = true;
    _pending = false;
    if (_interval_timer && !_interval_timer->closing()) {
        _interval_timer->stop();
        _interval_timer->close();
    }
    if (_timeout_timer && !_timeout_timer->closing()) {
        _timeout_timer->stop();
        _timeout_timer->close();
    }
    if (_client && !_client->closing()) {
        _client->close();
    }
    return true;
}
}
