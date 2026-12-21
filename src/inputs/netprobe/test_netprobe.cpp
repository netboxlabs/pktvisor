#include "DnsProbe.h"
#include "NetProbeException.h"
#include "NetProbeInputStream.h"
#include "NetProbeStreamHandler.h"
#include "PingProbe.h"
#include "TcpProbe.h"

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers.hpp>
#include <catch2/matchers/catch_matchers_exception.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>
#include <catch2/catch_test_visor.hpp>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <future>
#include <httplib.h>
#include <mutex>
#include <nlohmann/json.hpp>
#include <optional>
#include <thread>
#include <vector>
#ifdef __GNUC__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wzero-as-null-pointer-constant"
#endif
#include <pcapplusplus/DnsLayer.h>
#include <pcapplusplus/DnsResourceData.h>
// loop::walk needs every handle type
#include <uvw.hpp>
#ifdef __GNUC__
#pragma GCC diagnostic pop
#endif

using namespace visor::input::netprobe;
using namespace visor::handler::netprobe;
using namespace nlohmann;
using namespace std::chrono;

TEST_CASE("NetProbe Configs", "[netprobe][ping]")
{
    // Sends real ICMP pings to localhost; needs raw-socket privileges and
    // segfaults in unprivileged CI. Only asserts the config round-trips,
    // which the config-validation tests below already cover deterministically.
    SKIP("requires raw-socket privileges");
    NetProbeInputStream stream{"net-probe-test"};
    stream.config_set("test_type", "ping");
    stream.config_set<uint64_t>("interval_msec", 2000);
    stream.config_set<uint64_t>("timeout_msec", 1000);
    stream.config_set<uint64_t>("packets_interval_msec", 25);
    stream.config_set<uint64_t>("packets_per_test", 2);
    stream.config_set<uint64_t>("packet_payload_size", 56);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", "localhost");
    targets->config_set<std::shared_ptr<visor::Configurable>>("my_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    CHECK_NOTHROW(stream.start());
    std::this_thread::sleep_for(1s);
    CHECK_NOTHROW(stream.stop());

    nlohmann::json j;
    stream.info_json(j);
    CHECK(j["module"]["config"]["test_type"] == "ping");
}

TEST_CASE("NetProbe TCP config", "[netprobe][tcp]")
{
    // Resolves example.com and opens a TCP socket; segfaults in CI when DNS
    // or outbound network is restricted. Same justification as the [ping]
    // case above — the assertion is purely a config round-trip.
    SKIP("requires external network");
    NetProbeInputStream stream{"net-probe-test"};
    stream.config_set("test_type", "tcp");
    stream.config_set<uint64_t>("interval_msec", 500);
    stream.config_set<uint64_t>("timeout_msec", 200);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", "example.com");
    target->config_set<uint64_t>("port", 80);
    targets->config_set<std::shared_ptr<visor::Configurable>>("my_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    CHECK_NOTHROW(stream.start());
    std::this_thread::sleep_for(1s);
    CHECK_NOTHROW(stream.stop());

    nlohmann::json j;
    stream.info_json(j);
    CHECK(j["module"]["config"]["test_type"] == "tcp");
}

namespace {
struct TcpProbeRun {
    int sent{0};
    int received{0};
    int failed{0};
    int timed_out{0};
    // how long the youngest attempt reported as timed out had been running, in ms
    int64_t youngest_timeout_ms{-1};
    // with block_tick: the attempts made by the sixth tick of a timer that ticks with the probe
    int sent_by_sixth_tick{-1};
    int left_open{0};
    int loop_close{0};
};

// Runs a TCP probe every 50 ms with a 40 ms timeout against ip:port on its own loop, stops it 25 ms after its
// sixth attempt, closes the handles the test set up for it, then counts the handles the probe left open before
// closing them so the loop can close. With block_tick, the loop is blocked for 30 ms just before that tick of the
// probe (the first is 1), as a slow DNS lookup for another target would, and the run records how many attempts
// the probe had made by its own sixth tick.
TcpProbeRun run_tcp_probe(const std::shared_ptr<uvw::loop> &loop, const std::string &ip, uint32_t port,
    std::vector<std::shared_ptr<uvw::tcp_handle>> &test_handles, std::optional<int> block_tick = std::nullopt)
{
    TcpProbeRun run;
    TcpProbe probe(0, "tcp-target", pcpp::IPAddress(ip), std::string(), port);
    probe.set_configs(50, 40, 1, 0, 0);

    auto stop = loop->resource<uvw::timer_handle>();
    stop->on<uvw::timer_event>([&probe, &test_handles](const auto &, auto &timer) {
        probe.stop();
        for (auto &handle : test_handles) {
            handle->close();
        }
        timer.close();
    });
    // a cap, so a probe that stops attempting cannot hang the test; the sixth attempt brings the stop forward
    stop->start(uvw::timer_handle::time{2000}, uvw::timer_handle::time{0});

    steady_clock::time_point last_send;
    probe.set_callbacks(
        [&run, &last_send, &stop](pcpp::Packet &, TestType, const std::string &, timespec) {
            last_send = steady_clock::now();
            if (++run.sent == 6) {
                stop->start(uvw::timer_handle::time{25}, uvw::timer_handle::time{0});
            }
        },
        [&run](pcpp::Packet &, TestType, const std::string &, timespec) { ++run.received; },
        [&run, &last_send](ErrorType error, TestType, const std::string &) {
            if (error != ErrorType::Timeout) {
                ++run.failed;
                return;
            }
            ++run.timed_out;
            auto age = duration_cast<milliseconds>(steady_clock::now() - last_send).count();
            if (run.youngest_timeout_ms < 0 || age < run.youngest_timeout_ms) {
                run.youngest_timeout_ms = age;
            }
        });
    int ticks = 0;
    int witness_ticks = 0;
    if (block_tick) {
        // ticks with the probe and is started before it: both re-arm from the same loop time, so this runs first
        // in the same pass of the loop's timers. Its close matters too: a closing handle makes the next poll return
        // at once and refresh the loop clock, so the next tick comes early rather than 30 ms late
        auto block = loop->resource<uvw::timer_handle>();
        block->on<uvw::timer_event>([&ticks, tick = *block_tick](const auto &, auto &timer) {
            if (++ticks == tick) {
                uv_sleep(30);
                timer.close();
            }
        });
        block->start(uvw::timer_handle::time{0}, uvw::timer_handle::time{50});
        // ticks with the probe too, between the block and the probe: libuv runs due timers in order of due time,
        // so its sixth tick sees the attempts of the probe's first five, whatever the load
        auto witness = loop->resource<uvw::timer_handle>();
        witness->on<uvw::timer_event>([&run, &witness_ticks](const auto &, auto &timer) {
            if (++witness_ticks == 6) {
                run.sent_by_sixth_tick = run.sent;
                timer.close();
            }
        });
        witness->start(uvw::timer_handle::time{0}, uvw::timer_handle::time{50});
    }
    REQUIRE(probe.start(loop));
    loop->run();

    loop->walk([&run](auto &handle) {
        if (!handle.closing()) {
            ++run.left_open;
            handle.close();
        }
    });
    loop->run();
    run.loop_close = loop->close();
    return run;
}

// a server that never accepts: libuv takes one connection off its queue and the backlog holds one or two more (two
// attempts connect on macOS, three on Linux), then the kernel drops later SYNs, so those attempts are still
// connecting at the next tick
std::shared_ptr<uvw::tcp_handle> never_accepting_server(const std::shared_ptr<uvw::loop> &loop)
{
    auto server = loop->resource<uvw::tcp_handle>();
    server->on<uvw::listen_event>([](const uvw::listen_event &, uvw::tcp_handle &) {});
    REQUIRE(server->bind("127.0.0.1", 0) == 0);
    REQUIRE(server->listen(1) == 0);
    return server;
}
}

// stop() cuts the last attempt short when it is still connecting, or when the loop stalls past the 25 ms after it,
// so the checks allow for one attempt with no result

TEST_CASE("NetProbe TCP probe connects to an IPv6 target", "[netprobe][tcp][ipv6]")
{
    auto loop = uvw::loop::create();
    auto server = loop->resource<uvw::tcp_handle>();
    std::vector<std::shared_ptr<uvw::tcp_handle>> handles{server};
    server->on<uvw::listen_event>([&loop, &handles](const uvw::listen_event &, uvw::tcp_handle &srv) {
        auto client = loop->resource<uvw::tcp_handle>();
        srv.accept(*client);
        handles.push_back(client);
    });
    sockaddr_in6 addr{};
    REQUIRE(uv_ip6_addr("::1", 0, &addr) == 0);
    if (server->bind(reinterpret_cast<const sockaddr &>(addr)) != 0) {
        server->close();
        loop->run();
        SKIP("this host has no IPv6 loopback");
    }
    REQUIRE(server->listen() == 0);

    auto run = run_tcp_probe(loop, "::1", server->sock().port, handles);

    CHECK(run.sent == 6);
    CHECK(run.received >= run.sent - 1);
    CHECK(run.failed == 0);
    CHECK(run.timed_out == 0);
    CHECK(run.left_open == 0);
    CHECK(run.loop_close == 0);
}

TEST_CASE("NetProbe TCP probe closes every attempt that is refused", "[netprobe][tcp]")
{
    auto loop = uvw::loop::create();
    // a port nothing listens on: bind one to learn a free port, then release it
    uint32_t port;
    {
        auto free_port = loop->resource<uvw::tcp_handle>();
        REQUIRE(free_port->bind("127.0.0.1", 0) == 0);
        port = free_port->sock().port;
        free_port->close();
        loop->run();
    }
    std::vector<std::shared_ptr<uvw::tcp_handle>> handles;

    auto run = run_tcp_probe(loop, "127.0.0.1", port, handles);

    CHECK(run.sent == 6);
    CHECK(run.received == 0);
    CHECK(run.failed >= run.sent - 1);
    CHECK(run.timed_out == 0);
    CHECK(run.left_open == 0);
    CHECK(run.loop_close == 0);
}

TEST_CASE("NetProbe TCP probe reports a connect that fails at once", "[netprobe][tcp]")
{
    // a TCP connect to a multicast address fails inside connect() itself, so uvw returns the error rather than emitting it
    auto loop = uvw::loop::create();
    std::vector<std::shared_ptr<uvw::tcp_handle>> handles;

    auto run = run_tcp_probe(loop, "224.0.0.1", 9, handles);

    CHECK(run.sent == 6);
    CHECK(run.received == 0);
    CHECK(run.failed == run.sent);
    CHECK(run.timed_out == 0);
    CHECK(run.left_open == 0);
    CHECK(run.loop_close == 0);
}

TEST_CASE("NetProbe TCP probe counts an attempt still connecting at the next one as timed out", "[netprobe][tcp]")
{
    auto loop = uvw::loop::create();
    auto server = never_accepting_server(loop);
    std::vector<std::shared_ptr<uvw::tcp_handle>> handles{server};

    auto run = run_tcp_probe(loop, "127.0.0.1", server->sock().port, handles);

    CHECK(run.sent == 6);
    CHECK(run.timed_out >= 1);
    CHECK(run.received + run.timed_out >= run.sent - 1);
    CHECK(run.failed == 0);
    CHECK(run.left_open == 0);
    CHECK(run.loop_close == 0);
}

TEST_CASE("NetProbe TCP probe counts an attempt as timed out only once it has run for the timeout", "[netprobe][tcp]")
{
    // the fourth tick's attempt starts 30 ms late, behind a blocked loop, and the fifth tick comes 20 ms after it:
    // by then the server's backlog is full, so the attempt is still connecting but has not timed out
    auto loop = uvw::loop::create();
    auto server = never_accepting_server(loop);
    std::vector<std::shared_ptr<uvw::tcp_handle>> handles{server};

    auto run = run_tcp_probe(loop, "127.0.0.1", server->sock().port, handles, 4);

    CHECK(run.sent == 6);
    CHECK(run.timed_out >= 1);
    CHECK(run.youngest_timeout_ms >= 40);
    // every attempt is accounted for, and the fifth comes once the fourth has run its 40 ms, not a whole tick later
    CHECK(run.received + run.timed_out >= run.sent - 1);
    CHECK(run.sent_by_sixth_tick >= 5);
    CHECK(run.failed == 0);
    CHECK(run.left_open == 0);
    CHECK(run.loop_close == 0);
}

TEST_CASE("NetProbe handler transaction TTL is the input's timeout_msec", "[netprobe][config]")
{
    // a policy load creates the handler's event proxy before it starts the input
    NetProbeInputStream stream{"net-probe-ttl"};
    stream.config_set("test_type", "tcp");
    stream.config_set<uint64_t>("timeout_msec", 500);

    auto *proxy = stream.add_event_proxy(visor::Configurable());

    REQUIRE(proxy->config_exists("xact_ttl_ms"));
    CHECK(proxy->config_get<uint64_t>("xact_ttl_ms") == 500);
}

TEST_CASE("NetProbe input serves each filter with one proxy, whatever its timeout_msec", "[netprobe][config]")
{
    // policies sharing the input with the same filter share its proxy, as on every other input
    NetProbeInputStream stream{"net-probe-shared"};
    stream.config_set("test_type", "tcp");
    stream.config_set<uint64_t>("timeout_msec", 500);
    visor::Config filter;
    filter.config_set<std::string>("only", "core");

    auto *unfiltered = stream.add_event_proxy(visor::Configurable());
    auto *filtered = stream.add_event_proxy(filter);

    CHECK(stream.has_event_proxy(visor::Configurable()));
    CHECK(stream.has_event_proxy(filter));
    CHECK(stream.add_event_proxy(visor::Configurable()) == unfiltered);
    CHECK(stream.add_event_proxy(filter) == filtered);
    CHECK(unfiltered != filtered);
    CHECK(filtered->config_get<uint64_t>("xact_ttl_ms") == 500);
}

TEST_CASE("NetProbe Boundaries", "[netprobe]")
{
    NetProbeInputStream stream{"net-probe-test"};
    stream.config_set("test_type", "ping");
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", "localhost");
    targets->config_set<std::shared_ptr<visor::Configurable>>("my_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    SECTION("timeout greater than interval")
    {
        stream.config_set<uint64_t>("interval_msec", 2000);
        stream.config_set<uint64_t>("timeout_msec", 5000);
        CHECK_THROWS_WITH(stream.start(), "timeout_msec [5000] cannot be greater than interval_msec [2000]");
    }

    SECTION("no timeout, for every test type")
    {
        // with 0, every ping, tcp or dns request would count as a timeout, however fast its reply, and an http or doh
        // request to a server that accepts the connection and never answers would stay open and never be reported
        for (const std::string type : {"ping", "tcp", "http", "doh", "dns"}) {
            stream.config_set("test_type", type);
            stream.config_set<uint64_t>("timeout_msec", 0);
            CHECK_THROWS_WITH(stream.start(), "timeout_msec needs to be greater than 0 for test_type " + type);
        }
    }

    SECTION("a timeout of 1 passes the timeout check, for every test type")
    {
        // each body fails on the next check instead
        stream.config_set<uint64_t>("packets_per_test", 0);
        stream.config_set<uint64_t>("timeout_msec", 1);
        for (const std::string type : {"ping", "tcp", "http", "doh", "dns"}) {
            stream.config_set("test_type", type);
            CHECK_THROWS_WITH(stream.start(), "packets_per_test needs to be greater than 0");
        }
    }

    SECTION("huge payload size")
    {
        stream.config_set<uint64_t>("packet_payload_size", 50000000000);
        CHECK_THROWS_WITH(stream.start(), "packet_payload_size was set to 50000000000 but max supported size is 65500");
    }

    SECTION("num packets times packets interval greater than interval")
    {
        stream.config_set<uint64_t>("interval_msec", 2000);
        stream.config_set<uint64_t>("packets_interval_msec", 100);
        stream.config_set<uint64_t>("packets_per_test", 25);
        CHECK_THROWS_WITH(stream.start(), "packets_per_test [25] times packets_interval_msec [100] cannot be greater than packets_interval_msec [2000]");
    }
}

TEST_CASE("Test Configs fail", "[netprobe][config]")
{
    NetProbeInputStream stream{"net-probe-test"};
    stream.config_set("test_type", "ping");

    CHECK_THROWS_WITH(stream.start(), "no targets specified");
}

TEST_CASE("Netprobe invalid config", "[netprobe][config]")
{
    NetProbeInputStream stream{"net-probe-test"};
    stream.config_set("invalid_config", true);

    CHECK_THROWS_WITH(stream.start(), "invalid_config is an invalid/unsupported config or filter. The valid configs/filters are: test_type, interval_msec, timeout_msec, packets_per_test, packets_interval_msec, packet_payload_size, targets, http_method, qname, qtype, expected_status, failure_status, expected_body, expected_body_regex, body, body_check_max_bytes, proxy, tls, json_path, json_equals, not_contains, body_not_matches_regex, min_response_size_bytes, max_response_size_bytes, fail_if_header_matches, fail_if_header_not_matches, max_last_modified_diff_secs, valid_http_versions");
}

TEST_CASE("NetProbe ip_version config", "[netprobe][config][ipv6]")
{
    auto make = [](const std::string &tgt, std::optional<uint64_t> ipv) {
        auto targets = std::make_shared<visor::Configurable>();
        auto target = std::make_shared<visor::Configurable>();
        target->config_set("target", tgt);
        if (ipv) target->config_set<uint64_t>("ip_version", *ipv);
        targets->config_set<std::shared_ptr<visor::Configurable>>("my_target", target);
        return targets;
    };
    auto stream_with = [&](const std::shared_ptr<visor::Configurable> &targets) {
        auto s = std::make_unique<NetProbeInputStream>("net-probe-test");
        s->config_set("test_type", "ping");
        s->config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
        return s;
    };

    SECTION("invalid ip_version value") {
        auto s = stream_with(make("localhost", 5));
        CHECK_THROWS_WITH(s->start(), "ip_version must be 4 or 6");
    }
    SECTION("literal IPv4 with ip_version 6 conflicts") {
        auto s = stream_with(make("1.2.3.4", 6));
        CHECK_THROWS_WITH(s->start(), "target 1.2.3.4 is IPv4 but ip_version is set to 6");
    }
    SECTION("literal IPv6 with ip_version 4 conflicts") {
        auto s = stream_with(make("2001:db8::1", 4));
        CHECK_THROWS_WITH(s->start(), "target 2001:db8::1 is IPv6 but ip_version is set to 4");
    }
    SECTION("top-level valid-keys string unchanged") {
        NetProbeInputStream s{"net-probe-test"};
        s.config_set("invalid_config", true);
        CHECK_THROWS_WITH(s.start(), "invalid_config is an invalid/unsupported config or filter. The valid configs/filters are: test_type, interval_msec, timeout_msec, packets_per_test, packets_interval_msec, packet_payload_size, targets, http_method, qname, qtype, expected_status, failure_status, expected_body, expected_body_regex, body, body_check_max_bytes, proxy, tls, json_path, json_equals, not_contains, body_not_matches_regex, min_response_size_bytes, max_response_size_bytes, fail_if_header_matches, fail_if_header_not_matches, max_last_modified_diff_secs, valid_http_versions");
    }
}

TEST_CASE("NetProbe ip_version config: literal IPv6 target is auto-detected and routed to a probe", "[netprobe][config][ipv6]")
{
    // Design-spec test #3. A ping stream cannot start unprivileged (the shared receiver opens raw
    // sockets), so exercise the literal-target parse/route path — shared by ping and tcp — through
    // the tcp test type: "::1" must be accepted as an IPv6 literal without any ip_version hint,
    // survive start(), and be counted as one target.
    NetProbeInputStream stream{"net-probe-test-v6-literal"};
    stream.config_set("test_type", "tcp");
    stream.config_set<uint64_t>("interval_msec", 60000);
    stream.config_set<uint64_t>("timeout_msec", 100);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", "::1");
    target->config_set<uint64_t>("port", 9);
    targets->config_set<std::shared_ptr<visor::Configurable>>("v6_literal", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    CHECK_NOTHROW(stream.start());
    nlohmann::json j;
    stream.info_json(j);
    CHECK(j[stream.schema_key()]["current_targets_total"] == 1);
    CHECK(j["module"]["config"]["targets"]["v6_literal"]["target"] == "::1");
    CHECK_NOTHROW(stream.stop());
}

TEST_CASE("NetProbe ip_version config: DNS target with ip_version 6 round-trips through start and info_json", "[netprobe][config][ipv6]")
{
    // Design-spec test #4: a DNS (non-literal) target may carry ip_version: 6. It must parse,
    // reach start() as a DNS-entry probe, and echo the per-target ip_version back via info_json.
    // Same tcp-instead-of-ping justification as the literal-IPv6 case above.
    NetProbeInputStream stream{"net-probe-test-v6-dns"};
    stream.config_set("test_type", "tcp");
    stream.config_set<uint64_t>("interval_msec", 60000);
    stream.config_set<uint64_t>("timeout_msec", 100);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", "localhost");
    target->config_set<uint64_t>("port", 9);
    target->config_set<uint64_t>("ip_version", 6);
    targets->config_set<std::shared_ptr<visor::Configurable>>("v6_dns", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    CHECK_NOTHROW(stream.start());
    nlohmann::json j;
    stream.info_json(j);
    CHECK(j[stream.schema_key()]["current_targets_total"] == 1);
    CHECK(j["module"]["config"]["targets"]["v6_dns"]["ip_version"] == 6);
    CHECK_NOTHROW(stream.stop());
}

TEST_CASE("NetProbe http_method config validates", "[netprobe][config][http]")
{
    // Validates that the http_method key is accepted by validate_configs (no throw before
    // targets-missing is hit). This exercises the _config_defs registration path without
    // requiring network access or curl.
    NetProbeInputStream stream{"net-probe-test"};
    stream.config_set("test_type", "http");
    stream.config_set("http_method", std::string("GET"));
    // No targets → throws "no targets specified", NOT a config-validation error.
    // That means http_method was accepted as a valid key.
    CHECK_THROWS_WITH(stream.start(), "no targets specified");
}

TEST_CASE("NetProbe DoH config: qname required", "[netprobe][config][doh]")
{
    // test_type=doh without qname must throw the 'qname' is required error.
    NetProbeInputStream stream{"net-probe-test-doh-noqname"};
    stream.config_set("test_type", "doh");
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", "https://1.1.1.1/dns-query");
    targets->config_set<std::shared_ptr<visor::Configurable>>("cf_doh", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
    // No qname → must throw.
    CHECK_THROWS_WITH(stream.start(), "netprobe: 'qname' is required when test_type is 'doh'");
}

TEST_CASE("NetProbe DoH config: unsupported http_method rejected", "[netprobe][config][doh]")
{
    // test_type=doh only supports GET/POST; any other method must throw a clear error.
    NetProbeInputStream stream{"net-probe-test-doh-badmethod"};
    stream.config_set("test_type", "doh");
    stream.config_set("qname", std::string("example.com"));
    stream.config_set("http_method", std::string("PUT"));
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", "https://1.1.1.1/dns-query");
    targets->config_set<std::shared_ptr<visor::Configurable>>("cf_doh", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
    CHECK_THROWS_WITH(stream.start(), "unsupported http_method 'PUT' for doh (use GET or POST)");
}

TEST_CASE("NetProbe DoH config: qname accepted", "[netprobe][config][doh]")
{
    // test_type=doh with qname set must pass config validation
    // (throws "no targets specified" only when targets aren't set — here we omit targets
    // to confirm that qname/qtype keys are accepted before the targets check fires).
    NetProbeInputStream stream{"net-probe-test-doh-valid"};
    stream.config_set("test_type", "doh");
    stream.config_set("qname", std::string("example.com"));
    stream.config_set("qtype", std::string("A"));
    // No targets → throws "no targets specified", meaning qname/qtype were accepted as valid keys.
    CHECK_THROWS_WITH(stream.start(), "no targets specified");
}

TEST_CASE("NetProbe DoH config: qtype is normalized to uppercase", "[netprobe][config][doh]")
{
    // A lowercase qtype must be accepted (normalized to uppercase before lookup), matching the
    // rest of the codebase. Verify via the rejection message: an invalid lowercase "zzz" is
    // uppercased to "ZZZ" before the not-found error fires (which happens before any stream start).
    NetProbeInputStream stream{"net-probe-test-doh-qtype-case"};
    stream.config_set("test_type", "doh");
    stream.config_set("qname", std::string("example.com"));
    stream.config_set("qtype", std::string("zzz"));
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", "https://1.1.1.1/dns-query");
    targets->config_set<std::shared_ptr<visor::Configurable>>("cf_doh", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
    CHECK_THROWS_WITH(stream.start(), "netprobe: unknown qtype 'ZZZ'");
}

TEST_CASE("NetProbe DoH config: qname exceeding DNS label limit rejected", "[netprobe][config][doh]")
{
    // A label longer than 63 chars is outside DNS limits and must be rejected at config time
    // (before it reaches DnsLayer::addQuery()).
    NetProbeInputStream stream{"net-probe-test-doh-badqname"};
    stream.config_set("test_type", "doh");
    std::string long_label(64, 'a'); // 64 > 63
    stream.config_set("qname", long_label + ".example.com");
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", "https://1.1.1.1/dns-query");
    targets->config_set<std::shared_ptr<visor::Configurable>>("cf_doh", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
    CHECK_THROWS_WITH(stream.start(), "netprobe: qname '" + long_label + ".example.com' has a DNS label longer than 63 characters");
}

namespace {
// a name of `length` characters, of labels of up to 63
std::string qname_of_length(size_t length)
{
    std::string name;
    while (name.size() < length) {
        if (!name.empty()) {
            name += '.';
        }
        name.append(std::min<size_t>(63, length - name.size()), 'a');
    }
    return name;
}
}

TEST_CASE("NetProbe DoH config: a qname over 250 characters is rejected", "[netprobe][config][doh]")
{
    // pcpp builds the question in a 256-byte buffer, which a longer name overruns
    NetProbeInputStream stream{"net-probe-test-doh-longqname"};
    stream.config_set("test_type", "doh");
    auto name = qname_of_length(251);
    stream.config_set("qname", name);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", "https://1.1.1.1/dns-query");
    targets->config_set<std::shared_ptr<visor::Configurable>>("cf_doh", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
    CHECK_THROWS_MATCHES(stream.start(), visor::ConfigException, Catch::Matchers::Message("netprobe: qname '" + name + "' is longer than 250 characters"));
}

TEST_CASE("NetProbe DoH config: a qname label that starts with '#', or a name of only dots, is rejected", "[netprobe][config][doh]")
{
    using Catch::Matchers::Message;
    auto check = [](const std::string &qname, const std::string &error) {
        INFO(qname);
        NetProbeInputStream stream{"net-probe-test-doh-badqname"};
        stream.config_set("test_type", "doh");
        stream.config_set("qname", qname);
        auto targets = std::make_shared<visor::Configurable>();
        auto target = std::make_shared<visor::Configurable>();
        target->config_set("target", "https://1.1.1.1/dns-query");
        targets->config_set<std::shared_ptr<visor::Configurable>>("cf_doh", target);
        stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
        CHECK_THROWS_MATCHES(stream.start(), visor::ConfigException, Message(error));
    };
    // pcpp would encode "#1" as a compression pointer and drop the rest of the name
    check("#1.example.com", "netprobe: qname '#1.example.com' has a DNS label that starts with '#'");
    check("www.#example.com", "netprobe: qname 'www.#example.com' has a DNS label that starts with '#'");
    // dropping the trailing dot of ".." left the root
    check("..", "netprobe: qname '..' has an empty DNS label");
    check("...", "netprobe: qname '...' has an empty DNS label");
}

TEST_CASE("NetProbe http/doh config: invalid target URL rejected", "[netprobe][config]")
{
    // A target whose URL has a non-http(s) scheme must be rejected at config time with a clear error.
    NetProbeInputStream stream{"net-probe-test-badurl"};
    stream.config_set("test_type", "http");
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", std::string("ftp://example.com/x"));
    targets->config_set<std::shared_ptr<visor::Configurable>>("bad", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
    CHECK_THROWS_WITH(stream.start(), "target 'bad' is not a valid http(s) URL: 'ftp://example.com/x'");
}

TEST_CASE("NetProbe v2 config: expected_status grammar errors bubble the bad entry", "[netprobe][config][http]")
{
    NetProbeInputStream stream{"net-probe-test-status-bad"};
    stream.config_set("test_type", "http");
    stream.config_set<visor::Configurable::StringList>("expected_status", {"2x"});
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", std::string("https://example.com/"));
    targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
    CHECK_THROWS_WITH(stream.start(), Catch::Matchers::ContainsSubstring("invalid status entry '2x'"));
}

TEST_CASE("NetProbe v2 config: proxy with an embedded control character is rejected without leaking the value", "[netprobe][config][http]")
{
    NetProbeInputStream stream{"net-probe-test-proxy-bad"};
    stream.config_set("test_type", "http");
    stream.config_set("proxy", std::string("bad\nvalue"));
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", std::string("https://example.com/"));
    targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
    CHECK_THROWS_WITH(stream.start(), "netprobe: 'proxy' value is invalid");
    // A second, independent check that the raw value never appears in the exception message.
    try {
        stream.start();
        FAIL("expected NetProbeException");
    } catch (const std::exception &e) {
        CHECK_THAT(std::string(e.what()), !Catch::Matchers::ContainsSubstring("bad\nvalue"));
    }
}

TEST_CASE("NetProbe v2 config: unclosed expected_body_regex is rejected without quoting the pattern", "[netprobe][config][http]")
{
    NetProbeInputStream stream{"net-probe-test-regex-bad"};
    stream.config_set("test_type", "http");
    stream.config_set("expected_body_regex", std::string("(unclosed"));
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", std::string("https://example.com/"));
    targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
    CHECK_THROWS_WITH(stream.start(),
        Catch::Matchers::ContainsSubstring("expected_body_regex") && !Catch::Matchers::ContainsSubstring("(unclosed"));
}

TEST_CASE("NetProbe v2 config: body requires a method that carries one", "[netprobe][config][http]")
{
    NetProbeInputStream stream{"net-probe-test-body-get"};
    stream.config_set("test_type", "http");
    stream.config_set("http_method", std::string("GET"));
    stream.config_set("body", std::string("payload"));
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", std::string("https://example.com/"));
    targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
    CHECK_THROWS_WITH(stream.start(), "'body' requires http_method POST, PUT, or PATCH");
}

TEST_CASE("NetProbe v2 config: http-only keys are rejected on a doh stream", "[netprobe][config][doh]")
{
    auto make_doh_stream = [](const std::string &name) {
        auto s = std::make_unique<NetProbeInputStream>(name);
        s->config_set("test_type", "doh");
        s->config_set("qname", std::string("example.com"));
        auto targets = std::make_shared<visor::Configurable>();
        auto target = std::make_shared<visor::Configurable>();
        target->config_set("target", std::string("https://1.1.1.1/dns-query"));
        targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
        s->config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
        return s;
    };

    SECTION("expected_body")
    {
        auto s = make_doh_stream("doh-expected-body");
        s->config_set("expected_body", std::string("x"));
        CHECK_THROWS_WITH(s->start(), "'expected_body' is not supported for test_type 'doh'");
    }
    SECTION("expected_body_regex")
    {
        auto s = make_doh_stream("doh-expected-body-regex");
        s->config_set("expected_body_regex", std::string("x"));
        CHECK_THROWS_WITH(s->start(), "'expected_body_regex' is not supported for test_type 'doh'");
    }
    SECTION("body")
    {
        auto s = make_doh_stream("doh-body");
        s->config_set("body", std::string("x"));
        CHECK_THROWS_WITH(s->start(), "'body' is not supported for test_type 'doh'");
    }
    SECTION("expected_status")
    {
        auto s = make_doh_stream("doh-expected-status");
        s->config_set<visor::Configurable::StringList>("expected_status", {"200"});
        CHECK_THROWS_WITH(s->start(), "'expected_status' is not supported for test_type 'doh'");
    }
    SECTION("failure_status")
    {
        auto s = make_doh_stream("doh-failure-status");
        s->config_set<visor::Configurable::StringList>("failure_status", {"500"});
        CHECK_THROWS_WITH(s->start(), "'failure_status' is not supported for test_type 'doh'");
    }
}

TEST_CASE("NetProbe v2 config: per-target headers are not supported for doh", "[netprobe][config][doh]")
{
    NetProbeInputStream stream{"net-probe-test-doh-headers"};
    stream.config_set("test_type", "doh");
    stream.config_set("qname", std::string("example.com"));
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", std::string("https://1.1.1.1/dns-query"));
    auto headers = std::make_shared<visor::Configurable>();
    headers->config_set("Authorization", std::string("Bearer secret"));
    target->config_set<std::shared_ptr<visor::Configurable>>("headers", headers);
    targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
    CHECK_THROWS_WITH(stream.start(), "per-target 'headers' is not supported for test_type 'doh'");
}

TEST_CASE("NetProbe v2 config: tls.cert_file requires tls.key_file", "[netprobe][config][http]")
{
    NetProbeInputStream stream{"net-probe-test-tls-xor"};
    stream.config_set("test_type", "http");
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", std::string("https://example.com/"));
    targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
    auto tls = std::make_shared<visor::Configurable>();
    tls->config_set("cert_file", std::string("/tmp/does_not_matter.pem"));
    stream.config_set<std::shared_ptr<visor::Configurable>>("tls", tls);
    CHECK_THROWS_WITH(stream.start(), "tls.cert_file and tls.key_file must be set together");
}

TEST_CASE("NetProbe v2 config: tls.ca_file must exist", "[netprobe][config][http]")
{
    NetProbeInputStream stream{"net-probe-test-tls-ca-missing"};
    stream.config_set("test_type", "http");
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", std::string("https://example.com/"));
    targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
    auto tls = std::make_shared<visor::Configurable>();
    tls->config_set("ca_file", std::string("/nonexistent/ca.pem"));
    stream.config_set<std::shared_ptr<visor::Configurable>>("tls", tls);
    CHECK_THROWS_WITH(stream.start(), Catch::Matchers::ContainsSubstring("/nonexistent/ca.pem"));
}

TEST_CASE("NetProbe refuses its config as a ConfigException, and a TLS file this host lacks as a NetProbeException", "[netprobe][config]")
{
    // the admin API answers 422 for a ConfigException a policy's input throws as it starts, and 500 for anything else
    auto make_stream = [](const std::string &type, const std::string &target_value) {
        auto s = std::make_unique<NetProbeInputStream>("net-probe-test-config-refused");
        s->config_set("test_type", type);
        auto targets = std::make_shared<visor::Configurable>();
        auto target = std::make_shared<visor::Configurable>();
        target->config_set("target", target_value);
        targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
        s->config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
        return s;
    };
    using Catch::Matchers::Message;

    SECTION("an unknown test_type")
    {
        auto s = make_stream("nope", "127.0.0.1");
        CHECK_THROWS_MATCHES(s->start(), visor::ConfigException, Message("nope is an invalid/unsupported test type. The valid test types are: dns, doh, http, ping, tcp"));
    }
    SECTION("a timeout of 0")
    {
        auto s = make_stream("ping", "127.0.0.1");
        s->config_set<uint64_t>("timeout_msec", 0);
        CHECK_THROWS_MATCHES(s->start(), visor::ConfigException, Message("timeout_msec needs to be greater than 0 for test_type ping"));
    }
    SECTION("no targets")
    {
        NetProbeInputStream s{"net-probe-test-config-refused"};
        s.config_set("test_type", "ping");
        CHECK_THROWS_MATCHES(s.start(), visor::ConfigException, Message("no targets specified"));
    }
    SECTION("udp, which is not a test type")
    {
        auto s = make_stream("udp", "127.0.0.1");
        CHECK_THROWS_MATCHES(s->start(), visor::ConfigException, Message("udp is an invalid/unsupported test type. The valid test types are: dns, doh, http, ping, tcp"));
    }
    SECTION("a TLS file this host does not have")
    {
        auto s = make_stream("http", "https://example.com/");
        auto tls = std::make_shared<visor::Configurable>();
        tls->config_set("ca_file", std::string("/nonexistent/ca.pem"));
        s->config_set<std::shared_ptr<visor::Configurable>>("tls", tls);
        CHECK_THROWS_MATCHES(s->start(), NetProbeException, Message("netprobe: tls.ca_file '/nonexistent/ca.pem' does not exist"));
    }
}

TEST_CASE("NetProbe v2 config: proxy and tls are not supported for tcp", "[netprobe][config][tcp]")
{
    auto make_tcp_stream = [](const std::string &name) {
        auto s = std::make_unique<NetProbeInputStream>(name);
        s->config_set("test_type", "tcp");
        auto targets = std::make_shared<visor::Configurable>();
        auto target = std::make_shared<visor::Configurable>();
        target->config_set("target", std::string("example.com"));
        target->config_set<uint64_t>("port", 80);
        targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
        s->config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
        return s;
    };

    SECTION("proxy")
    {
        auto s = make_tcp_stream("tcp-proxy");
        s->config_set("proxy", std::string("http://x"));
        CHECK_THROWS_WITH(s->start(), "'proxy' is only supported for test_type 'http' or 'doh'");
    }
    SECTION("tls")
    {
        auto s = make_tcp_stream("tcp-tls");
        auto tls = std::make_shared<visor::Configurable>();
        tls->config_set("verify", false);
        s->config_set<std::shared_ptr<visor::Configurable>>("tls", tls);
        CHECK_THROWS_WITH(s->start(), "'tls' is only supported for test_type 'http' or 'doh'");
    }
}

// ---------------------------------------------------------------------------
// v3: stream-level response-assertion config — parse + validate.
// ---------------------------------------------------------------------------

namespace {
// Shared helper: an http-typed stream with a single valid target, ready for v3 config keys to be
// layered on top before start() is called.
std::unique_ptr<NetProbeInputStream> make_v3_http_stream(const std::string &name)
{
    auto s = std::make_unique<NetProbeInputStream>(name);
    s->config_set("test_type", "http");
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", std::string("https://example.com/"));
    targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
    s->config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
    return s;
}
}

TEST_CASE("NetProbe v3 config: json_path must be a valid JSON Pointer", "[netprobe][config][http]")
{
    auto s = make_v3_http_stream("v3-json-path-bad");
    s->config_set("json_path", std::string("data/status")); // missing leading '/'
    CHECK_THROWS_WITH(s->start(), Catch::Matchers::ContainsSubstring("json_path is not a valid JSON Pointer"));
}

TEST_CASE("NetProbe v3 config: json_equals requires json_path", "[netprobe][config][http]")
{
    auto s = make_v3_http_stream("v3-json-equals-no-path");
    s->config_set("json_equals", std::string("ok"));
    CHECK_THROWS_WITH(s->start(), "netprobe: 'json_equals' requires 'json_path'");
}

TEST_CASE("NetProbe v3 config: unclosed body_not_matches_regex is rejected without quoting the pattern", "[netprobe][config][http]")
{
    auto s = make_v3_http_stream("v3-body-not-matches-bad");
    s->config_set("body_not_matches_regex", std::string("(unclosed"));
    CHECK_THROWS_WITH(s->start(),
        Catch::Matchers::ContainsSubstring("body_not_matches_regex") && !Catch::Matchers::ContainsSubstring("(unclosed"));
}

TEST_CASE("NetProbe v3 config: fail_if_header_matches with an invalid regex names the header, not the pattern", "[netprobe][config][http]")
{
    auto s = make_v3_http_stream("v3-header-matcher-bad");
    auto matchers = std::make_shared<visor::Configurable>();
    matchers->config_set("X-Debug", std::string("(bad"));
    s->config_set<std::shared_ptr<visor::Configurable>>("fail_if_header_matches", matchers);
    CHECK_THROWS_WITH(s->start(),
        Catch::Matchers::ContainsSubstring("value_regex") && Catch::Matchers::ContainsSubstring("X-Debug") && !Catch::Matchers::ContainsSubstring("(bad"));
}

TEST_CASE("NetProbe v3 config: min_response_size_bytes must not exceed max_response_size_bytes", "[netprobe][config][http]")
{
    auto s = make_v3_http_stream("v3-size-bounds-bad");
    s->config_set<uint64_t>("min_response_size_bytes", 100);
    s->config_set<uint64_t>("max_response_size_bytes", 10);
    CHECK_THROWS_WITH(s->start(), "netprobe: min_response_size_bytes must not exceed max_response_size_bytes");
}

TEST_CASE("NetProbe v3 config: valid_http_versions rejects an unsupported entry", "[netprobe][config][http]")
{
    auto s = make_v3_http_stream("v3-http-version-bad");
    s->config_set<visor::Configurable::StringList>("valid_http_versions", {"9"});
    CHECK_THROWS_WITH(s->start(), "netprobe: invalid valid_http_versions entry '9' (use 1.0, 1.1, 2, or 3)");
}

TEST_CASE("NetProbe v3 config: json_path is not supported for test_type 'doh'", "[netprobe][config][doh]")
{
    auto s = std::make_unique<NetProbeInputStream>("v3-doh-json-path");
    s->config_set("test_type", "doh");
    s->config_set("qname", std::string("example.com"));
    s->config_set("json_path", std::string("/status"));
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", std::string("https://1.1.1.1/dns-query"));
    targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
    s->config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
    CHECK_THROWS_WITH(s->start(), "'json_path' is not supported for test_type 'doh'");
}

TEST_CASE("NetProbe v3 config: json_path/not_contains/size/version all parse successfully together", "[netprobe][config][http]")
{
    // Positive case: every v3 key is accepted and parses/validates without throwing. start()
    // only builds the io loop and schedules probe timers — it does not perform any network I/O
    // synchronously — so calling stop() immediately after, with no sleep, exercises the
    // config-parse path only and never actually contacts the (non-existent) https://example.com/
    // target.
    auto s = make_v3_http_stream("v3-all-keys-ok");
    s->config_set("json_path", std::string("/status"));
    s->config_set("json_equals", std::string("ok"));
    s->config_set("not_contains", std::string("error"));
    s->config_set("body_not_matches_regex", std::string("fail-[0-9]+"));
    s->config_set<uint64_t>("min_response_size_bytes", 10);
    s->config_set<uint64_t>("max_response_size_bytes", 1000);
    s->config_set<uint64_t>("max_last_modified_diff_secs", 3600);
    s->config_set<visor::Configurable::StringList>("valid_http_versions", {"1.1", "2"});
    auto fm = std::make_shared<visor::Configurable>();
    fm->config_set("X-Error", std::string("^true$"));
    s->config_set<std::shared_ptr<visor::Configurable>>("fail_if_header_matches", fm);
    auto fnm = std::make_shared<visor::Configurable>();
    fnm->config_set("X-Ok", std::string("^true$"));
    s->config_set<std::shared_ptr<visor::Configurable>>("fail_if_header_not_matches", fnm);

    CHECK_NOTHROW(s->start());
    s->stop();
}

TEST_CASE("NetProbe v3 scrub helper: redacts not_contains/json_equals/body_not_matches_regex/header-matcher secrets", "[netprobe][http][config]")
{
    // Mirrors the v2 scrub-helper test: feed a tap-shaped config JSON and prove every v3
    // secret-bearing value is masked (never quoted/echoed) while non-secret keys survive.
    json cfg;
    cfg["not_contains"] = "v3-not-contains-sekrit";
    cfg["json_equals"] = "v3-json-equals-sekrit";
    cfg["body_not_matches_regex"] = "v3-regex-sekrit";
    cfg["json_path"] = "/status"; // not a secret; survives untouched
    cfg["fail_if_header_matches"]["X-Debug"] = "v3-header-matcher-sekrit";
    cfg["fail_if_header_not_matches"]["X-Ok"] = "v3-header-not-matcher-sekrit";

    visor::input::netprobe::scrub_netprobe_config_json(cfg);

    auto dumped = cfg.dump();
    CHECK(dumped.find("v3-not-contains-sekrit") == std::string::npos);
    CHECK(dumped.find("v3-json-equals-sekrit") == std::string::npos);
    CHECK(dumped.find("v3-regex-sekrit") == std::string::npos);
    CHECK(dumped.find("v3-header-matcher-sekrit") == std::string::npos);
    CHECK(dumped.find("v3-header-not-matcher-sekrit") == std::string::npos);
    // Names and non-secret values survive.
    CHECK(dumped.find("X-Debug") != std::string::npos);
    CHECK(dumped.find("X-Ok") != std::string::npos);
    CHECK(cfg["json_path"] == "/status");
    CHECK(cfg["not_contains"] == "<redacted>");
    CHECK(cfg["json_equals"] == "<redacted>");
    CHECK(cfg["body_not_matches_regex"] == "<redacted>");
    CHECK(cfg["fail_if_header_matches"]["X-Debug"] == "<redacted>");
    CHECK(cfg["fail_if_header_not_matches"]["X-Ok"] == "<redacted>");
}

TEST_CASE("NetProbe v3 scrub helper: a malformed (non-object) header-matcher value is fully redacted", "[netprobe][http][config]")
{
    // The header matchers are normally maps (header-name: value_regex). If a config arrives with
    // the key set to a scalar or list instead, the value can still carry a secret — redact the
    // whole key rather than echo the raw value.
    json cfg;
    cfg["fail_if_header_matches"] = "v3-scalar-matcher-sekrit";                     // malformed: scalar
    cfg["fail_if_header_not_matches"] = json::array({"v3-list-matcher-sekrit"});    // malformed: list

    visor::input::netprobe::scrub_netprobe_config_json(cfg);

    auto dumped = cfg.dump();
    CHECK(dumped.find("v3-scalar-matcher-sekrit") == std::string::npos);
    CHECK(dumped.find("v3-list-matcher-sekrit") == std::string::npos);
    CHECK(cfg["fail_if_header_matches"] == "<redacted>");
    CHECK(cfg["fail_if_header_not_matches"] == "<redacted>");
}

// ---------------------------------------------------------------------------
// v3: per-target ip_version/resolve — parse + validate (threaded into probe ctors,
// evaluated by libcurl itself; not asserted here).
// ---------------------------------------------------------------------------

TEST_CASE("NetProbe v3 config: per-target resolve entry must be host:port:address", "[netprobe][config][http]")
{
    NetProbeInputStream stream{"net-probe-test-resolve-bad"};
    stream.config_set("test_type", "http");
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", std::string("https://example.com/"));
    target->config_set<visor::Configurable::StringList>("resolve", {"bad-no-colons"});
    targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
    CHECK_THROWS_WITH(stream.start(), "netprobe: target 't' has an invalid resolve entry 'bad-no-colons' (expected host:port:address)");
}

TEST_CASE("NetProbe v3 config: per-target ip_version must be 4 or 6", "[netprobe][config][http]")
{
    NetProbeInputStream stream{"net-probe-test-ipver-bad"};
    stream.config_set("test_type", "http");
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", std::string("https://example.com/"));
    target->config_set<uint64_t>("ip_version", 5);
    targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
    CHECK_THROWS_WITH(stream.start(), "ip_version must be 4 or 6");
}

TEST_CASE("NetProbe v3 config: per-target ip_version + resolve happy path reaches start", "[netprobe][config][http]")
{
    NetProbeInputStream stream{"net-probe-test-ipver-resolve-ok"};
    stream.config_set("test_type", "http");
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", std::string("https://example.com/"));
    target->config_set<uint64_t>("ip_version", 4);
    target->config_set<visor::Configurable::StringList>("resolve", {"example.com:443:127.0.0.1"});
    targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    CHECK_NOTHROW(stream.start());
    stream.stop();
}

TEST_CASE("NetProbe v3 config: per-target resolve accepts an (unbracketed) IPv6 address", "[netprobe][config][http]")
{
    // The address field may itself contain colons (IPv6). Validation keys off the first two colons
    // (host, port) and must accept the IPv6 remainder; bracketing for curl happens in the transport.
    NetProbeInputStream stream{"net-probe-test-resolve-v6"};
    stream.config_set("test_type", "http");
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", std::string("https://example.com/"));
    target->config_set<visor::Configurable::StringList>("resolve", {"example.com:443:2001:db8::1"});
    targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    CHECK_NOTHROW(stream.start());
    stream.stop();
}

TEST_CASE("NetProbe v3 config: per-target ip_version + resolve also parse for doh targets", "[netprobe][config][doh]")
{
    NetProbeInputStream stream{"net-probe-test-doh-ipver-resolve-ok"};
    stream.config_set("test_type", "doh");
    stream.config_set("qname", std::string("example.com"));
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", std::string("https://1.1.1.1/dns-query"));
    target->config_set<uint64_t>("ip_version", 6);
    target->config_set<visor::Configurable::StringList>("resolve", {"1.1.1.1:443:127.0.0.1"});
    targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    CHECK_NOTHROW(stream.start());
    stream.stop();
}

TEST_CASE("A netprobe target with attributes starts like one without", "[netprobe][attributes]")
{
    // A policy keeps its targets' attributes out of the input's config, but targets declared in a tap's config reach
    // the input as written, attributes included: the input must neither refuse them nor probe differently.
    auto start = [](const std::string &name, const std::string &gw1_attributes) {
        NetProbeInputStream stream{name};
        stream.config_set_yaml(YAML::Load(R"(
test_type: tcp
interval_msec: 60000
timeout_msec: 100
targets:
  gw1:
    target: 127.0.0.1
    port: 9
)" + gw1_attributes + R"(
  gw2:
    target: localhost
    port: 9
)"));
        CHECK_NOTHROW(stream.start());
        json j;
        stream.info_json(j);
        stream.stop();
        std::vector<std::string> targets;
        for (const auto &target : j["module"]["config"]["targets"].items()) {
            targets.push_back(target.key());
        }
        return std::make_pair(j[stream.schema_key()]["current_targets_total"], targets);
    };

    auto with = start("net-probe-test-target-attributes", R"(    attributes:
      netbox.site.name: dc-east
      netbox_id: netbox-device-1
      zero: "007"
      flag: True
)");
    auto without = start("net-probe-test-no-target-attributes", "");
    CHECK(with.first == 2);
    CHECK(with == without);
}

TEST_CASE("ICMPv6 reply carrier survives the fan-out Packet deep-copy", "[netprobe][ipv6]")
{
    // Wire bytes of an ICMPv6 echo REPLY: type=129, code=0, checksum=0, id=0xBEEF, seq=0x0102 (network order).
    const uint8_t reply[8] = {129, 0, 0, 0, 0xBE, 0xEF, 0x01, 0x02};

    auto carrier = build_icmpv6_reply_carrier(reply, sizeof(reply));
    REQUIRE(carrier.has_value());

    // The receiver enqueues a COPY of this Packet; the handler later does getLayerOfType<ICMPv6EchoLayer>()
    // on the copy. That deep-copy is exactly where the ICMPv6 layer used to be lost (every reply dropped).
    pcpp::Packet copy(*carrier);
    auto *echo = copy.getLayerOfType<pcpp::ICMPv6EchoLayer>();
    REQUIRE(echo != nullptr);
    CHECK(echo->getMessageType() == pcpp::ICMPv6MessageType::ICMPv6_ECHO_REPLY);
    CHECK(echo->getIdentifier() == 0xBEEF);
    CHECK(echo->getSequenceNr() == 0x0102);

    // An echo REQUEST (type 128) is not a reply and must not be enqueued.
    const uint8_t request[8] = {128, 0, 0, 0, 0xBE, 0xEF, 0x01, 0x02};
    CHECK_FALSE(build_icmpv6_reply_carrier(request, sizeof(request)).has_value());

    // A buffer shorter than the 8-byte echo header is rejected (getEchoDataLen would underflow).
    const uint8_t too_short[4] = {129, 0, 0, 0};
    CHECK_FALSE(build_icmpv6_reply_carrier(too_short, sizeof(too_short)).has_value());
}

// ---------------------------------------------------------------------------
// End-to-end HTTP probe tests: real NetProbeInputStream + NetProbeStreamHandler
// against an in-process httplib server bound to an ephemeral port.
// ---------------------------------------------------------------------------

// RAII guard: ensures httplib server is stopped and thread joined even if a
// Catch2 REQUIRE macro throws an exception that unwinds the test frame.
struct ServerGuard {
    httplib::Server &svr;
    std::thread &t;
    ~ServerGuard()
    {
        svr.stop();
        if (t.joinable()) t.join();
    }
};

TEST_CASE("NetProbe HTTP e2e: success path records attempt, success, and 200 in top_status_codes", "[netprobe][http][e2e]")
{
    // Start an in-process httplib server on an ephemeral port.
    httplib::Server svr;
    svr.Get("/ok", [](const httplib::Request &, httplib::Response &res) {
        res.set_content("ok", "text/plain");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/ok";

    // Configure stream: interval=500ms, timeout=400ms (timeout must not exceed interval).
    // A 500ms interval gives ≥1 tick in the 1s sleep window.
    NetProbeInputStream stream{"netprobe-http-e2e"};
    stream.config_set("test_type", "http");
    stream.config_set<uint64_t>("interval_msec", 500);
    stream.config_set<uint64_t>("timeout_msec", 400);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("ok_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    // Wire up the handler (mirrors the ping/tcp test pattern).
    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-http-e2e", proxy, &c};

    handler.start();
    stream.start();
    // Sleep generously: 1.5s covers 2+ interval ticks + request round-trip.
    std::this_thread::sleep_for(1500ms);
    stream.stop();
    handler.stop();

    json j;
    handler.metrics()->bucket(0)->to_json(j);

    REQUIRE(j.contains("targets"));
    REQUIRE(j["targets"].contains("ok_target"));
    auto &tgt = j["targets"]["ok_target"];

    CHECK(tgt["attempts"].get<int>() >= 1);
    CHECK(tgt["successes"].get<int>() >= 1);

    // top_status_codes must have a "200" entry.
    REQUIRE(tgt.contains("top_status_codes"));
    bool found_200 = false;
    for (const auto &entry : tgt["top_status_codes"]) {
        if (entry.contains("name") && entry["name"] == "200") {
            found_200 = true;
        }
    }
    CHECK(found_200);
}

TEST_CASE("NetProbe v2 scrub helper: redacts a raw tap-style config echo", "[netprobe][http][config]")
{
    // Tap::info_json echoes the tap's raw config (exposed via GET /api/v1/taps and
    // Policy::info_json) and calls the input plugin's redact hook, which uses this helper.
    // Feed it a tap-shaped config JSON and prove every secret-bearing value is masked.
    json cfg;
    cfg["proxy"] = "http://user:pass@myproxy:3128";
    cfg["body"] = "{\"token\":\"tap-body-sekrit\"}";
    cfg["expected_body"] = "tap-expected-sekrit";
    cfg["expected_body_regex"] = "tap-regex-sekrit";
    cfg["interval_msec"] = 200; // non-secret keys must survive untouched
    cfg["targets"]["api"]["target"] = "https://api.example.com/health";
    cfg["targets"]["api"]["headers"]["Authorization"] = "Bearer tap-header-sekrit";
    cfg["targets"]["api"]["headers"]["X-Num"] = 12345;

    visor::input::netprobe::scrub_netprobe_config_json(cfg);

    auto dumped = cfg.dump();
    CHECK(dumped.find("tap-header-sekrit") == std::string::npos);
    CHECK(dumped.find("tap-body-sekrit") == std::string::npos);
    CHECK(dumped.find("tap-expected-sekrit") == std::string::npos);
    CHECK(dumped.find("tap-regex-sekrit") == std::string::npos);
    CHECK(dumped.find("user:pass") == std::string::npos);
    CHECK(dumped.find("12345") == std::string::npos);
    // Names and non-secret values survive.
    CHECK(dumped.find("Authorization") != std::string::npos);
    CHECK(dumped.find("X-Num") != std::string::npos);
    CHECK(cfg["interval_msec"] == 200);
    CHECK(cfg["targets"]["api"]["target"] == "https://api.example.com/health");
    CHECK(cfg["proxy"] == "<redacted>");
    CHECK(cfg["targets"]["api"]["headers"]["Authorization"] == "<redacted>");
}

TEST_CASE("NetProbe v2 info_json: proxy/body/expected_body(_regex)/header values are scrubbed", "[netprobe][http][config]")
{
    // common_info_json() echoes the raw module config verbatim; without scrubbing this would leak
    // the Authorization header, the numeric header, the proxy URL, and both body-check patterns.
    httplib::Server svr;
    svr.Post("/submit", [](const httplib::Request &, httplib::Response &res) {
        res.set_content("ok", "text/plain");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/submit";

    NetProbeInputStream stream{"netprobe-http-redact"};
    stream.config_set("test_type", "http");
    stream.config_set("http_method", std::string("POST"));
    stream.config_set<uint64_t>("interval_msec", 500);
    stream.config_set<uint64_t>("timeout_msec", 400);
    stream.config_set("body", std::string("super-secret-payload"));
    stream.config_set("expected_body", std::string("super-secret-expected"));
    stream.config_set("expected_body_regex", std::string("^ok-[0-9]+$"));
    stream.config_set("proxy", std::string("http://proxy.invalid.example:3128"));

    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    auto headers = std::make_shared<visor::Configurable>();
    headers->config_set("Authorization", std::string("Bearer super-secret-token"));
    headers->config_set<uint64_t>("X-Request-Id", 424242);
    target->config_set<std::shared_ptr<visor::Configurable>>("headers", headers);
    targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    stream.start();
    std::this_thread::sleep_for(50ms);
    stream.stop();

    nlohmann::json j;
    stream.info_json(j);
    auto &cfg = j["module"]["config"];

    CHECK(cfg["proxy"] == "<redacted>");
    CHECK(cfg["body"] == "<redacted>");
    CHECK(cfg["expected_body"] == "<redacted>");
    CHECK(cfg["expected_body_regex"] == "<redacted>");
    REQUIRE(cfg["targets"]["t"].contains("headers"));
    CHECK(cfg["targets"]["t"]["headers"]["Authorization"] == "<redacted>");
    CHECK(cfg["targets"]["t"]["headers"]["X-Request-Id"] == "<redacted>");
    REQUIRE(cfg["targets"]["t"].contains("header_names"));
    auto names = cfg["targets"]["t"]["header_names"].get<std::vector<std::string>>();
    CHECK(std::find(names.begin(), names.end(), "Authorization") != names.end());
    CHECK(std::find(names.begin(), names.end(), "X-Request-Id") != names.end());

    // Belt-and-suspenders: none of the secret literals may survive anywhere in the serialized JSON.
    std::string dump = j.dump();
    CHECK(dump.find("super-secret-token") == std::string::npos);
    CHECK(dump.find("super-secret-payload") == std::string::npos);
    CHECK(dump.find("super-secret-expected") == std::string::npos);
    CHECK(dump.find("proxy.invalid.example") == std::string::npos);
    CHECK(dump.find("424242") == std::string::npos);
    CHECK(dump.find("^ok-[0-9]+$") == std::string::npos);
    CHECK(dump.find("<redacted>") != std::string::npos);
}

TEST_CASE("NetProbe HTTP e2e: stop while request in flight does not crash or hang", "[netprobe][http][e2e]")
{
    // The slow handler sleeps 500ms — longer than our start/stop window.
    // This test verifies that stop() returns cleanly even with a curl request in flight,
    // exercising the loop-quiescent teardown of curl poll handles (_http_client->close()).
    // interval=300ms, timeout=250ms (timeout must not exceed interval); the /slow handler sleeps 500ms
    // so the request will still be in flight when we call stop() after 200ms.
    httplib::Server svr;
    svr.Get("/slow", [](const httplib::Request &, httplib::Response &res) {
        std::this_thread::sleep_for(500ms);
        res.set_content("late", "text/plain");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/slow";

    NetProbeInputStream stream{"netprobe-http-e2e-inflight"};
    stream.config_set("test_type", "http");
    // interval=300ms, timeout=250ms; timeout must not exceed interval.
    stream.config_set<uint64_t>("interval_msec", 300);
    stream.config_set<uint64_t>("timeout_msec", 250);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("slow_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-http-e2e-inflight", proxy, &c};

    handler.start();
    stream.start();
    // Sleep just long enough for the first request to be in flight (interval fired, curl running).
    std::this_thread::sleep_for(350ms);
    // stop() must return without hanging or crashing even though the curl request is still in flight.
    CHECK_NOTHROW(stream.stop());
    CHECK_NOTHROW(handler.stop());
}

// ---------------------------------------------------------------------------
// End-to-end DoH probe tests: real NetProbeInputStream (test_type=doh) +
// NetProbeStreamHandler against an in-process httplib server that returns a
// canned NOERROR DNS response as application/dns-message.
// ---------------------------------------------------------------------------

// Build a minimal but valid NOERROR DNS response wire-format using pcpp::DnsLayer.
// The probe only requires: size >= 12, QR==1, rcode==0.
// The EMPTY DnsLayer constructor manages its own buffer (no heap-ownership hazard here
// unlike the parse path); addAnswer with IPv4DnsResourceData is straightforward.
static std::string make_doh_response()
{
    pcpp::DnsLayer resp;
    resp.getDnsHeader()->queryOrResponse = 1;
    resp.getDnsHeader()->responseCode = 0; // NOERROR
    resp.addQuery("example.com", pcpp::DNS_TYPE_A, pcpp::DNS_CLASS_IN);
    pcpp::IPv4DnsResourceData answerData(std::string("1.2.3.4"));
    resp.addAnswer("example.com", pcpp::DNS_TYPE_A, pcpp::DNS_CLASS_IN, 60, &answerData);
    return std::string(reinterpret_cast<const char *>(resp.getData()), resp.getDataLen());
}

TEST_CASE("NetProbe DoH e2e POST: success path records attempt, success, and NOERROR in top_rcodes", "[netprobe][doh][e2e]")
{
    httplib::Server svr;
    const std::string doh_body = make_doh_response();
    svr.Post("/dns-query", [&](const httplib::Request &, httplib::Response &res) {
        res.set_content(doh_body, "application/dns-message");
    });
    svr.Get("/dns-query", [&](const httplib::Request &, httplib::Response &res) {
        res.set_content(doh_body, "application/dns-message");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/dns-query";

    NetProbeInputStream stream{"netprobe-doh-e2e-post"};
    stream.config_set("test_type", "doh");
    stream.config_set("qname", std::string("example.com"));
    stream.config_set("qtype", std::string("A"));
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("doh_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-doh-e2e-post", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();

    json j;
    handler.metrics()->bucket(0)->to_json(j);

    REQUIRE(j.contains("targets"));
    REQUIRE(j["targets"].contains("doh_target"));
    auto &tgt = j["targets"]["doh_target"];

    CHECK(tgt["attempts"].get<int>() >= 1);
    CHECK(tgt["successes"].get<int>() >= 1);

    REQUIRE(tgt.contains("top_rcodes"));
    bool found_noerror = false;
    for (const auto &entry : tgt["top_rcodes"]) {
        if (entry.contains("name") && entry["name"] == "NOERROR") {
            found_noerror = true;
        }
    }
    CHECK(found_noerror);

    // DoH records the HTTP status breakdown (top_status_codes) too, like the HTTP probe.
    REQUIRE(tgt.contains("top_status_codes"));
    bool found_200 = false;
    for (const auto &entry : tgt["top_status_codes"]) {
        if (entry.contains("name") && entry["name"] == "200") {
            found_200 = true;
        }
    }
    CHECK(found_200);
}

TEST_CASE("NetProbe DoH e2e GET: success path records attempt, success, and NOERROR in top_rcodes", "[netprobe][doh][e2e]")
{
    httplib::Server svr;
    const std::string doh_body = make_doh_response();
    svr.Post("/dns-query", [&](const httplib::Request &, httplib::Response &res) {
        res.set_content(doh_body, "application/dns-message");
    });
    svr.Get("/dns-query", [&](const httplib::Request &, httplib::Response &res) {
        res.set_content(doh_body, "application/dns-message");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/dns-query";

    NetProbeInputStream stream{"netprobe-doh-e2e-get"};
    stream.config_set("test_type", "doh");
    stream.config_set("qname", std::string("example.com"));
    stream.config_set("qtype", std::string("A"));
    stream.config_set("http_method", std::string("GET"));
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("doh_get_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-doh-e2e-get", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();

    json j;
    handler.metrics()->bucket(0)->to_json(j);

    REQUIRE(j.contains("targets"));
    REQUIRE(j["targets"].contains("doh_get_target"));
    auto &tgt = j["targets"]["doh_get_target"];

    CHECK(tgt["attempts"].get<int>() >= 1);
    CHECK(tgt["successes"].get<int>() >= 1);

    REQUIRE(tgt.contains("top_rcodes"));
    bool found_noerror = false;
    for (const auto &entry : tgt["top_rcodes"]) {
        if (entry.contains("name") && entry["name"] == "NOERROR") {
            found_noerror = true;
        }
    }
    CHECK(found_noerror);

    // DoH records the HTTP status breakdown (top_status_codes) too, like the HTTP probe.
    REQUIRE(tgt.contains("top_status_codes"));
    bool found_200 = false;
    for (const auto &entry : tgt["top_status_codes"]) {
        if (entry.contains("name") && entry["name"] == "200") {
            found_200 = true;
        }
    }
    CHECK(found_200);
}

TEST_CASE("NetProbe DoH e2e: stop while request in flight does not crash or hang", "[netprobe][doh][e2e]")
{
    // The slow handler sleeps 500ms — longer than our start/stop window.
    // Mirrors the HTTP in-flight-stop test to exercise DohProbe teardown.
    httplib::Server svr;
    svr.Post("/dns-query", [](const httplib::Request &, httplib::Response &res) {
        std::this_thread::sleep_for(500ms);
        const std::string body = make_doh_response();
        res.set_content(body, "application/dns-message");
    });
    svr.Get("/dns-query", [](const httplib::Request &, httplib::Response &res) {
        std::this_thread::sleep_for(500ms);
        const std::string body = make_doh_response();
        res.set_content(body, "application/dns-message");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/dns-query";

    NetProbeInputStream stream{"netprobe-doh-e2e-inflight"};
    stream.config_set("test_type", "doh");
    stream.config_set("qname", std::string("example.com"));
    stream.config_set<uint64_t>("interval_msec", 300);
    stream.config_set<uint64_t>("timeout_msec", 250);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("doh_slow_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-doh-e2e-inflight", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(350ms);
    CHECK_NOTHROW(stream.stop());
    CHECK_NOTHROW(handler.stop());
}

TEST_CASE("NetProbe DoH e2e: wrong response Content-Type is a DNS failure (not a success)", "[netprobe][doh][e2e]")
{
    // A valid DNS body returned with the WRONG Content-Type (not application/dns-message) must be
    // rejected per RFC 8484 — counted as dns_response_failures, never as a success.
    httplib::Server svr;
    const std::string doh_body = make_doh_response();
    svr.Post("/dns-query", [&](const httplib::Request &, httplib::Response &res) {
        res.set_content(doh_body, "text/html");
    });
    svr.Get("/dns-query", [&](const httplib::Request &, httplib::Response &res) {
        res.set_content(doh_body, "text/html");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/dns-query";
    NetProbeInputStream stream{"netprobe-doh-e2e-badct"};
    stream.config_set("test_type", "doh");
    stream.config_set("qname", std::string("example.com"));
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("doh_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-doh-e2e-badct", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();

    json j;
    handler.metrics()->bucket(0)->to_json(j);
    REQUIRE(j["targets"].contains("doh_target"));
    auto &tgt = j["targets"]["doh_target"];
    CHECK(tgt["attempts"].get<int>() >= 1);
    CHECK(tgt["successes"].get<int>() == 0);
    CHECK(tgt["dns_response_failures"].get<int>() >= 1);
}

TEST_CASE("NetProbe DoH e2e: malformed DNS response body is a DNS failure (not a success)", "[netprobe][doh][e2e]")
{
    // Correct Content-Type but a body that is not a valid DNS message (too short to be a header)
    // must be rejected — counted as dns_response_failures, never as a success.
    httplib::Server svr;
    svr.Post("/dns-query", [](const httplib::Request &, httplib::Response &res) {
        res.set_content(std::string("garbage", 7), "application/dns-message");
    });
    svr.Get("/dns-query", [](const httplib::Request &, httplib::Response &res) {
        res.set_content(std::string("garbage", 7), "application/dns-message");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/dns-query";
    NetProbeInputStream stream{"netprobe-doh-e2e-malformed"};
    stream.config_set("test_type", "doh");
    stream.config_set("qname", std::string("example.com"));
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("doh_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-doh-e2e-malformed", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();

    json j;
    handler.metrics()->bucket(0)->to_json(j);
    REQUIRE(j["targets"].contains("doh_target"));
    auto &tgt = j["targets"]["doh_target"];
    CHECK(tgt["attempts"].get<int>() >= 1);
    CHECK(tgt["successes"].get<int>() == 0);
    CHECK(tgt["dns_response_failures"].get<int>() >= 1);
}

TEST_CASE("NetProbe DoH e2e: a response echoing the question in another class is a DNS failure", "[netprobe][doh][e2e]")
{
    httplib::Server svr;
    std::string body = make_doh_response();
    // the question starts after the 12-byte header: its name, then QTYPE, then QCLASS, set here to CH (3)
    size_t qclass = 12;
    while (static_cast<uint8_t>(body.at(qclass)) != 0) {
        qclass += 1 + static_cast<uint8_t>(body.at(qclass));
    }
    qclass += 3;
    REQUIRE(body.size() > qclass + 1);
    body[qclass] = 0x00;
    body[qclass + 1] = 0x03;
    svr.Post("/dns-query", [&](const httplib::Request &, httplib::Response &res) {
        res.set_content(body, "application/dns-message");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/dns-query";
    NetProbeInputStream stream{"netprobe-doh-e2e-qclass"};
    stream.config_set("test_type", "doh");
    stream.config_set("qname", std::string("example.com"));
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("doh_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-doh-e2e-qclass", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();

    json j;
    handler.metrics()->bucket(0)->to_json(j);
    REQUIRE(j["targets"].contains("doh_target"));
    auto &tgt = j["targets"]["doh_target"];
    CHECK(tgt["attempts"].get<int>() >= 1);
    CHECK(tgt["successes"].get<int>() == 0);
    CHECK(tgt["dns_response_failures"].get<int>() >= 1);
}

TEST_CASE("NetProbe DoH e2e: response declaring more answers than present is a DNS failure", "[netprobe][doh][e2e]")
{
    // NOERROR with a valid echoed question, but the header declares more answers than the body
    // contains (a truncated/incomplete answer section). pcpp parses fewer records than declared,
    // so this must be rejected, never counted as a success.
    httplib::Server svr;
    std::string body = make_doh_response(); // valid: 1 answer, ANCOUNT=1
    // Corrupt ANCOUNT (DNS header bytes 6-7, network byte order) to claim 2 answers while only 1 is present.
    REQUIRE(body.size() > 7);
    body[6] = 0x00;
    body[7] = 0x02;
    svr.Post("/dns-query", [&](const httplib::Request &, httplib::Response &res) {
        res.set_content(body, "application/dns-message");
    });
    svr.Get("/dns-query", [&](const httplib::Request &, httplib::Response &res) {
        res.set_content(body, "application/dns-message");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/dns-query";
    NetProbeInputStream stream{"netprobe-doh-e2e-truncated"};
    stream.config_set("test_type", "doh");
    stream.config_set("qname", std::string("example.com"));
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("doh_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-doh-e2e-truncated", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();

    json j;
    handler.metrics()->bucket(0)->to_json(j);
    REQUIRE(j["targets"].contains("doh_target"));
    auto &tgt = j["targets"]["doh_target"];
    CHECK(tgt["attempts"].get<int>() >= 1);
    CHECK(tgt["successes"].get<int>() == 0);
    CHECK(tgt["dns_response_failures"].get<int>() >= 1);
}

TEST_CASE("NetProbe DoH e2e: root qname (dot) probe succeeds", "[netprobe][doh][e2e]")
{
    // End-to-end root probe: qname "." must build a valid root query and match the echoed root
    // question in the response (both encode/decode as the empty name in pcpp).
    httplib::Server svr;
    // Canned NOERROR response echoing a ROOT question of type A (the probe's default qtype).
    pcpp::DnsLayer resp;
    resp.getDnsHeader()->queryOrResponse = 1;
    resp.getDnsHeader()->responseCode = 0; // NOERROR
    REQUIRE(resp.addQuery("", pcpp::DNS_TYPE_A, pcpp::DNS_CLASS_IN) != nullptr);
    const std::string body(reinterpret_cast<const char *>(resp.getData()), resp.getDataLen());
    svr.Post("/dns-query", [&](const httplib::Request &, httplib::Response &res) {
        res.set_content(body, "application/dns-message");
    });
    svr.Get("/dns-query", [&](const httplib::Request &, httplib::Response &res) {
        res.set_content(body, "application/dns-message");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/dns-query";
    NetProbeInputStream stream{"netprobe-doh-e2e-root"};
    stream.config_set("test_type", "doh");
    stream.config_set("qname", std::string("."));
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("doh_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-doh-e2e-root", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();

    json j;
    handler.metrics()->bucket(0)->to_json(j);
    REQUIRE(j["targets"].contains("doh_target"));
    auto &tgt = j["targets"]["doh_target"];
    CHECK(tgt["attempts"].get<int>() >= 1);
    CHECK(tgt["successes"].get<int>() >= 1);
}

// ---------------------------------------------------------------------------
// End-to-end v2 tests: real NetProbeInputStream + NetProbeStreamHandler proving
// the evaluation precedence (failure_status > expected_status > default 2xx/3xx,
// then body checks) through a LIVE probe, not just unit-level HttpSample fixtures.
// Mirrors the http/doh e2e scaffolding above: ServerGuard, wait_until_ready(),
// ephemeral ports, 200ms interval / 150ms timeout / ~750ms sleep.
// ---------------------------------------------------------------------------

TEST_CASE("NetProbe HTTP e2e v2: per-target headers determine per-target auth outcome", "[netprobe][http][e2e]")
{
    // /auth returns 200 iff Authorization == "Bearer sekrit", else 401 — proves per-target headers
    // are actually threaded through to the outbound request, not just accepted by config validation.
    httplib::Server svr;
    svr.Get("/auth", [](const httplib::Request &req, httplib::Response &res) {
        if (req.get_header_value("Authorization") == "Bearer sekrit") {
            res.status = 200;
            res.set_content("ok", "text/plain");
        } else {
            res.status = 401;
            res.set_content("nope", "text/plain");
        }
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/auth";

    NetProbeInputStream stream{"netprobe-http-e2e-headers"};
    stream.config_set("test_type", "http");
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    auto targets = std::make_shared<visor::Configurable>();

    // Target A carries the correct Authorization header.
    auto target_a = std::make_shared<visor::Configurable>();
    target_a->config_set("target", url);
    auto headers = std::make_shared<visor::Configurable>();
    headers->config_set("Authorization", std::string("Bearer sekrit"));
    target_a->config_set<std::shared_ptr<visor::Configurable>>("headers", headers);
    targets->config_set<std::shared_ptr<visor::Configurable>>("with_auth", target_a);

    // Target B hits the same URL with no headers at all.
    auto target_b = std::make_shared<visor::Configurable>();
    target_b->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("no_auth", target_b);

    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-http-e2e-headers", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();

    json j;
    handler.metrics()->bucket(0)->to_json(j);

    REQUIRE(j["targets"].contains("with_auth"));
    CHECK(j["targets"]["with_auth"]["successes"].get<int>() >= 1);

    REQUIRE(j["targets"].contains("no_auth"));
    auto &no_auth = j["targets"]["no_auth"];
    CHECK(no_auth["http_status_failures"].get<int>() >= 1);
    REQUIRE(no_auth.contains("top_status_codes"));
    bool found_401 = false;
    for (const auto &entry : no_auth["top_status_codes"]) {
        if (entry.contains("name") && entry["name"] == "401") {
            found_401 = true;
        }
    }
    CHECK(found_401);
}

TEST_CASE("NetProbe HTTP e2e v2: expected_status flips a 401 endpoint into a success", "[netprobe][http][e2e]")
{
    httplib::Server svr;
    svr.Get("/unauth", [](const httplib::Request &, httplib::Response &res) {
        res.status = 401;
        res.set_content("nope", "text/plain");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/unauth";

    NetProbeInputStream stream{"netprobe-http-e2e-expected-status"};
    stream.config_set("test_type", "http");
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    stream.config_set<visor::Configurable::StringList>("expected_status", {"401"});
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("unauth_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-http-e2e-expected-status", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();

    json j;
    handler.metrics()->bucket(0)->to_json(j);

    REQUIRE(j["targets"].contains("unauth_target"));
    auto &tgt = j["targets"]["unauth_target"];
    CHECK(tgt["successes"].get<int>() >= 1);
    CHECK(tgt["http_status_failures"].get<int>() == 0);
}

TEST_CASE("NetProbe HTTP e2e v2: failure_status wins over expected_status", "[netprobe][http][e2e]")
{
    // expected_status accepts the whole 2xx class, but failure_status carves 200 back out of it.
    // failure_status must win: a 200 response must be counted as a failure, never a success.
    httplib::Server svr;
    svr.Get("/ok", [](const httplib::Request &, httplib::Response &res) {
        res.set_content("ok", "text/plain");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/ok";

    NetProbeInputStream stream{"netprobe-http-e2e-failure-wins"};
    stream.config_set("test_type", "http");
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    stream.config_set<visor::Configurable::StringList>("expected_status", {"2xx"});
    stream.config_set<visor::Configurable::StringList>("failure_status", {"200"});
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("ok_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-http-e2e-failure-wins", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();

    json j;
    handler.metrics()->bucket(0)->to_json(j);

    REQUIRE(j["targets"].contains("ok_target"));
    auto &tgt = j["targets"]["ok_target"];
    CHECK(tgt["http_status_failures"].get<int>() >= 1);
    CHECK(tgt["successes"].get<int>() == 0);
}

TEST_CASE("NetProbe HTTP e2e v2: expected_body + expected_body_regex both match -> success", "[netprobe][http][e2e]")
{
    httplib::Server svr;
    svr.Get("/health", [](const httplib::Request &, httplib::Response &res) {
        res.set_content(R"({"status":"ok","state":"up"})", "application/json");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/health";

    NetProbeInputStream stream{"netprobe-http-e2e-body-match"};
    stream.config_set("test_type", "http");
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    stream.config_set("expected_body", std::string("\"status\":\"ok\""));
    stream.config_set("expected_body_regex", std::string("up|healthy"));
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("health_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-http-e2e-body-match", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();

    json j;
    handler.metrics()->bucket(0)->to_json(j);

    REQUIRE(j["targets"].contains("health_target"));
    auto &tgt = j["targets"]["health_target"];
    CHECK(tgt["successes"].get<int>() >= 1);
    CHECK(tgt["content_failures"].get<int>() == 0);
}

TEST_CASE("NetProbe HTTP e2e v2: expected_body mismatch -> content_failures, never successes", "[netprobe][http][e2e]")
{
    httplib::Server svr;
    svr.Get("/health", [](const httplib::Request &, httplib::Response &res) {
        res.set_content(R"({"status":"ok","state":"up"})", "application/json");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/health";

    NetProbeInputStream stream{"netprobe-http-e2e-body-mismatch"};
    stream.config_set("test_type", "http");
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    stream.config_set("expected_body", std::string("nope"));
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("health_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-http-e2e-body-mismatch", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();

    json j;
    handler.metrics()->bucket(0)->to_json(j);

    REQUIRE(j["targets"].contains("health_target"));
    auto &tgt = j["targets"]["health_target"];
    // Bulletproof invariant: successes must be exactly zero when the body check fails.
    CHECK(tgt["successes"].get<int>() == 0);
    CHECK(tgt["content_failures"].get<int>() >= 1);
}

TEST_CASE("NetProbe HTTP e2e v2: body match past the capture cap is not a false content_failure", "[netprobe][http][e2e]")
{
    // The match text lives after a large padding prefix; with a small body_check_max_bytes the
    // captured body is truncated before the marker. The check must NOT be reported as a
    // content_failure on a partial body — the sample is classified on status alone (success).
    httplib::Server svr;
    std::string body = std::string(64 * 1024, 'x') + "MARKER_AT_END";
    svr.Get("/health", [&](const httplib::Request &, httplib::Response &res) {
        res.set_content(body, "text/plain");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/health";

    NetProbeInputStream stream{"netprobe-http-e2e-body-truncated"};
    stream.config_set("test_type", "http");
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    stream.config_set("expected_body", std::string("MARKER_AT_END"));
    stream.config_set<uint64_t>("body_check_max_bytes", 1024); // marker is well beyond this
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("health_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-http-e2e-body-truncated", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();

    json j;
    handler.metrics()->bucket(0)->to_json(j);

    REQUIRE(j["targets"].contains("health_target"));
    auto &tgt = j["targets"]["health_target"];
    CHECK(tgt["attempts"].get<int>() >= 1);
    // Truncated body => body check skipped, classified on status (200) => success, NOT content_failures.
    CHECK(tgt["successes"].get<int>() >= 1);
    CHECK(tgt["content_failures"].get<int>() == 0);
}

TEST_CASE("NetProbe HTTP e2e v3: truncated body still lets a size assertion fail", "[netprobe][http][e2e]")
{
    // The AND-fold's subtle case: a truncated body SKIPS body assertions, but a NON-body assertion
    // (size, which uses the true downloaded size) must still run and can fail. Body is ~64 KB but
    // body_check_max_bytes caps capture at 1 KB (so the body assertion is skipped); max_response_size
    // is far below the true size, so the size check fails => content_failures, not a false success.
    httplib::Server svr;
    std::string body(64 * 1024, 'x');
    svr.Get("/health", [&](const httplib::Request &, httplib::Response &res) {
        res.set_content(body, "text/plain");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/health";
    NetProbeInputStream stream{"netprobe-http-e2e-trunc-size"};
    stream.config_set("test_type", "http");
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    stream.config_set("expected_body", std::string("never-present")); // body assertion — will be SKIPPED (truncated)
    stream.config_set<uint64_t>("body_check_max_bytes", 1024);          // truncate the captured body to 1 KB
    // max sits BETWEEN the capture cap (1024) and the true size (64 KB): a captured-length comparison
    // would PASS (1024 <= 2048) but the true size (65536) FAILS — so this pins that the size check
    // uses r.response_size (true downloaded size), not the truncated captured length.
    stream.config_set<uint64_t>("max_response_size_bytes", 2048);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("health_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-http-e2e-trunc-size", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();

    json j;
    handler.metrics()->bucket(0)->to_json(j);
    REQUIRE(j["targets"].contains("health_target"));
    auto &tgt = j["targets"]["health_target"];
    CHECK(tgt["attempts"].get<int>() >= 1);
    // Size assertion ran despite the truncated body and failed => content_failures, NOT a false success.
    CHECK(tgt["successes"].get<int>() == 0);
    CHECK(tgt["content_failures"].get<int>() >= 1);
}

// Helper: run one http probe stream against `url` with `configure(stream)` applied, for ~750ms,
// and return the target's metrics JSON node (target key "t").
static json run_v3_http_probe(const std::string &name, const std::string &url,
    const std::function<void(NetProbeInputStream &)> &configure)
{
    NetProbeInputStream stream{name};
    stream.config_set("test_type", "http");
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    configure(stream);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{name, proxy, &c};
    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();
    json j;
    handler.metrics()->bucket(0)->to_json(j);
    return j["targets"].contains("t") ? j["targets"]["t"] : json::object();
}

TEST_CASE("NetProbe HTTP e2e v3: json_path pass and fail", "[netprobe][http][e2e]")
{
    httplib::Server svr;
    svr.Get("/j", [](const httplib::Request &, httplib::Response &res) {
        res.set_content(R"({"data":{"status":"ok"}})", "application/json");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread th([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, th};
    svr.wait_until_ready();
    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/j";

    auto pass = run_v3_http_probe("v3-json-pass", url, [](NetProbeInputStream &s) {
        s.config_set("json_path", std::string("/data/status"));
        s.config_set("json_equals", std::string("ok"));
    });
    CHECK(pass["successes"].get<int>() >= 1);
    CHECK(pass["content_failures"].get<int>() == 0);

    auto fail = run_v3_http_probe("v3-json-fail", url, [](NetProbeInputStream &s) {
        s.config_set("json_path", std::string("/data/status"));
        s.config_set("json_equals", std::string("down"));
    });
    CHECK(fail["successes"].get<int>() == 0);
    CHECK(fail["content_failures"].get<int>() >= 1);
}

TEST_CASE("NetProbe HTTP e2e v3: not_contains fail", "[netprobe][http][e2e]")
{
    httplib::Server svr;
    svr.Get("/b", [](const httplib::Request &, httplib::Response &res) {
        res.set_content("python traceback (most recent call last)", "text/plain");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread th([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, th};
    svr.wait_until_ready();
    auto tgt = run_v3_http_probe("v3-not-contains", "http://127.0.0.1:" + std::to_string(port) + "/b",
        [](NetProbeInputStream &s) { s.config_set("not_contains", std::string("traceback")); });
    CHECK(tgt["successes"].get<int>() == 0);
    CHECK(tgt["content_failures"].get<int>() >= 1);
}

TEST_CASE("NetProbe HTTP e2e v3: size bound fail", "[netprobe][http][e2e]")
{
    httplib::Server svr;
    svr.Get("/s", [](const httplib::Request &, httplib::Response &res) {
        res.set_content("tiny", "text/plain");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread th([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, th};
    svr.wait_until_ready();
    auto tgt = run_v3_http_probe("v3-size", "http://127.0.0.1:" + std::to_string(port) + "/s",
        [](NetProbeInputStream &s) { s.config_set<uint64_t>("min_response_size_bytes", 100000); });
    CHECK(tgt["successes"].get<int>() == 0);
    CHECK(tgt["content_failures"].get<int>() >= 1);
}

TEST_CASE("NetProbe HTTP e2e v3: header matchers", "[netprobe][http][e2e]")
{
    httplib::Server svr;
    svr.Get("/h", [](const httplib::Request &, httplib::Response &res) {
        res.set_header("X-Debug", "1");
        res.set_content("{}", "application/json");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread th([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, th};
    svr.wait_until_ready();
    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/h";

    // fail_if_header_matches: X-Debug present with any value => content failure
    auto fm = run_v3_http_probe("v3-hdr-fail", url, [](NetProbeInputStream &s) {
        auto m = std::make_shared<visor::Configurable>();
        m->config_set("X-Debug", std::string(".+"));
        s.config_set<std::shared_ptr<visor::Configurable>>("fail_if_header_matches", m);
    });
    CHECK(fm["successes"].get<int>() == 0);
    CHECK(fm["content_failures"].get<int>() >= 1);

    // fail_if_header_not_matches: Content-Type must match application/json (it does) => success
    auto fnm = run_v3_http_probe("v3-hdr-pass", url, [](NetProbeInputStream &s) {
        auto m = std::make_shared<visor::Configurable>();
        m->config_set("Content-Type", std::string("application/json"));
        s.config_set<std::shared_ptr<visor::Configurable>>("fail_if_header_not_matches", m);
    });
    CHECK(fnm["successes"].get<int>() >= 1);
    CHECK(fnm["content_failures"].get<int>() == 0);
}

TEST_CASE("NetProbe HTTP e2e v3: header matcher fails conservatively when header capture truncates", "[netprobe][http][e2e]")
{
    // The response carries so many headers that capture stops at the byte cap (headers_truncated).
    // fail_if_header_matches targets a header that is NOT among the captured ones, so matches()
    // alone would PASS — but because a forbidden header could be hiding in the dropped tail, the
    // probe must fail the assertion conservatively.
    httplib::Server svr;
    svr.Get("/many", [](const httplib::Request &, httplib::Response &res) {
        for (int i = 0; i < 1400; ++i) {
            res.set_header("X-Pad-" + std::to_string(i), std::string(48, 'y'));
        }
        res.set_content("ok", "text/plain");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread th([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, th};
    svr.wait_until_ready();
    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/many";

    auto tgt = run_v3_http_probe("v3-hdr-trunc", url, [](NetProbeInputStream &s) {
        auto m = std::make_shared<visor::Configurable>();
        m->config_set("X-Absent", std::string(".+")); // never present => matches() would pass
        s.config_set<std::shared_ptr<visor::Configurable>>("fail_if_header_matches", m);
    });
    CHECK(tgt["successes"].get<int>() == 0);
    CHECK(tgt["content_failures"].get<int>() >= 1);
}

TEST_CASE("NetProbe HTTP e2e v3: required-header check passes despite header truncation", "[netprobe][http][e2e]")
{
    // A fail_if_header_not_matches (required-header) PASS is a positive presence proof: the required
    // header was FOUND in the captured headers. Dropping headers past the 64 KiB cap cannot un-find
    // it, so truncation must NOT fail this check.
    //
    // Robust, order-independent construction (httplib stores headers in an unordered_multimap, so
    // iteration order is NOT alphabetical): three ~40 KiB pad headers guarantee truncation, and
    // because any TWO of them already exceed the 64 KiB cap, at most ONE pad is ever admitted before
    // capture stops growing — so the tiny "A-Required" line always fits with a ~24 KiB margin no
    // matter where it lands in the header order.
    httplib::Server svr;
    svr.Get("/many", [](const httplib::Request &, httplib::Response &res) {
        res.set_header("A-Required", "yes");
        for (int i = 0; i < 3; ++i) {
            res.set_header("X-Pad-" + std::to_string(i), std::string(40000, 'y'));
        }
        res.set_content("ok", "text/plain");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread th([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, th};
    svr.wait_until_ready();
    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/many";

    auto tgt = run_v3_http_probe("v3-hdr-req-trunc", url, [](NetProbeInputStream &s) {
        auto m = std::make_shared<visor::Configurable>();
        m->config_set("A-Required", std::string("yes")); // present & matched pre-cap => real PASS
        s.config_set<std::shared_ptr<visor::Configurable>>("fail_if_header_not_matches", m);
    });
    CHECK(tgt["successes"].get<int>() >= 1);
    CHECK(tgt["content_failures"].get<int>() == 0);
}

TEST_CASE("NetProbe HTTP e2e v3: truncation still fails when forbidden rules coexist with required", "[netprobe][http][e2e]")
{
    // When BOTH a required (fail_if_header_not_matches, satisfied) and a forbidden
    // (fail_if_header_matches, not seen) rule are configured, truncation must still fail: a forbidden
    // header could be hiding in the dropped tail. has_forbidden_rules() keeps the fail-safe on here.
    // Same order-independent construction as the required-only test (at most one ~40 KiB pad is
    // admitted, so "A-Required" is always captured while truncation is still triggered).
    httplib::Server svr;
    svr.Get("/many", [](const httplib::Request &, httplib::Response &res) {
        res.set_header("A-Required", "yes");
        for (int i = 0; i < 3; ++i) {
            res.set_header("X-Pad-" + std::to_string(i), std::string(40000, 'y'));
        }
        res.set_content("ok", "text/plain");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread th([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, th};
    svr.wait_until_ready();
    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/many";

    auto tgt = run_v3_http_probe("v3-hdr-both-trunc", url, [](NetProbeInputStream &s) {
        auto req = std::make_shared<visor::Configurable>();
        req->config_set("A-Required", std::string("yes"));
        s.config_set<std::shared_ptr<visor::Configurable>>("fail_if_header_not_matches", req);
        auto forbid = std::make_shared<visor::Configurable>();
        forbid->config_set("X-Absent", std::string(".+")); // absent from captured set => matches() PASS
        s.config_set<std::shared_ptr<visor::Configurable>>("fail_if_header_matches", forbid);
    });
    CHECK(tgt["successes"].get<int>() == 0);
    CHECK(tgt["content_failures"].get<int>() >= 1);
}

TEST_CASE("NetProbe HTTP e2e v3: valid_http_versions rejects the negotiated version", "[netprobe][http][e2e]")
{
    httplib::Server svr; // plain httplib serves HTTP/1.1
    svr.Get("/v", [](const httplib::Request &, httplib::Response &res) {
        res.set_content("ok", "text/plain");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread th([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, th};
    svr.wait_until_ready();
    auto tgt = run_v3_http_probe("v3-httpver", "http://127.0.0.1:" + std::to_string(port) + "/v",
        [](NetProbeInputStream &s) { s.config_set<visor::Configurable::StringList>("valid_http_versions", {"2"}); });
    // Negotiated 1.1 is not in {"2"} => content failure.
    CHECK(tgt["successes"].get<int>() == 0);
    CHECK(tgt["content_failures"].get<int>() >= 1);
}

TEST_CASE("NetProbe HTTP e2e v3: header assertion sees only the FINAL response across a redirect", "[netprobe][http][e2e]")
{
    // Server A (301) carries X-Debug that WOULD trip fail_if_header_matches; server B (200) does not.
    // No request body/custom request headers => redirects are followed. The per-response capture
    // reset must keep only B's headers, so content_failures stays 0.
    httplib::Server svr_b;
    svr_b.Get("/final", [](const httplib::Request &, httplib::Response &res) {
        res.set_content("ok", "text/plain"); // no X-Debug on the final response
    });
    int port_b = svr_b.bind_to_any_port("127.0.0.1");
    REQUIRE(port_b > 0);
    std::thread tb([&svr_b] { svr_b.listen_after_bind(); });
    ServerGuard gb{svr_b, tb};
    svr_b.wait_until_ready();

    httplib::Server svr_a;
    std::string loc = "http://127.0.0.1:" + std::to_string(port_b) + "/final";
    svr_a.Get("/redirect", [&](const httplib::Request &, httplib::Response &res) {
        res.status = 301;
        res.set_header("X-Debug", "intermediate"); // only on the intermediate response
        res.set_header("Location", loc);
    });
    int port_a = svr_a.bind_to_any_port("127.0.0.1");
    REQUIRE(port_a > 0);
    std::thread ta([&svr_a] { svr_a.listen_after_bind(); });
    ServerGuard ga{svr_a, ta};
    svr_a.wait_until_ready();

    auto tgt = run_v3_http_probe("v3-redirect-hdr", "http://127.0.0.1:" + std::to_string(port_a) + "/redirect",
        [](NetProbeInputStream &s) {
            auto m = std::make_shared<visor::Configurable>();
            m->config_set("X-Debug", std::string(".+"));
            s.config_set<std::shared_ptr<visor::Configurable>>("fail_if_header_matches", m);
        });
    // X-Debug lived only on the 301; the final 200 is clean => no content failure.
    CHECK(tgt["successes"].get<int>() >= 1);
    CHECK(tgt["content_failures"].get<int>() == 0);
}

TEST_CASE("NetProbe HTTP e2e v3: not_contains hit in a truncated prefix still fails", "[netprobe][http][e2e]")
{
    // The forbidden token sits in the FIRST bytes of a large body. Even though the body is truncated
    // at the capture cap, a visible not_contains hit is a definitive failure (its presence does not
    // depend on the dropped tail) — must be content_failures, never a false success.
    httplib::Server svr;
    std::string body = std::string("traceback: boom\n") + std::string(64 * 1024, 'x');
    svr.Get("/e", [&](const httplib::Request &, httplib::Response &res) {
        res.set_content(body, "text/plain");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread th([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, th};
    svr.wait_until_ready();
    auto tgt = run_v3_http_probe("v3-trunc-notcontains", "http://127.0.0.1:" + std::to_string(port) + "/e",
        [](NetProbeInputStream &s) {
            s.config_set("not_contains", std::string("traceback"));
            s.config_set<uint64_t>("body_check_max_bytes", 1024); // truncates, but 'traceback' is in the prefix
        });
    CHECK(tgt["successes"].get<int>() == 0);
    CHECK(tgt["content_failures"].get<int>() >= 1);
}

TEST_CASE("NetProbe HTTP e2e v3: max_response_size_bytes 0 requires an empty body", "[netprobe][http][e2e]")
{
    // 0 is a real bound (require empty body), not "unset": a non-empty response must fail, an empty
    // response must pass.
    httplib::Server svr;
    svr.Get("/nonempty", [](const httplib::Request &, httplib::Response &res) { res.set_content("x", "text/plain"); });
    svr.Get("/empty", [](const httplib::Request &, httplib::Response &res) { res.set_content("", "text/plain"); });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread th([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, th};
    svr.wait_until_ready();
    std::string base = "http://127.0.0.1:" + std::to_string(port);

    auto ne = run_v3_http_probe("v3-maxsize0-ne", base + "/nonempty",
        [](NetProbeInputStream &s) { s.config_set<uint64_t>("max_response_size_bytes", 0); });
    CHECK(ne["successes"].get<int>() == 0);
    CHECK(ne["content_failures"].get<int>() >= 1);

    auto em = run_v3_http_probe("v3-maxsize0-e", base + "/empty",
        [](NetProbeInputStream &s) { s.config_set<uint64_t>("max_response_size_bytes", 0); });
    CHECK(em["successes"].get<int>() >= 1);
    CHECK(em["content_failures"].get<int>() == 0);
}

TEST_CASE("NetProbe HTTP e2e v3: stale Last-Modified fails max_last_modified_diff_secs", "[netprobe][http][e2e]")
{
    httplib::Server svr;
    svr.Get("/lm", [](const httplib::Request &, httplib::Response &res) {
        res.set_header("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT"); // ancient => older than the diff
        res.set_content("ok", "text/plain");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread th([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, th};
    svr.wait_until_ready();
    auto tgt = run_v3_http_probe("v3-lastmod", "http://127.0.0.1:" + std::to_string(port) + "/lm",
        [](NetProbeInputStream &s) { s.config_set<uint64_t>("max_last_modified_diff_secs", 3600); });
    CHECK(tgt["successes"].get<int>() == 0);
    CHECK(tgt["content_failures"].get<int>() >= 1);
}

TEST_CASE("NetProbe HTTP e2e v3: per-target resolve pins a bogus host to the test server", "[netprobe][http][e2e]")
{
    // Proves CURLOPT_RESOLVE is applied: the target host "bogus.invalid" would never resolve via DNS,
    // so a recorded success can only happen if the resolve override mapped it to 127.0.0.1.
    httplib::Server svr;
    svr.Get("/ok", [](const httplib::Request &, httplib::Response &res) { res.set_content("ok", "text/plain"); });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread th([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, th};
    svr.wait_until_ready();

    NetProbeInputStream stream{"v3-resolve"};
    stream.config_set("test_type", "http");
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", std::string("http://bogus.invalid:" + std::to_string(port) + "/ok"));
    target->config_set<visor::Configurable::StringList>("resolve",
        {"bogus.invalid:" + std::to_string(port) + ":127.0.0.1"});
    targets->config_set<std::shared_ptr<visor::Configurable>>("t", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"v3-resolve", proxy, &c};
    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();
    json j;
    handler.metrics()->bucket(0)->to_json(j);
    REQUIRE(j["targets"].contains("t"));
    CHECK(j["targets"]["t"]["successes"].get<int>() >= 1);
}

TEST_CASE("NetProbe HTTP e2e v3: a per-target resolve override does not leak to another target", "[netprobe][http][e2e]")
{
    // Two targets for the SAME host:port on one stream (shared curl_multi). "pinned" overrides
    // bogus.invalid -> 127.0.0.1 (the test server); "unpinned" has NO override and must NOT be
    // silently sent to the pinned address. With CONNECT_TO (per-handle, no shared DNS cache) the
    // unpinned target does real DNS for bogus.invalid and fails — proving the override is scoped.
    httplib::Server svr;
    svr.Get("/ok", [](const httplib::Request &, httplib::Response &res) { res.set_content("ok", "text/plain"); });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread th([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, th};
    svr.wait_until_ready();
    std::string ps = std::to_string(port);

    NetProbeInputStream stream{"v3-resolve-leak"};
    stream.config_set("test_type", "http");
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    auto targets = std::make_shared<visor::Configurable>();
    auto pinned = std::make_shared<visor::Configurable>();
    pinned->config_set("target", std::string("http://bogus.invalid:" + ps + "/ok"));
    pinned->config_set<visor::Configurable::StringList>("resolve", {"bogus.invalid:" + ps + ":127.0.0.1"});
    targets->config_set<std::shared_ptr<visor::Configurable>>("pinned", pinned);
    auto unpinned = std::make_shared<visor::Configurable>();
    unpinned->config_set("target", std::string("http://bogus.invalid:" + ps + "/ok")); // same host:port, NO resolve
    targets->config_set<std::shared_ptr<visor::Configurable>>("unpinned", unpinned);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"v3-resolve-leak", proxy, &c};
    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();
    json j;
    handler.metrics()->bucket(0)->to_json(j);
    REQUIRE(j["targets"].contains("pinned"));
    REQUIRE(j["targets"].contains("unpinned"));
    CHECK(j["targets"]["pinned"]["successes"].get<int>() >= 1);
    CHECK(j["targets"]["unpinned"]["successes"].get<int>() == 0); // override must NOT have leaked
}

TEST_CASE("NetProbe HTTP e2e v2: custom headers are not forwarded across redirects", "[netprobe][http][e2e]")
{
    // Server A redirects to server B; B records whether it ever received the secret header. With a
    // custom per-target header configured, the probe must NOT follow the 302, so B is never hit and
    // the secret never leaves A (libcurl would otherwise re-send custom headers to the new host).
    std::atomic<bool> b_saw_header{false};
    std::atomic<int> b_hits{0};
    httplib::Server svr_b;
    svr_b.Get("/leak", [&](const httplib::Request &req, httplib::Response &res) {
        ++b_hits;
        if (req.has_header("X-Api-Key")) {
            b_saw_header = true;
        }
        res.set_content("leaked", "text/plain");
    });
    int port_b = svr_b.bind_to_any_port("127.0.0.1");
    REQUIRE(port_b > 0);
    std::thread thread_b([&svr_b] { svr_b.listen_after_bind(); });
    ServerGuard guard_b{svr_b, thread_b};
    svr_b.wait_until_ready();

    httplib::Server svr_a;
    std::string loc = "http://127.0.0.1:" + std::to_string(port_b) + "/leak";
    svr_a.Get("/redirect", [&](const httplib::Request &, httplib::Response &res) {
        res.status = 302;
        res.set_header("Location", loc);
    });
    int port_a = svr_a.bind_to_any_port("127.0.0.1");
    REQUIRE(port_a > 0);
    std::thread thread_a([&svr_a] { svr_a.listen_after_bind(); });
    ServerGuard guard_a{svr_a, thread_a};
    svr_a.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port_a) + "/redirect";
    NetProbeInputStream stream{"netprobe-http-e2e-redirect-headers"};
    stream.config_set("test_type", "http");
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    auto headers = std::make_shared<visor::Configurable>();
    headers->config_set("X-Api-Key", std::string("sekrit"));
    target->config_set<std::shared_ptr<visor::Configurable>>("headers", headers);
    targets->config_set<std::shared_ptr<visor::Configurable>>("redir_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-http-e2e-redirect-headers", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();

    // The redirect must not have been followed: server B was never contacted, so the secret header
    // never left server A.
    CHECK(b_hits.load() == 0);
    CHECK(b_saw_header.load() == false);
}

TEST_CASE("NetProbe HTTP e2e v2: request body is not resent across redirects", "[netprobe][http][e2e]")
{
    // Body-bearing probe with NO custom headers (isolates the body gate). Server A replies 308
    // (preserves method + body); server B records whether it was ever hit. The probe must not
    // follow, so the secret payload never leaves A.
    std::atomic<int> b_hits{0};
    httplib::Server svr_b;
    auto record = [&](const httplib::Request &, httplib::Response &res) {
        ++b_hits;
        res.set_content("ok", "text/plain");
    };
    svr_b.Post("/leak", record);
    svr_b.Get("/leak", record); // also count a method-degraded follow
    int port_b = svr_b.bind_to_any_port("127.0.0.1");
    REQUIRE(port_b > 0);
    std::thread thread_b([&svr_b] { svr_b.listen_after_bind(); });
    ServerGuard guard_b{svr_b, thread_b};
    svr_b.wait_until_ready();

    httplib::Server svr_a;
    std::string loc = "http://127.0.0.1:" + std::to_string(port_b) + "/leak";
    svr_a.Post("/redirect", [&](const httplib::Request &, httplib::Response &res) {
        res.status = 308; // 308 preserves the method and body across the redirect
        res.set_header("Location", loc);
    });
    int port_a = svr_a.bind_to_any_port("127.0.0.1");
    REQUIRE(port_a > 0);
    std::thread thread_a([&svr_a] { svr_a.listen_after_bind(); });
    ServerGuard guard_a{svr_a, thread_a};
    svr_a.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port_a) + "/redirect";
    NetProbeInputStream stream{"netprobe-http-e2e-redirect-body"};
    stream.config_set("test_type", "http");
    stream.config_set("http_method", std::string("POST"));
    stream.config_set("body", std::string("{\"secret\":\"sekrit\"}"));
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("redir_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-http-e2e-redirect-body", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();

    CHECK(b_hits.load() == 0);
}

TEST_CASE("NetProbe HTTP e2e v2: POST body is delivered to the server", "[netprobe][http][e2e]")
{
    std::atomic<bool> body_seen{false};
    std::mutex body_mutex;
    std::string seen_body;

    httplib::Server svr;
    svr.Post("/echo-len", [&](const httplib::Request &req, httplib::Response &res) {
        {
            std::lock_guard<std::mutex> lock(body_mutex);
            seen_body = req.body;
        }
        body_seen = true;
        res.set_content("ok", "text/plain");
    });
    int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread server_thread([&svr] { svr.listen_after_bind(); });
    ServerGuard guard{svr, server_thread};
    svr.wait_until_ready();

    std::string url = "http://127.0.0.1:" + std::to_string(port) + "/echo-len";

    NetProbeInputStream stream{"netprobe-http-e2e-post-body"};
    stream.config_set("test_type", "http");
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    stream.config_set("http_method", std::string("POST"));
    stream.config_set("body", std::string(R"({"ping":true})"));
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", url);
    targets->config_set<std::shared_ptr<visor::Configurable>>("echo_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-http-e2e-post-body", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();

    REQUIRE(body_seen.load());
    {
        std::lock_guard<std::mutex> lock(body_mutex);
        CHECK(seen_body == R"({"ping":true})");
    }

    json j;
    handler.metrics()->bucket(0)->to_json(j);
    REQUIRE(j["targets"].contains("echo_target"));
    CHECK(j["targets"]["echo_target"]["successes"].get<int>() >= 1);
}

// ---------------------------------------------------------------------------
// dns: config validation, the probe against a UDP stub on loopback, and the stream end to end.
// ---------------------------------------------------------------------------

namespace {
struct DnsStream {
    std::unique_ptr<NetProbeInputStream> stream;
    std::shared_ptr<visor::Configurable> target;
};

// a dns stream with qname set and one target, "resolver", ready for more config before start()
DnsStream make_dns_stream(const std::string &target_value)
{
    DnsStream d{std::make_unique<NetProbeInputStream>("net-probe-test-dns"), std::make_shared<visor::Configurable>()};
    d.stream->config_set("test_type", "dns");
    d.stream->config_set("qname", std::string("example.com"));
    d.stream->config_set<uint64_t>("interval_msec", 60000);
    d.stream->config_set<uint64_t>("timeout_msec", 100);
    d.target->config_set("target", target_value);
    auto targets = std::make_shared<visor::Configurable>();
    targets->config_set<std::shared_ptr<visor::Configurable>>("resolver", d.target);
    d.stream->config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
    return d;
}
}

TEST_CASE("dns config: a resolver by address or by name starts, and counts as a target", "[netprobe][config][dns]")
{
    auto d = make_dns_stream("127.0.0.1");
    auto by_name = std::make_shared<visor::Configurable>();
    by_name->config_set("target", std::string("localhost"));
    by_name->config_set<uint64_t>("port", 5353);
    d.stream->config_get<std::shared_ptr<visor::Configurable>>("targets")->config_set<std::shared_ptr<visor::Configurable>>("by_name", by_name);
    auto v6 = std::make_shared<visor::Configurable>();
    v6->config_set("target", std::string("::1"));
    d.stream->config_get<std::shared_ptr<visor::Configurable>>("targets")->config_set<std::shared_ptr<visor::Configurable>>("v6", v6);
    // http_method is ignored for dns, as for ping and tcp
    d.stream->config_set("http_method", std::string("PUT"));

    REQUIRE_NOTHROW(d.stream->start());
    nlohmann::json j;
    d.stream->info_json(j);
    CHECK(j[d.stream->schema_key()]["current_targets_total"] == 3);
    CHECK_NOTHROW(d.stream->stop());
}

TEST_CASE("dns config: qname is required and checked like doh's, and qtype is read in any case", "[netprobe][config][dns]")
{
    using Catch::Matchers::Message;

    SECTION("no qname")
    {
        NetProbeInputStream s{"net-probe-test-dns-noqname"};
        s.config_set("test_type", "dns");
        auto targets = std::make_shared<visor::Configurable>();
        auto target = std::make_shared<visor::Configurable>();
        target->config_set("target", std::string("127.0.0.1"));
        targets->config_set<std::shared_ptr<visor::Configurable>>("resolver", target);
        s.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);
        CHECK_THROWS_MATCHES(s.start(), visor::ConfigException, Message("netprobe: 'qname' is required when test_type is 'dns'"));
    }
    SECTION("a label longer than 63 characters")
    {
        auto d = make_dns_stream("127.0.0.1");
        std::string long_label(64, 'a');
        d.stream->config_set("qname", long_label + ".example.com");
        CHECK_THROWS_MATCHES(d.stream->start(), visor::ConfigException, Message("netprobe: qname '" + long_label + ".example.com' has a DNS label longer than 63 characters"));
    }
    SECTION("a name over 250 characters, and one of 250")
    {
        auto d = make_dns_stream("127.0.0.1");
        auto name = qname_of_length(251);
        d.stream->config_set("qname", name);
        CHECK_THROWS_MATCHES(d.stream->start(), visor::ConfigException, Message("netprobe: qname '" + name + "' is longer than 250 characters"));

        auto fits = make_dns_stream("127.0.0.1");
        fits.stream->config_set("qname", qname_of_length(250));
        CHECK_NOTHROW(fits.stream->start());
        CHECK_NOTHROW(fits.stream->stop());
    }
    SECTION("a label that starts with '#', and a name of only dots")
    {
        for (auto [qname, error] : std::vector<std::pair<std::string, std::string>>{
                 {"#1.example.com", "has a DNS label that starts with '#'"},
                 {"www.#example.com", "has a DNS label that starts with '#'"},
                 {"..", "has an empty DNS label"},
                 {"...", "has an empty DNS label"}}) {
            INFO(qname);
            auto d = make_dns_stream("127.0.0.1");
            d.stream->config_set("qname", qname);
            CHECK_THROWS_MATCHES(d.stream->start(), visor::ConfigException, Message("netprobe: qname '" + qname + "' " + error));
        }
        // only a leading '#' is refused
        auto d = make_dns_stream("127.0.0.1");
        d.stream->config_set("qname", std::string("a#b.example.com"));
        CHECK_NOTHROW(d.stream->start());
        CHECK_NOTHROW(d.stream->stop());
    }
    SECTION("an unknown qtype")
    {
        auto d = make_dns_stream("127.0.0.1");
        d.stream->config_set("qtype", std::string("zzz"));
        CHECK_THROWS_MATCHES(d.stream->start(), visor::ConfigException, Message("netprobe: unknown qtype 'ZZZ'"));
    }
    SECTION("a lowercase qtype, and the root with a trailing-dot-free name")
    {
        auto d = make_dns_stream("127.0.0.1");
        d.stream->config_set("qtype", std::string("aaaa"));
        CHECK_NOTHROW(d.stream->start());
        CHECK_NOTHROW(d.stream->stop());

        auto root = make_dns_stream("127.0.0.1");
        root.stream->config_set("qname", std::string("."));
        root.stream->config_set("qtype", std::string("ns"));
        CHECK_NOTHROW(root.stream->start());
        CHECK_NOTHROW(root.stream->stop());
    }
}

TEST_CASE("dns config: a port outside 1 to 65535 is refused", "[netprobe][config][dns]")
{
    using Catch::Matchers::Message;
    for (uint64_t port : {uint64_t{0}, uint64_t{65536}, uint64_t{4294967349}}) {
        INFO(port);
        auto d = make_dns_stream("127.0.0.1");
        d.target->config_set<uint64_t>("port", port);
        CHECK_THROWS_MATCHES(d.stream->start(), visor::ConfigException, Message(fmt::format("target 'resolver' has port {}, which is not between 1 and 65535", port)));
    }
    for (uint64_t port : {uint64_t{1}, uint64_t{65535}}) {
        INFO(port);
        auto d = make_dns_stream("127.0.0.1");
        d.target->config_set<uint64_t>("port", port);
        CHECK_NOTHROW(d.stream->start());
        CHECK_NOTHROW(d.stream->stop());
    }
}

TEST_CASE("dns config: headers, proxy, tls and the http-only keys are refused", "[netprobe][config][dns]")
{
    using Catch::Matchers::Message;

    SECTION("per-target headers")
    {
        auto d = make_dns_stream("127.0.0.1");
        auto headers = std::make_shared<visor::Configurable>();
        headers->config_set("Authorization", std::string("Bearer secret"));
        d.target->config_set<std::shared_ptr<visor::Configurable>>("headers", headers);
        CHECK_THROWS_MATCHES(d.stream->start(), visor::ConfigException, Message("per-target 'headers' is not supported for test_type 'dns'"));
    }
    SECTION("proxy")
    {
        auto d = make_dns_stream("127.0.0.1");
        d.stream->config_set("proxy", std::string("http://proxy.example:3128"));
        CHECK_THROWS_MATCHES(d.stream->start(), visor::ConfigException, Message("'proxy' is only supported for test_type 'http' or 'doh'"));
    }
    SECTION("tls")
    {
        auto d = make_dns_stream("127.0.0.1");
        auto tls = std::make_shared<visor::Configurable>();
        tls->config_set("verify", false);
        d.stream->config_set<std::shared_ptr<visor::Configurable>>("tls", tls);
        CHECK_THROWS_MATCHES(d.stream->start(), visor::ConfigException, Message("'tls' is only supported for test_type 'http' or 'doh'"));
    }
    SECTION("the http-only keys")
    {
        {
            auto d = make_dns_stream("127.0.0.1");
            d.stream->config_set<visor::Configurable::StringList>("expected_status", {"200"});
            CHECK_THROWS_MATCHES(d.stream->start(), visor::ConfigException, Message("'expected_status' is not supported for test_type 'dns'"));
        }
        {
            auto d = make_dns_stream("127.0.0.1");
            d.stream->config_set("json_path", std::string("/status"));
            CHECK_THROWS_MATCHES(d.stream->start(), visor::ConfigException, Message("'json_path' is not supported for test_type 'dns'"));
        }
        {
            auto d = make_dns_stream("127.0.0.1");
            d.stream->config_set("expected_body", std::string("ok"));
            CHECK_THROWS_MATCHES(d.stream->start(), visor::ConfigException, Message("'expected_body' is not supported for test_type 'dns'"));
        }
    }
}

TEST_CASE("dns config: a target must be an IP address or a host name, with its port in 'port'", "[netprobe][config][dns]")
{
    using Catch::Matchers::Message;
    for (std::string target : {"8.8.8.8:53", "https://dns.example/dns-query", "[2001:db8::1]:53", "dns.example ", "dns\t.example"}) {
        INFO(target);
        auto d = make_dns_stream(target);
        CHECK_THROWS_MATCHES(d.stream->start(), visor::ConfigException, Message("target 'resolver' must be an IP address or a host name; set the port with 'port'"));
    }
}

TEST_CASE("dns config: a per-target resolve is refused", "[netprobe][config][dns]")
{
    using Catch::Matchers::Message;
    auto d = make_dns_stream("dns.example");
    d.target->config_set<visor::Configurable::StringList>("resolve", {"dns.example:53:127.0.0.1"});
    CHECK_THROWS_MATCHES(d.stream->start(), visor::ConfigException, Message("target 'resolver' has 'resolve', which is not supported for test_type 'dns'"));
}

TEST_CASE("dns config: an ip_version that a literal target does not match is refused", "[netprobe][config][dns]")
{
    using Catch::Matchers::Message;
    {
        auto d = make_dns_stream("127.0.0.1");
        d.target->config_set<uint64_t>("ip_version", 6);
        CHECK_THROWS_MATCHES(d.stream->start(), visor::ConfigException, Message("target 127.0.0.1 is IPv4 but ip_version is set to 6"));
    }
    {
        auto d = make_dns_stream("::1");
        d.target->config_set<uint64_t>("ip_version", 4);
        CHECK_THROWS_MATCHES(d.stream->start(), visor::ConfigException, Message("target ::1 is IPv6 but ip_version is set to 4"));
    }
    {
        auto d = make_dns_stream("localhost");
        d.target->config_set<uint64_t>("ip_version", 5);
        CHECK_THROWS_MATCHES(d.stream->start(), visor::ConfigException, Message("ip_version must be 4 or 6"));
    }
}

namespace {
// What a stub resolver sends back for a query: the datagrams, in order.
using DnsResponder = std::function<std::vector<std::string>(const std::string &query)>;

// The reply to `query`: its transaction ID, its question (or `name` in its place) in `qclass`, `rcode`, and an A
// record when `answer`. Empty when the query has no question.
std::string dns_reply(const std::string &query, uint8_t rcode = 0, bool answer = true, std::optional<std::string> name = std::nullopt,
    pcpp::DnsClass qclass = pcpp::DNS_CLASS_IN)
{
    // a detached pcpp::DnsLayer owns its buffer and delete[]s it
    auto buf = std::make_unique<uint8_t[]>(query.size());
    std::memcpy(buf.get(), query.data(), query.size());
    pcpp::DnsLayer q(buf.release(), query.size(), nullptr, nullptr);
    auto *question = q.getFirstQuery();
    if (!question) {
        return std::string();
    }
    auto qname = name.value_or(question->getName());
    pcpp::DnsLayer r;
    r.getDnsHeader()->queryOrResponse = 1;
    r.getDnsHeader()->recursionDesired = 1;
    r.getDnsHeader()->recursionAvailable = 1;
    r.getDnsHeader()->responseCode = rcode;
    r.addQuery(qname, question->getDnsType(), qclass);
    if (answer) {
        pcpp::IPv4DnsResourceData address(std::string("192.0.2.1"));
        r.addAnswer(qname, pcpp::DNS_TYPE_A, pcpp::DNS_CLASS_IN, 60, &address);
    }
    std::string out(reinterpret_cast<const char *>(r.getData()), r.getDataLen());
    out[0] = query[0];
    out[1] = query[1];
    return out;
}

// a reply to `query` of only the header: its transaction ID, `rcode`, and no question
std::string dns_header_reply(const std::string &query, uint8_t rcode)
{
    std::string reply = query.substr(0, 12);
    // QR and RD, then RA and the rcode
    reply[2] = static_cast<char>(0x81);
    reply[3] = static_cast<char>(0x80 | rcode);
    // QDCOUNT, ANCOUNT, NSCOUNT and ARCOUNT
    std::fill(reply.begin() + 4, reply.end(), '\0');
    return reply;
}

// the reply with its flags' first byte changed: QR is 0x80, TC 0x02
std::string with_flags(std::string reply, uint8_t set, uint8_t clear = 0)
{
    reply[2] = static_cast<char>((static_cast<uint8_t>(reply[2]) | set) & ~clear);
    return reply;
}

// `reply` with the zone's SOA record added to its authority section, as an NXDOMAIN carries it
std::string with_soa_authority(const std::string &reply)
{
    auto buf = std::make_unique<uint8_t[]>(reply.size());
    std::memcpy(buf.get(), reply.data(), reply.size());
    pcpp::DnsLayer r(buf.release(), reply.size(), nullptr, nullptr);
    // ns.example.com and hostmaster.example.com, label by label, then the serial, refresh, retry, expire and minimum
    std::string rdata;
    for (std::string label : {"ns", "example", "com", "", "hostmaster", "example", "com", ""}) {
        rdata += static_cast<char>(label.size());
        rdata += label;
    }
    rdata.append(20, '\x01');
    pcpp::GenericDnsResourceData soa(reinterpret_cast<const uint8_t *>(rdata.data()), rdata.size());
    r.addAuthority("example.com", pcpp::DNS_TYPE_SOA, pcpp::DNS_CLASS_IN, 3600, &soa);
    return std::string(reinterpret_cast<const char *>(r.getData()), r.getDataLen());
}

sockaddr_storage socket_address_of(const std::string &ip, unsigned int port)
{
    sockaddr_storage addr{};
    if (uv_ip4_addr(ip.c_str(), static_cast<int>(port), reinterpret_cast<sockaddr_in *>(&addr)) != 0) {
        uv_ip6_addr(ip.c_str(), static_cast<int>(port), reinterpret_cast<sockaddr_in6 *>(&addr));
    }
    return addr;
}

// A UDP resolver stub on ip:port of `loop` that sends back what `respond` returns for each query, from `sender`
// when set, and calls `on_query` first. Null when it cannot bind.
std::shared_ptr<uvw::udp_handle> dns_stub(const std::shared_ptr<uvw::loop> &loop, const std::string &ip, unsigned int port, DnsResponder respond, std::function<void()> on_query,
    std::shared_ptr<uvw::udp_handle> sender = nullptr)
{
    auto stub = loop->resource<uvw::udp_handle>();
    auto addr = socket_address_of(ip, port);
    if (stub->bind(reinterpret_cast<const sockaddr &>(addr)) != 0) {
        stub->close();
        return nullptr;
    }
    stub->on<uvw::udp_data_event>([respond, on_query, sender](const uvw::udp_data_event &event, uvw::udp_handle &handle) {
        on_query();
        auto to = socket_address_of(event.sender.ip, event.sender.port);
        auto &from = sender ? *sender : handle;
        for (auto reply : respond(std::string(event.data.get(), event.length))) {
            uv_buf_t buf = uv_buf_init(reply.data(), static_cast<unsigned int>(reply.size()));
            uv_udp_try_send(from.raw(), &buf, 1, reinterpret_cast<const sockaddr *>(&to));
        }
    });
    stub->recv();
    return stub;
}

struct DnsProbeSetup {
    // the stub's address, and the probe's target unless host_name or target_ip is set
    std::string ip{"127.0.0.1"};
    std::optional<std::string> target_ip;
    // none: nothing listens on the target's port
    std::optional<DnsResponder> respond;
    std::string host_name;
    std::optional<bool> force_ipv6;
    std::string qname{"example.com"};
    std::string qtype{"A"};
    int attempts{3};
    uint64_t interval_msec{100};
    uint64_t timeout_msec{40};
    // the loop is blocked for 30 ms just before that tick of the probe (the first is 1)
    std::optional<int> block_tick;
    // the loop is blocked for this long once the stub has replied, before the probe reads the reply
    std::optional<unsigned int> block_after_query_ms;
    // the stub replies from a second socket on its address, so from another port
    bool reply_from_other_port{false};
    // the probe is stopped inside the callback of its last outcome, rather than from the loop after it
    bool stop_in_callback{false};
};

struct DnsProbeRun {
    bool bound{true};
    // in order: "Q" for each query the stub got, and each of the probe's outcomes: "R<rcode>" for a result that
    // parsed, "P" for one that did not, "F<error>" for a failure
    std::vector<std::string> events;
    // how long the youngest attempt reported as timed out had been running, in ms, from when the stub got its
    // query: the stub reads it after the probe starts the attempt's clock, so this can be a few ms short
    int64_t youngest_timeout_ms{-1};
    uint64_t max_rtt_us{0};
    // every query the stub got, including any after the last outcome
    int queries{0};
    int left_open{0};
    int loop_close{0};
};

std::string error_name(ErrorType error)
{
    switch (error) {
    case ErrorType::Timeout:
        return "timeout";
    case ErrorType::SocketError:
        return "socket";
    case ErrorType::DnsLookupFailure:
        return "lookup";
    case ErrorType::InvalidIp:
        return "invalid_ip";
    case ErrorType::ConnectFailure:
        return "connect";
    }
    return "unknown";
}

// Runs a DNS probe on its own loop against a stub, or a closed port, until it has reported `attempts` outcomes (or
// for 3 s at most), stops it, then counts the handles it left open before closing them so the loop can close.
DnsProbeRun run_dns_probe(const DnsProbeSetup &setup)
{
    DnsProbeRun run;
    auto loop = uvw::loop::create();
    steady_clock::time_point last_query;
    std::shared_ptr<uvw::udp_handle> stub;
    std::shared_ptr<uvw::udp_handle> other;
    unsigned int port;
    int outcomes = 0;
    if (setup.respond) {
        if (setup.reply_from_other_port) {
            other = loop->resource<uvw::udp_handle>();
            auto addr = socket_address_of(setup.ip, 0);
            REQUIRE(other->bind(reinterpret_cast<const sockaddr &>(addr)) == 0);
        }
        // a tick that reports a timeout starts the next attempt, which the stop then cuts short: its query is not
        // recorded, while any outcome past the last is
        stub = dns_stub(
            loop, setup.ip, 0, *setup.respond, [&run, &last_query, &outcomes, &setup, &loop] {
                ++run.queries;
                if (outcomes < setup.attempts) {
                    run.events.push_back("Q");
                    last_query = steady_clock::now();
                }
                if (setup.block_after_query_ms) {
                    // runs with the loop's next timers, after this reply is sent and before the probe can read it
                    auto block = loop->resource<uvw::timer_handle>();
                    block->on<uvw::timer_event>([ms = *setup.block_after_query_ms](const auto &, auto &timer) {
                        uv_sleep(ms);
                        timer.close();
                    });
                    block->start(uvw::timer_handle::time{0}, uvw::timer_handle::time{0});
                }
            },
            other);
        if (!stub) {
            run.bound = false;
            loop->run();
            loop->close();
            return run;
        }
        port = stub->sock().port;
    } else {
        // a port nothing listens on: bind one to learn a free port, then release it
        auto free_port = loop->resource<uvw::udp_handle>();
        auto addr = socket_address_of(setup.ip, 0);
        if (free_port->bind(reinterpret_cast<const sockaddr &>(addr)) != 0) {
            run.bound = false;
        }
        port = free_port->sock().port;
        free_port->close();
        loop->run();
        if (!run.bound) {
            loop->close();
            return run;
        }
    }

    std::unique_ptr<DnsProbe> probe;
    auto stop = loop->resource<uvw::timer_handle>();
    stop->on<uvw::timer_event>([&probe, &stub, &other](const auto &, auto &timer) {
        probe->stop();
        if (stub) {
            stub->close();
        }
        if (other) {
            other->close();
        }
        timer.close();
    });
    stop->start(uvw::timer_handle::time{3000}, uvw::timer_handle::time{0});

    // the stop comes from the loop rather than from inside the probe's callback, as NetProbeInputStream's does,
    // unless stop_in_callback
    auto outcome = [&run, &outcomes, &stop, &setup, &probe](std::string event) {
        run.events.push_back(std::move(event));
        if (++outcomes == setup.attempts) {
            if (setup.stop_in_callback) {
                probe->stop();
            }
            // after a stop in the callback, the stub has time to get any query the probe sends after it: 100 ms on
            // a loop clock that can lag by as long as the loop was blocked
            stop->start(uvw::timer_handle::time{setup.stop_in_callback ? 100u : 0u}, uvw::timer_handle::time{0});
        }
    };
    probe = std::make_unique<DnsProbe>(0, "resolver", setup.host_name.empty() ? pcpp::IPAddress(setup.target_ip.value_or(setup.ip)) : pcpp::IPAddress(), setup.host_name, port,
        setup.qname, setup.qtype,
        [&run, &outcome](uint8_t rcode, bool parse_ok, uint64_t rtt_us, const std::string &, timespec) {
            run.max_rtt_us = std::max(run.max_rtt_us, rtt_us);
            outcome(parse_ok ? "R" + std::to_string(rcode) : "P");
        },
        setup.force_ipv6);
    probe->set_configs(setup.interval_msec, setup.timeout_msec, 1, 0, 0);
    probe->set_callbacks(
        [](pcpp::Packet &, TestType, const std::string &, timespec) {},
        [](pcpp::Packet &, TestType, const std::string &, timespec) {},
        [&run, &outcome, &last_query](ErrorType error, TestType type, const std::string &) {
            CHECK(type == TestType::DNS);
            if (error == ErrorType::Timeout) {
                auto age = duration_cast<milliseconds>(steady_clock::now() - last_query).count();
                if (run.youngest_timeout_ms < 0 || age < run.youngest_timeout_ms) {
                    run.youngest_timeout_ms = age;
                }
            }
            outcome("F" + error_name(error));
        });

    if (setup.block_tick) {
        // ticks with the probe and is started before it, so it runs first in the same pass of the loop's timers
        auto block = loop->resource<uvw::timer_handle>();
        block->on<uvw::timer_event>([ticks = 0, tick = *setup.block_tick](const auto &, auto &timer) mutable {
            if (++ticks == tick) {
                uv_sleep(30);
                timer.close();
            }
        });
        block->start(uvw::timer_handle::time{0}, uvw::timer_handle::time{setup.interval_msec});
    }
    REQUIRE(probe->start(loop));
    loop->run();

    loop->walk([&run](auto &handle) {
        if (!handle.closing()) {
            ++run.left_open;
            handle.close();
        }
    });
    loop->run();
    run.loop_close = loop->close();
    return run;
}

// each attempt: the stub's query, then one outcome
std::vector<std::string> each_attempt(const std::vector<std::string> &per_attempt, int attempts = 3)
{
    std::vector<std::string> events;
    for (int i = 0; i < attempts; ++i) {
        events.insert(events.end(), per_attempt.begin(), per_attempt.end());
    }
    return events;
}

void check_closed(const DnsProbeRun &run)
{
    CHECK(run.left_open == 0);
    CHECK(run.loop_close == 0);
}
}

TEST_CASE("dns probe: a NOERROR answer is a result with rcode 0", "[netprobe][dns]")
{
    DnsProbeSetup setup;
    setup.respond = [](const std::string &q) { return std::vector<std::string>{dns_reply(q)}; };
    auto run = run_dns_probe(setup);
    CHECK(run.events == each_attempt({"Q", "R0"}));
    CHECK(run.max_rtt_us < 40000);
    check_closed(run);
}

TEST_CASE("dns probe: an NXDOMAIN answer is a result with rcode 3", "[netprobe][dns]")
{
    DnsProbeSetup setup;
    setup.respond = [](const std::string &q) { return std::vector<std::string>{dns_reply(q, 3, false)}; };
    auto run = run_dns_probe(setup);
    CHECK(run.events == each_attempt({"Q", "R3"}));
    check_closed(run);
}

TEST_CASE("dns probe: an NXDOMAIN with the zone's SOA in its authority section is a result with rcode 3", "[netprobe][dns]")
{
    SECTION("the SOA parses")
    {
        DnsProbeSetup setup;
        setup.respond = [](const std::string &q) { return std::vector<std::string>{with_soa_authority(dns_reply(q, 3, false))}; };
        auto run = run_dns_probe(setup);
        CHECK(run.events == each_attempt({"Q", "R3"}));
        check_closed(run);
    }
    SECTION("more authority records declared than present do not parse")
    {
        DnsProbeSetup setup;
        setup.respond = [](const std::string &q) {
            auto reply = with_soa_authority(dns_reply(q, 3, false));
            reply[9] = 2;
            return std::vector<std::string>{reply};
        };
        auto run = run_dns_probe(setup);
        CHECK(run.events == each_attempt({"Q", "P"}));
        check_closed(run);
    }
}

TEST_CASE("dns probe: start() refuses a probe with neither an address nor a host name, and a second start", "[netprobe][dns]")
{
    auto loop = uvw::loop::create();
    auto ignore = [](uint8_t, bool, uint64_t, const std::string &, timespec) {};
    DnsProbe nowhere(0, "resolver", pcpp::IPAddress(), std::string(), 53, "example.com", "A", ignore);
    CHECK_FALSE(nowhere.start(loop));
    DnsProbe nowhere_v6(0, "resolver", pcpp::IPAddress(std::string("::")), std::string(), 53, "example.com", "A", ignore);
    CHECK_FALSE(nowhere_v6.start(loop));

    DnsProbe probe(0, "resolver", pcpp::IPAddress(std::string("127.0.0.1")), std::string(), 53, "example.com", "A", ignore);
    probe.set_configs(60000, 100, 1, 0, 0);
    REQUIRE(probe.start(loop));
    CHECK_FALSE(probe.start(loop));
    probe.stop();
    loop->run();
    CHECK(loop->close() == 0);
}

TEST_CASE("dns probe: a reply with another transaction ID is ignored, and the right one after it is the result", "[netprobe][dns]")
{
    DnsProbeSetup setup;
    setup.respond = [](const std::string &q) {
        auto wrong = dns_reply(q, 2);
        wrong[1] = static_cast<char>(wrong[1] ^ 0x01);
        return std::vector<std::string>{wrong, dns_reply(q)};
    };
    auto run = run_dns_probe(setup);
    CHECK(run.events == each_attempt({"Q", "R0"}));
    check_closed(run);
}

TEST_CASE("dns probe: a reply to another question is ignored, so the attempt times out", "[netprobe][dns]")
{
    DnsProbeSetup setup;
    setup.respond = [](const std::string &q) { return std::vector<std::string>{dns_reply(q, 0, true, std::string("example.net"))}; };
    auto run = run_dns_probe(setup);
    CHECK(run.events == each_attempt({"Q", "Ftimeout"}));
    check_closed(run);
}

TEST_CASE("dns probe: a reply to the question in another class is ignored, so the attempt times out", "[netprobe][dns]")
{
    DnsProbeSetup setup;
    setup.respond = [](const std::string &q) { return std::vector<std::string>{dns_reply(q, 0, true, std::nullopt, pcpp::DNS_CLASS_CH)}; };
    auto run = run_dns_probe(setup);
    CHECK(run.events == each_attempt({"Q", "Ftimeout"}));
    check_closed(run);
}

TEST_CASE("dns probe: an error reply with only the header is a result with its rcode, but a NOERROR one is ignored", "[netprobe][dns]")
{
    SECTION("REFUSED without the question")
    {
        DnsProbeSetup setup;
        setup.respond = [](const std::string &q) { return std::vector<std::string>{dns_header_reply(q, 5)}; };
        auto run = run_dns_probe(setup);
        CHECK(run.events == each_attempt({"Q", "R5"}));
        check_closed(run);
    }
    SECTION("NOERROR without the question")
    {
        DnsProbeSetup setup;
        setup.respond = [](const std::string &q) { return std::vector<std::string>{dns_header_reply(q, 0)}; };
        auto run = run_dns_probe(setup);
        CHECK(run.events == each_attempt({"Q", "Ftimeout"}));
        check_closed(run);
    }
    SECTION("REFUSED with another question")
    {
        DnsProbeSetup setup;
        setup.respond = [](const std::string &q) { return std::vector<std::string>{dns_reply(q, 5, false, std::string("example.net"))}; };
        auto run = run_dns_probe(setup);
        CHECK(run.events == each_attempt({"Q", "Ftimeout"}));
        check_closed(run);
    }
}

TEST_CASE("dns probe: a reply from another port of the resolver's address is ignored, so the attempt times out", "[netprobe][dns]")
{
    // the attempt's socket is connected, so the kernel drops the reply
    DnsProbeSetup setup;
    setup.respond = [](const std::string &q) { return std::vector<std::string>{dns_reply(q)}; };
    setup.reply_from_other_port = true;
    auto run = run_dns_probe(setup);
    CHECK(run.events == each_attempt({"Q", "Ftimeout"}));
    check_closed(run);
}

TEST_CASE("dns probe: a datagram that is not a response, or is shorter than a DNS header, is ignored", "[netprobe][dns]")
{
    // the 11-byte datagram would fail the later checks too, so this shows it is ignored, not that the length check
    // is what drops it
    DnsProbeSetup setup;
    setup.respond = [](const std::string &q) {
        return std::vector<std::string>{with_flags(dns_reply(q, 2), 0, 0x80), q.substr(0, 11), dns_reply(q)};
    };
    auto run = run_dns_probe(setup);
    CHECK(run.events == each_attempt({"Q", "R0"}));
    check_closed(run);
}

TEST_CASE("dns probe: the question echoed in another case is a match", "[netprobe][dns]")
{
    DnsProbeSetup setup;
    setup.respond = [](const std::string &q) { return std::vector<std::string>{dns_reply(q, 0, true, std::string("EXAMPLE.Com"))}; };
    auto run = run_dns_probe(setup);
    CHECK(run.events == each_attempt({"Q", "R0"}));
    check_closed(run);
}

TEST_CASE("dns probe: a second reply to the same query is not a second result", "[netprobe][dns]")
{
    DnsProbeSetup setup;
    setup.respond = [](const std::string &q) { return std::vector<std::string>{dns_reply(q), dns_reply(q, 2)}; };
    auto run = run_dns_probe(setup);
    CHECK(run.events == each_attempt({"Q", "R0"}));
    check_closed(run);
}

TEST_CASE("dns probe: a truncated reply (TC) is a result with its rcode, though its answer is cut", "[netprobe][dns]")
{
    DnsProbeSetup setup;
    setup.respond = [](const std::string &q) {
        auto cut = with_flags(dns_reply(q), 0x02);
        cut.resize(cut.size() - 2);
        return std::vector<std::string>{cut};
    };
    auto run = run_dns_probe(setup);
    CHECK(run.events == each_attempt({"Q", "R0"}));
    check_closed(run);
}

TEST_CASE("dns probe: a reply whose declared answer does not parse is a result that did not parse", "[netprobe][dns]")
{
    SECTION("an answer cut short")
    {
        DnsProbeSetup setup;
        setup.respond = [](const std::string &q) {
            auto cut = dns_reply(q);
            cut.resize(cut.size() - 2);
            return std::vector<std::string>{cut};
        };
        auto run = run_dns_probe(setup);
        CHECK(run.events == each_attempt({"Q", "P"}));
        check_closed(run);
    }
    SECTION("more answers declared than present")
    {
        DnsProbeSetup setup;
        setup.respond = [](const std::string &q) {
            auto reply = dns_reply(q);
            reply[7] = 2;
            return std::vector<std::string>{reply};
        };
        auto run = run_dns_probe(setup);
        CHECK(run.events == each_attempt({"Q", "P"}));
        check_closed(run);
    }
}

TEST_CASE("dns probe: no reply is one timeout for each attempt, once it has run for the timeout", "[netprobe][dns]")
{
    DnsProbeSetup setup;
    setup.respond = [](const std::string &) { return std::vector<std::string>{}; };
    auto run = run_dns_probe(setup);
    CHECK(run.events == each_attempt({"Q", "Ftimeout"}));
    CHECK(run.youngest_timeout_ms >= 40 - 5);
    check_closed(run);
}

TEST_CASE("dns probe: an attempt the next tick finds waiting gets its whole timeout and one outcome", "[netprobe][dns]")
{
    // with the timeout as long as the interval, the next tick comes with the timeout, and after the blocked tick
    // the attempt starts 30 ms late, so the next tick finds it waiting before its timeout
    DnsProbeSetup setup;
    setup.respond = [](const std::string &) { return std::vector<std::string>{}; };
    setup.interval_msec = 50;
    setup.timeout_msec = 50;
    setup.attempts = 5;
    setup.block_tick = 2;
    auto run = run_dns_probe(setup);
    CHECK(run.events == each_attempt({"Q", "Ftimeout"}, 5));
    // an attempt cut short by the 30 ms the loop was blocked would show about 20 ms
    CHECK(run.youngest_timeout_ms >= 50 - 5);
    check_closed(run);
}

TEST_CASE("dns probe: a reply read after the timeout, behind a blocked loop, is a timeout", "[netprobe][dns]")
{
    // the stub replies at once, and the loop is blocked for 60 ms, past the 40 ms timeout, before the probe reads it
    DnsProbeSetup setup;
    setup.respond = [](const std::string &q) { return std::vector<std::string>{dns_reply(q)}; };
    setup.block_after_query_ms = 60;
    auto run = run_dns_probe(setup);
    CHECK(run.events == each_attempt({"Q", "Ftimeout"}));
    check_closed(run);
}

TEST_CASE("dns probe: a probe stopped by the callback that took its last timeout starts no attempt after it", "[netprobe][dns]")
{
    // the loop is blocked just before the second tick, which so finds the first attempt past its timeout and takes it
    // before the timeout timer does; that timeout's callback stops the probe
    DnsProbeSetup setup;
    setup.respond = [](const std::string &) { return std::vector<std::string>{}; };
    setup.interval_msec = 50;
    setup.timeout_msec = 50;
    setup.attempts = 1;
    setup.block_tick = 2;
    setup.stop_in_callback = true;
    auto run = run_dns_probe(setup);
    CHECK(run.events == std::vector<std::string>{"Q", "Ftimeout"});
    CHECK(run.queries == 1);
    check_closed(run);
}

TEST_CASE("dns probe: an address the socket cannot connect to is a connect failure", "[netprobe][dns]")
{
    // a link-local address with no interface: connect() refuses it (EINVAL on Linux, EHOSTUNREACH on macOS), so
    // nothing is sent
    DnsProbeSetup setup;
    setup.target_ip = "fe80::dead:beef";
    auto run = run_dns_probe(setup);
    REQUIRE(run.bound);
    CHECK(run.events == each_attempt({"Fconnect"}));
    check_closed(run);
}

TEST_CASE("dns probe: a closed port is a connect failure", "[netprobe][dns]")
{
#ifdef _WIN32
    SKIP("libuv on Windows drops the ICMP port unreachable, so a closed port times out");
#endif
    // the attempt's socket is connected, so the ICMP port unreachable comes back to it as ECONNREFUSED
    DnsProbeSetup setup;
    auto run = run_dns_probe(setup);
    REQUIRE(run.bound);
    CHECK(run.events == each_attempt({"Fconnect"}));
    check_closed(run);
}

TEST_CASE("dns probe: a closed port on an IPv6 resolver is a connect failure", "[netprobe][dns][ipv6]")
{
#ifdef _WIN32
    SKIP("libuv on Windows drops the ICMP port unreachable, so a closed port times out");
#endif
    DnsProbeSetup setup;
    setup.ip = "::1";
    auto run = run_dns_probe(setup);
    if (!run.bound) {
        SKIP("this host has no IPv6 loopback");
    }
    CHECK(run.events == each_attempt({"Fconnect"}));
    check_closed(run);
}

namespace {
// Whether the system resolver fails to resolve `name`, or none when it has not answered within `bound`. The lookup
// runs on a thread of its own, left behind if it hangs.
std::optional<bool> lookup_fails_within(const std::string &name, milliseconds bound)
{
    auto failed = std::make_shared<std::promise<bool>>();
    auto result = failed->get_future();
    std::thread([name, failed] {
        addrinfo *info = nullptr;
        int rc = getaddrinfo(name.c_str(), nullptr, nullptr, &info);
        if (info) {
            freeaddrinfo(info);
        }
        failed->set_value(rc != 0);
    }).detach();
    if (result.wait_for(bound) != std::future_status::ready) {
        return std::nullopt;
    }
    return result.get();
}
}

TEST_CASE("dns probe: a host name that does not resolve is a lookup failure", "[netprobe][dns]")
{
    // a .invalid name never resolves (RFC 6761)
    const std::string name = "netprobe-dns-test.invalid";
    auto fails = lookup_fails_within(name, 500ms);
    if (!fails) {
        SKIP("the system resolver did not answer for a .invalid name within 500 ms");
    }
    if (!*fails) {
        SKIP("the system resolver resolves a .invalid name");
    }
    DnsProbeSetup setup;
    setup.host_name = name;
    setup.force_ipv6 = false;
    auto run = run_dns_probe(setup);
    REQUIRE(run.bound);
    CHECK(run.events == each_attempt({"Flookup"}));
    check_closed(run);
}

TEST_CASE("dns probe: an IPv6 resolver", "[netprobe][dns][ipv6]")
{
    DnsProbeSetup setup;
    setup.ip = "::1";
    setup.qtype = "AAAA";
    setup.respond = [](const std::string &q) { return std::vector<std::string>{dns_reply(q)}; };
    auto run = run_dns_probe(setup);
    if (!run.bound) {
        SKIP("this host has no IPv6 loopback");
    }
    CHECK(run.events == each_attempt({"Q", "R0"}));
    check_closed(run);
}

TEST_CASE("dns probe: a resolver by name, with ip_version 4", "[netprobe][dns]")
{
    DnsProbeSetup setup;
    setup.host_name = "localhost";
    setup.force_ipv6 = false;
    setup.respond = [](const std::string &q) { return std::vector<std::string>{dns_reply(q)}; };
    auto run = run_dns_probe(setup);
    CHECK(run.events == each_attempt({"Q", "R0"}));
    check_closed(run);
}

TEST_CASE("dns probe: the root", "[netprobe][dns]")
{
    DnsProbeSetup setup;
    setup.qname = ".";
    setup.qtype = "NS";
    setup.respond = [](const std::string &q) { return std::vector<std::string>{dns_reply(q, 0, false)}; };
    auto run = run_dns_probe(setup);
    CHECK(run.events == each_attempt({"Q", "R0"}));
    check_closed(run);
}

namespace {
// A stub resolver on its own loop and thread, for a stream whose loop runs on another.
struct ThreadedDnsStub {
    std::shared_ptr<uvw::loop> loop{uvw::loop::create()};
    std::shared_ptr<uvw::udp_handle> stub;
    std::shared_ptr<uvw::async_handle> async;
    std::thread thread;
    std::atomic<int> queries{0};
    // read before the stub's loop runs on its thread
    unsigned int port{0};

    bool start(const std::string &ip, unsigned int bind_port, DnsResponder respond)
    {
        stub = dns_stub(loop, ip, bind_port, std::move(respond), [this] { ++queries; });
        async = loop->resource<uvw::async_handle>();
        async->on<uvw::async_event>([this](const auto &, auto &handle) {
            if (stub) {
                stub->close();
            }
            handle.close();
        });
        if (!stub) {
            return false;
        }
        port = stub->sock().port;
        thread = std::thread([this] { loop->run(); });
        return true;
    }

    ~ThreadedDnsStub()
    {
        if (thread.joinable()) {
            async->send();
            thread.join();
        } else {
            async->close();
            loop->run();
        }
        loop->close();
    }
};

json run_dns_stream(std::optional<unsigned int> port)
{
    NetProbeInputStream stream{"netprobe-dns-e2e"};
    stream.config_set("test_type", "dns");
    stream.config_set("qname", std::string("example.com."));
    stream.config_set<uint64_t>("interval_msec", 200);
    stream.config_set<uint64_t>("timeout_msec", 150);
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", std::string("127.0.0.1"));
    if (port) {
        target->config_set<uint64_t>("port", *port);
    }
    targets->config_set<std::shared_ptr<visor::Configurable>>("resolver", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto *proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler handler{"netprobe-dns-e2e", proxy, &c};

    handler.start();
    stream.start();
    std::this_thread::sleep_for(750ms);
    stream.stop();
    handler.stop();

    json j;
    handler.metrics()->bucket(0)->to_json(j);
    return j;
}
}

TEST_CASE("dns e2e: a stream's answers reach the handler as attempts, successes and rcodes", "[netprobe][dns][e2e]")
{
    ThreadedDnsStub stub;
    REQUIRE(stub.start("127.0.0.1", 0, [](const std::string &q) { return std::vector<std::string>{dns_reply(q)}; }));

    auto j = run_dns_stream(stub.port);
    REQUIRE(j["targets"].contains("resolver"));
    auto &t = j["targets"]["resolver"];
    CHECK(t["attempts"].get<int>() >= 3);
    CHECK(t["successes"] == t["attempts"]);
    CHECK(t["dns_response_failures"] == 0);
    // every query sent has its outcome, but for one that stop() cut short
    CHECK(stub.queries >= t["attempts"].get<int>());
    CHECK(stub.queries <= t["attempts"].get<int>() + 1);
    REQUIRE(t["top_rcodes"].size() == 1);
    CHECK(t["top_rcodes"][0]["name"] == "NOERROR");
}

TEST_CASE("dns e2e: a target with no port queries port 53", "[netprobe][dns][e2e]")
{
    ThreadedDnsStub stub;
    if (!stub.start("127.0.0.1", 53, [](const std::string &q) { return std::vector<std::string>{dns_reply(q, 3, false)}; })) {
        SKIP("this host does not let the test bind 127.0.0.1:53");
    }

    auto j = run_dns_stream(std::nullopt);
    auto &t = j["targets"]["resolver"];
    CHECK(t["attempts"].get<int>() >= 3);
    CHECK(t["successes"] == 0);
    CHECK(t["dns_response_failures"] == t["attempts"]);
    CHECK(stub.queries >= t["attempts"].get<int>());
}
