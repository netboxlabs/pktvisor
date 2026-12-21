#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers.hpp>
#include <catch2/catch_test_visor.hpp>
#include <catch2/otel_helpers.hpp>

#include <atomic>
#include <functional>
#include <set>
#include <sstream>
#include <thread>

#ifdef __GNUC__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#pragma GCC diagnostic ignored "-Wold-style-cast"
#pragma GCC diagnostic ignored "-Wzero-as-null-pointer-constant"
#endif
#include <pcapplusplus/IcmpLayer.h>
#include <pcapplusplus/IcmpV6Layer.h>
#ifdef __GNUC__
#pragma GCC diagnostic pop
#endif

#include "NetProbeInputStream.h"
#include "NetProbeStreamHandler.h"

using namespace visor::handler::netprobe;
using namespace visor::input::netprobe;
using namespace std::chrono;
using namespace nlohmann;

namespace {

// Holds the boilerplate needed to construct a NetProbeStreamHandler so that the
// metrics manager's `_groups` bitset is initialized. `start()` is what calls
// process_groups() which in turn calls _metrics->configure_groups(&_groups);
// without it, `group_enabled()` dereferences a null pointer and segfaults.
struct UnitFixture {
    visor::Config c;
    NetProbeInputStream stream{"netprobe-unit"};
    visor::InputEventProxy *proxy;
    std::unique_ptr<NetProbeStreamHandler> handler;

    explicit UnitFixture(uint64_t num_periods = 1, std::shared_ptr<const visor::TargetAttributes> target_attributes = nullptr)
    {
        c.config_set<uint64_t>("num_periods", num_periods);
        proxy = stream.add_event_proxy(c);
        handler = std::make_unique<NetProbeStreamHandler>("netprobe-unit", proxy, &c);
        // as a policy load does, before the handler starts
        if (target_attributes) {
            handler->set_target_attributes(target_attributes);
        }
        handler->start();
    }

    ~UnitFixture()
    {
        handler->stop();
    }

    NetProbeMetricsManager *manager() { return const_cast<NetProbeMetricsManager *>(handler->metrics()); }
};

// Same as UnitFixture but enables the "quantiles" group (needed for response_size_bytes,
// which is fed under group::NetProbeMetrics::Quantiles).
struct QuantilesFixture {
    visor::Config c;
    NetProbeInputStream stream;
    visor::InputEventProxy *proxy;
    std::unique_ptr<NetProbeStreamHandler> handler;

    explicit QuantilesFixture(const std::string &name, uint64_t num_periods = 1, const visor::Configurable::StringList &disable = {})
        : stream(name)
    {
        c.config_set<uint64_t>("num_periods", num_periods);
        proxy = stream.add_event_proxy(c);
        handler = std::make_unique<NetProbeStreamHandler>(name, proxy, &c);
        handler->config_set<visor::Configurable::StringList>("enable", {"quantiles"});
        if (!disable.empty()) {
            handler->config_set<visor::Configurable::StringList>("disable", disable);
        }
        handler->start();
    }

    ~QuantilesFixture()
    {
        handler->stop();
    }

    NetProbeMetricsManager *manager() { return const_cast<NetProbeMetricsManager *>(handler->metrics()); }
};

// A handler started with the given metric groups enabled, and disabled when `disable` is not empty.
struct GroupsFixture {
    visor::Config c;
    NetProbeInputStream stream{"netprobe-groups"};
    visor::InputEventProxy *proxy;
    std::unique_ptr<NetProbeStreamHandler> handler;

    explicit GroupsFixture(const visor::Configurable::StringList &enable, const visor::Configurable::StringList &disable = {}, uint64_t num_periods = 1)
    {
        c.config_set<uint64_t>("num_periods", num_periods);
        proxy = stream.add_event_proxy(c);
        handler = std::make_unique<NetProbeStreamHandler>("netprobe-groups", proxy, &c);
        handler->config_set<visor::Configurable::StringList>("enable", enable);
        if (!disable.empty()) {
            handler->config_set<visor::Configurable::StringList>("disable", disable);
        }
        handler->start();
    }

    ~GroupsFixture()
    {
        handler->stop();
    }

    NetProbeMetricsManager *manager() { return const_cast<NetProbeMetricsManager *>(handler->metrics()); }
};

// The availability group alone, as a policy that wants the fewest series sets it.
struct AvailabilityFixture : GroupsFixture {
    explicit AvailabilityFixture(uint64_t num_periods = 1)
        : GroupsFixture({"availability"}, {"counters", "histograms"}, num_periods)
    {
    }
};

enum class Path {
    Send,
    Recv
};

// Pass an ICMP layer through the input's event proxy wrapped in a Packet, as PingProbe does: Send
// carries a probe's own request, Recv whatever the shared ping receiver read. The receiver hands
// each packet to every probe in turn, under that probe's target name.
void emit_ping(visor::InputEventProxy *proxy, Path path, pcpp::Layer &layer, timespec stamp,
    const std::vector<std::string> &targets = {"lo"})
{
    auto *netprobe_proxy = static_cast<NetProbeInputEventProxy *>(proxy);
    pcpp::Packet packet;
    packet.addLayer(&layer);
    for (const auto &target : targets) {
        if (path == Path::Send) {
            netprobe_proxy->probe_send_cb(packet, TestType::Ping, target, stamp);
        } else {
            netprobe_proxy->probe_recv_cb(packet, TestType::Ping, target, stamp);
        }
    }
}

}

TEST_CASE("Net Probe ping tests", "[netprobe][ping]")
{
    // Requires raw-socket privileges + external network and only asserts
    // attempts >= 0 (always true). Bus-errors in CI; the unit tests below
    // cover the same code paths deterministically.
    SKIP("requires raw-socket privileges and external network");
    NetProbeInputStream stream{"net-probe-test"};
    stream.config_set("test_type", "ping");
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", "localhost");
    targets->config_set<std::shared_ptr<visor::Configurable>>("my_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto stream_proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler netprobe_handler{"net-probe-test", stream_proxy, &c};

    netprobe_handler.start();
    stream.start();
    std::this_thread::sleep_for(1s);
    netprobe_handler.stop();
    stream.stop();

    auto event_data = netprobe_handler.metrics()->bucket(0)->event_data_locked();

    CHECK(netprobe_handler.metrics()->current_periods() == 1);
    CHECK(netprobe_handler.metrics()->bucket(0)->period_length() >= 1);

    json j;
    netprobe_handler.metrics()->bucket(0)->to_json(j);

    CHECK(j["targets"]["my_target"]["attempts"] >= 0);
}

TEST_CASE("NetProbe handler refuses a transaction TTL of 0", "[netprobe][unit]")
{
    // with 0, every ping request and every tcp connect would count as a timeout, however fast its reply
    NetProbeInputStream stream{"net-probe-ttl"};
    stream.config_set("test_type", "tcp");
    visor::Config filter;
    auto stream_proxy = stream.add_event_proxy(filter);
    for (const std::string key : {"xact_ttl_ms", "xact_ttl_secs"}) {
        CAPTURE(key);
        visor::Config c;
        NetProbeStreamHandler netprobe_handler{"net-probe-ttl", stream_proxy, &c};
        netprobe_handler.config_set<uint64_t>(key, 0);
        CHECK_THROWS_WITH(netprobe_handler.start(), key + " needs to be greater than 0");
        CHECK_FALSE(netprobe_handler.running());
        // refused before it connects to the input
        CHECK(stream_proxy->consumer_count() == 0);
    }
}

TEST_CASE("NetProbe handler TTL is the one in use, and one too large for the transaction manager is kept at its largest", "[netprobe][unit]")
{
    // a tcp connect that completes within the TTL is a success, and one that completes after it a timeout
    auto replies = [](NetProbeStreamHandler &handler, std::initializer_list<long> after_ms) {
        json j;
        long id = 0;
        for (auto ms : after_ms) {
            auto target = "t" + std::to_string(id++);
            // as UnitFixture::manager does
            auto manager = const_cast<NetProbeMetricsManager *>(handler.metrics());
            manager->process_netprobe_tcp(true, target, timespec{100, 0});
            manager->process_netprobe_tcp(false, target, timespec{100 + ms / 1000, (ms % 1000) * 1'000'000});
        }
        handler.metrics()->bucket(0)->to_json(j);
        std::pair<uint64_t, uint64_t> counts{0, 0};
        for (auto &[name, target] : j["targets"].items()) {
            counts.first += target.value("successes", 0);
            counts.second += target.value("packets_timeout", 0);
        }
        return counts;
    };
    NetProbeInputStream stream{"net-probe-ttl"};
    stream.config_set("test_type", "tcp");
    visor::Config filter;
    auto stream_proxy = stream.add_event_proxy(filter);
    visor::Config c;

    SECTION("xact_ttl_ms is in use, so xact_ttl_secs is not read")
    {
        NetProbeStreamHandler handler{"net-probe-ttl", stream_proxy, &c};
        handler.config_set<uint64_t>("xact_ttl_ms", 1000);
        handler.config_set<uint64_t>("xact_ttl_secs", 0);
        REQUIRE_NOTHROW(handler.start());
        auto [successes, timeouts] = replies(handler, {900, 1100});
        CHECK(successes == 1);
        CHECK(timeouts == 1);
        handler.stop();
    }

    SECTION("a handler TTL past 2^32 ms is not cut to a small one")
    {
        // 536870912 s is 2^29 * 1000 ms, which a 32-bit TTL wraps to 0; 4294968 s wraps to 704 ms
        for (const auto &[key, value] : std::vector<std::pair<std::string, uint64_t>>{
                 {"xact_ttl_secs", 536870912}, {"xact_ttl_secs", 4294968}, {"xact_ttl_ms", 4294967296}}) {
            CAPTURE(key, value);
            NetProbeStreamHandler handler{"net-probe-ttl", stream_proxy, &c};
            handler.config_set<uint64_t>(key, value);
            REQUIRE_NOTHROW(handler.start());
            auto [successes, timeouts] = replies(handler, {900, 2000});
            CHECK(successes == 2);
            CHECK(timeouts == 0);
            handler.stop();
        }
    }

    SECTION("an input timeout_msec past 2^32 is not cut to a small one")
    {
        NetProbeInputStream large{"net-probe-large"};
        large.config_set("test_type", "tcp");
        large.config_set<uint64_t>("timeout_msec", 4294967296);
        NetProbeStreamHandler handler{"net-probe-ttl", large.add_event_proxy(filter), &c};
        REQUIRE_NOTHROW(handler.start());
        auto [successes, timeouts] = replies(handler, {900, 2000});
        CHECK(successes == 2);
        CHECK(timeouts == 0);
        handler.stop();
    }
}

TEST_CASE("NetProbe metrics process_failure each ErrorType", "[netprobe][unit]")
{
    UnitFixture fx;

    fx.manager()->process_failure(ErrorType::DnsLookupFailure, "host-dns");
    fx.manager()->process_failure(ErrorType::Timeout, "host-timeout");
    fx.manager()->process_failure(ErrorType::SocketError, "host-socket");
    fx.manager()->process_failure(ErrorType::InvalidIp, "host-invalid");
    fx.manager()->process_failure(ErrorType::ConnectFailure, "host-connect");

    json j;
    fx.manager()->bucket(0)->to_json(j);

    CHECK(j["targets"]["host-dns"]["dns_lookup_failures"] == 1);
    CHECK(j["targets"]["host-timeout"]["packets_timeout"] == 1);
    // SocketError, InvalidIp, ConnectFailure all map to connect_failures
    CHECK(j["targets"]["host-socket"]["connect_failures"] == 1);
    CHECK(j["targets"]["host-invalid"]["connect_failures"] == 1);
    CHECK(j["targets"]["host-connect"]["connect_failures"] == 1);
}

TEST_CASE("NetProbe TCP send/recv transaction", "[netprobe][unit]")
{
    UnitFixture fx;

    timespec ts_send{100, 0};
    timespec ts_recv{100, 50'000'000}; // 50ms later

    fx.manager()->process_netprobe_tcp(true, "tcp-target", ts_send);
    fx.manager()->process_netprobe_tcp(false, "tcp-target", ts_recv);

    json j;
    fx.manager()->bucket(0)->to_json(j);

    CHECK(j["targets"]["tcp-target"]["attempts"] == 1);
    CHECK(j["targets"]["tcp-target"]["successes"] == 1);
}

TEST_CASE("NetProbe TCP transaction timeout", "[netprobe][unit]")
{
    UnitFixture fx;
    // Default ttl is 5000ms. Use a recv timestamp 6s after send so the
    // transaction is detected as TimedOut by maybe_end_transaction.
    timespec ts_send{100, 0};
    timespec ts_recv_late{106, 0};

    fx.manager()->process_netprobe_tcp(true, "tcp-late", ts_send);
    fx.manager()->process_netprobe_tcp(false, "tcp-late", ts_recv_late);

    json j;
    fx.manager()->bucket(0)->to_json(j);

    CHECK(j["targets"]["tcp-late"]["attempts"] == 1);
    CHECK(j["targets"]["tcp-late"]["packets_timeout"] == 1);
}

TEST_CASE("NetProbe ICMP request/reply transaction lifecycle", "[netprobe][unit]")
{
    // Drive process_netprobe_icmp directly with handcrafted IcmpLayers
    // (setEchoRequestData / setEchoReplyData), covering the ICMP_ECHO_REQUEST
    // start-transaction path and the ICMP_ECHO_REPLY end-transaction path —
    // both branches inside NetProbeMetricsManager::process_netprobe_icmp.
    UnitFixture fx;

    const uint8_t payload[] = {0xde, 0xad, 0xbe, 0xef};
    timespec ts_req{200, 0};
    timespec ts_rep{200, 12'000'000}; // 12ms later, well inside the default 5s TTL

    pcpp::IcmpLayer req;
    req.setEchoRequestData(/*id=*/0x1234, /*sequence=*/1, /*timestamp=*/0, payload, sizeof(payload));
    fx.manager()->process_netprobe_icmp(&req, "icmp-tgt", ts_req);

    pcpp::IcmpLayer reply;
    reply.setEchoReplyData(/*id=*/0x1234, /*sequence=*/1, /*timestamp=*/0, payload, sizeof(payload));
    fx.manager()->process_netprobe_icmp(&reply, "icmp-tgt", ts_rep);

    json j;
    fx.manager()->bucket(0)->to_json(j);
    CHECK(j["targets"]["icmp-tgt"]["attempts"] == 1);
    CHECK(j["targets"]["icmp-tgt"]["successes"] == 1);
}

TEST_CASE("NetProbe ICMP reply that times out records a failure", "[netprobe][unit]")
{
    // ECHO_REQUEST → start transaction; ECHO_REPLY 6 s later, past the fixture's
    // 2 s TTL → the reply's own expiry counts the timeout, then finds no request.
    UnitFixture fx;

    const uint8_t payload[] = {0x00, 0x11, 0x22, 0x33};
    timespec ts_req{100, 0};
    timespec ts_rep{106, 0};

    pcpp::IcmpLayer req;
    req.setEchoRequestData(0xCAFE, 7, 0, payload, sizeof(payload));
    fx.manager()->process_netprobe_icmp(&req, "icmp-slow", ts_req);

    pcpp::IcmpLayer reply;
    reply.setEchoReplyData(0xCAFE, 7, 0, payload, sizeof(payload));
    fx.manager()->process_netprobe_icmp(&reply, "icmp-slow", ts_rep);

    json j;
    fx.manager()->bucket(0)->to_json(j);
    CHECK(j["targets"]["icmp-slow"]["attempts"] == 1);
    CHECK(j["targets"]["icmp-slow"]["packets_timeout"] == 1);
}

TEST_CASE("NetProbe ICMP reply with no prior request is ignored", "[netprobe][unit]")
{
    // ECHO_REPLY with no matching start_transaction → Result::NotExist branch
    // in maybe_end_transaction → neither new_transaction nor process_failure
    // fires. Counters must stay at zero.
    UnitFixture fx;

    const uint8_t payload[] = {0xAA};
    timespec ts{300, 0};

    pcpp::IcmpLayer orphan_reply;
    orphan_reply.setEchoReplyData(0xBEEF, 99, 0, payload, sizeof(payload));
    fx.manager()->process_netprobe_icmp(&orphan_reply, "icmp-orphan", ts);

    json j;
    fx.manager()->bucket(0)->to_json(j);
    // No targets created — the orphan reply produced no metrics.
    CHECK(!j.contains("targets"));
}

namespace {
// UnitFixture's handler takes the input's default timeout_msec, 2 s, as its transaction TTL. A packet the ping
// receiver passes on expires the requests open for the TTL as of its read time. A heartbeat expires them as of
// a second before it, the grace for a reply the receiver has read but not yet passed on.
void ping_request(NetProbeMetricsManager *m, uint16_t id, const std::string &target, timespec stamp)
{
    const uint8_t payload[] = {0x01};
    pcpp::IcmpLayer req;
    req.setEchoRequestData(id, 1, 0, payload, sizeof(payload));
    m->process_netprobe_icmp(&req, target, stamp);
}

void ping_reply(NetProbeMetricsManager *m, uint16_t id, const std::string &target, timespec stamp)
{
    const uint8_t payload[] = {0x01};
    pcpp::IcmpLayer reply;
    reply.setEchoReplyData(id, 1, 0, payload, sizeof(payload));
    m->process_netprobe_icmp(&reply, target, stamp);
}

json target_json(NetProbeMetricsManager *m, const std::string &target, size_t period = 0)
{
    json j;
    m->bucket(period)->to_json(j);
    return j["targets"][target];
}
}

TEST_CASE("NetProbe ping: a request that gets no reply counts one timeout", "[netprobe][unit]")
{
    UnitFixture fx;
    ping_request(fx.manager(), 0x0101, "dead", {100, 0});

    // past the timeout, but not yet past the grace after it
    fx.proxy->heartbeat_cb({102, 900'000'000});
    CHECK(target_json(fx.manager(), "dead")["packets_timeout"] == 0);

    fx.proxy->heartbeat_cb({103, 0});
    CHECK(target_json(fx.manager(), "dead")["packets_timeout"] == 1);

    fx.proxy->heartbeat_cb({140, 0});
    auto t = target_json(fx.manager(), "dead");
    CHECK(t["attempts"] == 1);
    CHECK(t["successes"] == 0);
    CHECK(t["packets_timeout"] == 1);
}

TEST_CASE("NetProbe ping IPv6: a request that gets no reply counts one timeout", "[netprobe][unit]")
{
    UnitFixture fx;
    pcpp::ICMPv6EchoLayer req(pcpp::ICMPv6EchoLayer::REQUEST, 0x0102, 1, nullptr, 0);
    fx.manager()->process_netprobe_icmpv6(&req, "dead6", {100, 0});

    fx.proxy->heartbeat_cb({103, 0});
    fx.proxy->heartbeat_cb({140, 0});
    auto t = target_json(fx.manager(), "dead6");
    CHECK(t["attempts"] == 1);
    CHECK(t["packets_timeout"] == 1);
}

TEST_CASE("NetProbe ping IPv6: a reply from another target counts an expired request", "[netprobe][unit]")
{
    UnitFixture fx;
    pcpp::ICMPv6EchoLayer dead(pcpp::ICMPv6EchoLayer::REQUEST, 0x0103, 1, nullptr, 0);
    fx.manager()->process_netprobe_icmpv6(&dead, "dead6", {100, 0});
    pcpp::ICMPv6EchoLayer live(pcpp::ICMPv6EchoLayer::REQUEST, 0x0104, 1, nullptr, 0);
    fx.manager()->process_netprobe_icmpv6(&live, "live6", {104, 0});
    CHECK(target_json(fx.manager(), "dead6")["packets_timeout"] == 0);

    pcpp::ICMPv6EchoLayer reply(pcpp::ICMPv6EchoLayer::REPLY, 0x0104, 1, nullptr, 0);
    fx.manager()->process_netprobe_icmpv6(&reply, "live6", {104, 10'000'000});
    CHECK(target_json(fx.manager(), "dead6")["packets_timeout"] == 1);
    CHECK(target_json(fx.manager(), "live6")["successes"] == 1);
}

TEST_CASE("NetProbe ping: a reply in time counts no timeout", "[netprobe][unit]")
{
    UnitFixture fx;
    ping_request(fx.manager(), 0x0201, "live", {100, 0});
    ping_reply(fx.manager(), 0x0201, "live", {100, 12'000'000});

    fx.proxy->heartbeat_cb({140, 0});
    auto t = target_json(fx.manager(), "live");
    CHECK(t["successes"] == 1);
    CHECK(t["packets_timeout"] == 0);
}

TEST_CASE("NetProbe ping: a reply later than the timeout counts one timeout and no success", "[netprobe][unit]")
{
    UnitFixture fx;
    ping_request(fx.manager(), 0x0251, "slow", {100, 0});
    ping_reply(fx.manager(), 0x0251, "slow", {102, 500'000'000});

    fx.proxy->heartbeat_cb({140, 0});
    auto t = target_json(fx.manager(), "slow");
    CHECK(t["successes"] == 0);
    CHECK(t["packets_timeout"] == 1);
}

TEST_CASE("NetProbe ping: a reply after its request expired is not counted again", "[netprobe][unit]")
{
    UnitFixture fx;
    ping_request(fx.manager(), 0x0301, "slow", {100, 0});
    fx.proxy->heartbeat_cb({103, 0});
    REQUIRE(target_json(fx.manager(), "slow")["packets_timeout"] == 1);

    ping_reply(fx.manager(), 0x0301, "slow", {103, 500'000'000});
    auto t = target_json(fx.manager(), "slow");
    CHECK(t["successes"] == 0);
    CHECK(t["packets_timeout"] == 1);
}

TEST_CASE("NetProbe ping: a reply received in time but delivered after the timeout is a success", "[netprobe][unit]")
{
    UnitFixture fx;
    ping_request(fx.manager(), 0x0401, "edge", {100, 0});
    // the receiver read the reply at 101.9 s and delivers it after a heartbeat at 102.5 s
    fx.proxy->heartbeat_cb({102, 500'000'000});
    ping_reply(fx.manager(), 0x0401, "edge", {101, 900'000'000});

    fx.proxy->heartbeat_cb({140, 0});
    auto t = target_json(fx.manager(), "edge");
    CHECK(t["successes"] == 1);
    CHECK(t["packets_timeout"] == 0);
}

TEST_CASE("NetProbe ping: a send does not expire a request whose reply is still to be delivered", "[netprobe][unit]")
{
    UnitFixture fx;
    ping_request(fx.manager(), 0x0451, "a", {100, 0});
    // the loop was held up, by a DNS lookup for b, before b's send and before a's reply, read at 100.02 s,
    // reached the handler
    ping_request(fx.manager(), 0x0452, "b", {104, 0});
    ping_reply(fx.manager(), 0x0451, "a", {100, 20'000'000});

    auto t = target_json(fx.manager(), "a");
    CHECK(t["successes"] == 1);
    CHECK(t["packets_timeout"] == 0);
}

TEST_CASE("NetProbe ping: a reply from another target counts an expired request, without a heartbeat", "[netprobe][unit]")
{
    UnitFixture fx;
    ping_request(fx.manager(), 0x0501, "dead", {100, 0});
    ping_request(fx.manager(), 0x0502, "live", {104, 0});
    CHECK(target_json(fx.manager(), "dead")["packets_timeout"] == 0);

    ping_reply(fx.manager(), 0x0502, "live", {104, 10'000'000});
    CHECK(target_json(fx.manager(), "dead")["packets_timeout"] == 1);
    CHECK(target_json(fx.manager(), "live")["successes"] == 1);
    CHECK(target_json(fx.manager(), "live")["packets_timeout"] == 0);
}

TEST_CASE("NetProbe ping: a request still open at a window shift counts its timeout in the next window", "[netprobe][unit]")
{
    UnitFixture fx(2);
    fx.manager()->set_start_tstamp({1000, 0});
    ping_request(fx.manager(), 0x0601, "dead", {1059, 500'000'000});
    // another target's request opens the next window
    ping_request(fx.manager(), 0x0602, "live", {1060, 100'000'000});
    REQUIRE(fx.manager()->current_periods() == 2);

    fx.proxy->heartbeat_cb({1063, 0});
    CHECK(target_json(fx.manager(), "dead", 1)["attempts"] == 1);
    CHECK(target_json(fx.manager(), "dead", 1)["packets_timeout"] == 0);
    CHECK(target_json(fx.manager(), "dead", 0)["packets_timeout"] == 1);
}

TEST_CASE("NetProbe ping: a request that expired before a heartbeat opens the next window counts in the closing one", "[netprobe][unit]")
{
    UnitFixture fx(2);
    fx.manager()->set_start_tstamp({1000, 0});
    ping_request(fx.manager(), 0x0701, "dead", {1050, 0});
    fx.proxy->heartbeat_cb({1060, 0});
    REQUIRE(fx.manager()->current_periods() == 2);

    CHECK(target_json(fx.manager(), "dead", 1)["packets_timeout"] == 1);
    CHECK(!target_json(fx.manager(), "dead", 0).is_object());
}

TEST_CASE("NetProbe ping: a request that expired before a reply opens the next window counts in the closing one", "[netprobe][unit]")
{
    UnitFixture fx(2);
    fx.manager()->set_start_tstamp({1000, 0});
    ping_request(fx.manager(), 0x0801, "dead", {1050, 0});
    ping_request(fx.manager(), 0x0802, "live", {1059, 0});
    ping_reply(fx.manager(), 0x0802, "live", {1060, 50'000'000});
    REQUIRE(fx.manager()->current_periods() == 2);

    CHECK(target_json(fx.manager(), "dead", 1)["packets_timeout"] == 1);
    CHECK(!target_json(fx.manager(), "dead", 0).is_object());
}

namespace {
using PingTransactions = TransactionManager<std::string, NetProbeTransaction, std::hash<std::string>>;

timespec after(timespec start, int64_t ns)
{
    const int64_t at = static_cast<int64_t>(start.tv_sec) * 1'000'000'000 + start.tv_nsec + ns;
    return {static_cast<time_t>(at / 1'000'000'000), static_cast<long>(at % 1'000'000'000)};
}
}

TEST_CASE("TransactionManager expire_transactions ends a transaction at the age maybe_end_transaction times it out", "[netprobe][unit]")
{
    const timespec start{100, 250'000'000};
    for (uint32_t ttl_ms : {0U, 500U, 1000U, 2000U, 2500U}) {
        CAPTURE(ttl_ms);
        const int64_t ttl_ns = static_cast<int64_t>(ttl_ms) * 1'000'000;

        PingTransactions ended(ttl_ms);
        if (ttl_ns > 0) {
            ended.start_transaction("x", {{start, {0, 0}}, "t"});
            CHECK(ended.maybe_end_transaction("x", after(start, ttl_ns - 1)).first == Result::Valid);
        }
        ended.start_transaction("x", {{start, {0, 0}}, "t"});
        CHECK(ended.maybe_end_transaction("x", after(start, ttl_ns)).first == Result::TimedOut);

        PingTransactions expiring(ttl_ms);
        expiring.start_transaction("x", {{start, {0, 0}}, "t"});
        std::vector<std::string> expired;
        auto collect = [&expired](const NetProbeTransaction &xact) { expired.push_back(xact.target); };
        if (ttl_ns > 0) {
            CHECK(expiring.expire_transactions(after(start, ttl_ns - 1), collect) == 0);
        }
        CHECK(expiring.expire_transactions(after(start, ttl_ns), collect) == 1);
        CHECK(expired == std::vector<std::string>{"t"});
        CHECK(expiring.open_transaction_count() == 0);
    }
}

TEST_CASE("TransactionManager expire_transactions finds a transaction after an older one ended", "[netprobe][unit]")
{
    PingTransactions m(2000);
    size_t count{0};
    auto counter = [&count](const NetProbeTransaction &) { ++count; };
    m.start_transaction("a", {{{100, 0}, {0, 0}}, "a"});
    m.start_transaction("b", {{{101, 0}, {0, 0}}, "b"});
    REQUIRE(m.maybe_end_transaction("a", {100, 10'000'000}).first == Result::Valid);

    CHECK(m.expire_transactions({102, 500'000'000}, counter) == 0);
    CHECK(m.expire_transactions({103, 0}, counter) == 1);

    m.start_transaction("c", {{{110, 0}, {0, 0}}, "c"});
    CHECK(m.expire_transactions({111, 0}, counter) == 0);
    CHECK(m.expire_transactions({112, 0}, counter) == 1);
    CHECK(count == 2);
}

TEST_CASE("NetProbe ICMP v4 matching: single-target request+reply", "[netprobe][unit]")
{
    // Verifies the per-id matching contract: a REQUEST with id=0xABCD/seq=5 is
    // matched exclusively by the REPLY carrying the same id+seq tuple. The
    // transaction key is (id << 16) | seq — unchanged from the existing impl.
    UnitFixture fx;

    const uint8_t payload[] = {0x01, 0x02, 0x03, 0x04};
    timespec ts_req{400, 0};
    timespec ts_rep{400, 20'000'000}; // 20 ms later, well inside 5s TTL

    pcpp::IcmpLayer req;
    req.setEchoRequestData(/*id=*/0xABCD, /*sequence=*/5, /*timestamp=*/0, payload, sizeof(payload));
    fx.manager()->process_netprobe_icmp(&req, "v4-match-tgt", ts_req);

    pcpp::IcmpLayer reply;
    reply.setEchoReplyData(/*id=*/0xABCD, /*sequence=*/5, /*timestamp=*/0, payload, sizeof(payload));
    fx.manager()->process_netprobe_icmp(&reply, "v4-match-tgt", ts_rep);

    json j;
    fx.manager()->bucket(0)->to_json(j);
    CHECK(j["targets"]["v4-match-tgt"]["attempts"] == 1);
    CHECK(j["targets"]["v4-match-tgt"]["successes"] == 1);
}

TEST_CASE("NetProbe ICMP v4 matching: two targets with distinct ids do not cross-match", "[netprobe][unit]")
{
    // Two separate targets each use a distinct ping_id. Sending both requests
    // then both replies must close each transaction against only its own target.
    // Neither target should see the other's success.
    UnitFixture fx;

    const uint8_t payload[] = {0xFF};
    timespec ts_req_a{500, 0};
    timespec ts_rep_a{500, 10'000'000};
    timespec ts_req_b{500, 1'000'000};
    timespec ts_rep_b{500, 11'000'000};

    // Target A: id=0x0001, seq=1
    pcpp::IcmpLayer req_a;
    req_a.setEchoRequestData(0x0001, 1, 0, payload, sizeof(payload));
    fx.manager()->process_netprobe_icmp(&req_a, "v4-tgt-a", ts_req_a);

    // Target B: id=0x0002, seq=1 (different id)
    pcpp::IcmpLayer req_b;
    req_b.setEchoRequestData(0x0002, 1, 0, payload, sizeof(payload));
    fx.manager()->process_netprobe_icmp(&req_b, "v4-tgt-b", ts_req_b);

    // Reply for A only
    pcpp::IcmpLayer rep_a;
    rep_a.setEchoReplyData(0x0001, 1, 0, payload, sizeof(payload));
    fx.manager()->process_netprobe_icmp(&rep_a, "v4-tgt-a", ts_rep_a);

    // Reply for B only
    pcpp::IcmpLayer rep_b;
    rep_b.setEchoReplyData(0x0002, 1, 0, payload, sizeof(payload));
    fx.manager()->process_netprobe_icmp(&rep_b, "v4-tgt-b", ts_rep_b);

    json j;
    fx.manager()->bucket(0)->to_json(j);
    // Each target gets exactly one success — no cross-match
    CHECK(j["targets"]["v4-tgt-a"]["attempts"] == 1);
    CHECK(j["targets"]["v4-tgt-a"]["successes"] == 1);
    CHECK(j["targets"]["v4-tgt-b"]["attempts"] == 1);
    CHECK(j["targets"]["v4-tgt-b"]["successes"] == 1);
}

TEST_CASE("NetProbe ICMPv6 matching: single-target request+reply", "[netprobe][unit]")
{
    // Verifies process_netprobe_icmpv6: a REQUEST with id=0x1111/seq=3 is
    // matched exclusively by the REPLY carrying the same id+seq. successes==1.
    UnitFixture fx;

    timespec ts_req{600, 0};
    timespec ts_rep{600, 15'000'000}; // 15 ms later, well inside 5s TTL

    pcpp::ICMPv6EchoLayer req(pcpp::ICMPv6EchoLayer::REQUEST, /*id=*/0x1111, /*seq=*/3, nullptr, 0);
    fx.manager()->process_netprobe_icmpv6(&req, "v6-match-tgt", ts_req);

    pcpp::ICMPv6EchoLayer reply(pcpp::ICMPv6EchoLayer::REPLY, /*id=*/0x1111, /*seq=*/3, nullptr, 0);
    fx.manager()->process_netprobe_icmpv6(&reply, "v6-match-tgt", ts_rep);

    json j;
    fx.manager()->bucket(0)->to_json(j);
    CHECK(j["targets"]["v6-match-tgt"]["attempts"] == 1);
    CHECK(j["targets"]["v6-match-tgt"]["successes"] == 1);
}

TEST_CASE("NetProbe ICMPv6 matching: two targets with distinct ids do not cross-match", "[netprobe][unit]")
{
    // Two separate targets each use a distinct v6 ping_id. Sending both requests
    // then both replies must close each transaction against only its own target.
    UnitFixture fx;

    timespec ts_req_a{700, 0};
    timespec ts_rep_a{700, 10'000'000};
    timespec ts_req_b{700, 1'000'000};
    timespec ts_rep_b{700, 11'000'000};

    // Target A: id=0x0010, seq=1
    pcpp::ICMPv6EchoLayer req_a(pcpp::ICMPv6EchoLayer::REQUEST, 0x0010, 1, nullptr, 0);
    fx.manager()->process_netprobe_icmpv6(&req_a, "v6-tgt-a", ts_req_a);

    // Target B: id=0x0020, seq=1 (different id)
    pcpp::ICMPv6EchoLayer req_b(pcpp::ICMPv6EchoLayer::REQUEST, 0x0020, 1, nullptr, 0);
    fx.manager()->process_netprobe_icmpv6(&req_b, "v6-tgt-b", ts_req_b);

    // Reply for A only
    pcpp::ICMPv6EchoLayer rep_a(pcpp::ICMPv6EchoLayer::REPLY, 0x0010, 1, nullptr, 0);
    fx.manager()->process_netprobe_icmpv6(&rep_a, "v6-tgt-a", ts_rep_a);

    // Reply for B only
    pcpp::ICMPv6EchoLayer rep_b(pcpp::ICMPv6EchoLayer::REPLY, 0x0020, 1, nullptr, 0);
    fx.manager()->process_netprobe_icmpv6(&rep_b, "v6-tgt-b", ts_rep_b);

    json j;
    fx.manager()->bucket(0)->to_json(j);
    // Each target gets exactly one success — no cross-match
    CHECK(j["targets"]["v6-tgt-a"]["attempts"] == 1);
    CHECK(j["targets"]["v6-tgt-a"]["successes"] == 1);
    CHECK(j["targets"]["v6-tgt-b"]["attempts"] == 1);
    CHECK(j["targets"]["v6-tgt-b"]["successes"] == 1);
}

TEST_CASE("NetProbe ping: a local target's looped-back request is not a second attempt", "[netprobe][unit]")
{
    // A ping to a local address comes back through the shared receiver twice: once as the
    // request itself, then as the reply.
    UnitFixture fx;
    const uint8_t payload[] = {0x01, 0x02};

    pcpp::IcmpLayer sent;
    sent.setEchoRequestData(0x2a, 1, 0, payload, sizeof(payload));
    emit_ping(fx.proxy, Path::Send, sent, {100, 0});

    pcpp::IcmpLayer looped;
    looped.setEchoRequestData(0x2a, 1, 0, payload, sizeof(payload));
    emit_ping(fx.proxy, Path::Recv, looped, {100, 1'000'000});

    pcpp::IcmpLayer reply;
    reply.setEchoReplyData(0x2a, 1, 0, payload, sizeof(payload));
    emit_ping(fx.proxy, Path::Recv, reply, {100, 12'000'000});

    json j;
    fx.manager()->bucket(0)->to_json(j);
    CHECK(j["targets"]["lo"]["attempts"] == 1);
    CHECK(j["targets"]["lo"]["successes"] == 1);
    // the round trip is timed from the send, not from the looped-back request
    CHECK(j["targets"]["lo"]["response_max_us"] == 12000);
}

TEST_CASE("NetProbe ping: echo requests from another host are not attempts", "[netprobe][unit]")
{
    // The shared IPv4 receiver also hands every ping probe the requests of a host pinging this one.
    UnitFixture fx;
    const uint8_t payload[] = {0x01, 0x02};

    pcpp::IcmpLayer sent;
    sent.setEchoRequestData(0x2a, 1, 0, payload, sizeof(payload));
    emit_ping(fx.proxy, Path::Send, sent, {100, 0});

    // the same id and sequence as the probe's request, so it would restart the probe's transaction
    pcpp::IcmpLayer foreign;
    foreign.setEchoRequestData(0x2a, 1, 0, payload, sizeof(payload));
    emit_ping(fx.proxy, Path::Recv, foreign, {100, 5'000'000});

    // the ICMPv6 receiver passes only replies; this exercises the handler's defensive check
    pcpp::ICMPv6EchoLayer foreign6(pcpp::ICMPv6EchoLayer::REQUEST, 0x77, 9, nullptr, 0);
    emit_ping(fx.proxy, Path::Recv, foreign6, {100, 6'000'000});

    pcpp::IcmpLayer reply;
    reply.setEchoReplyData(0x2a, 1, 0, payload, sizeof(payload));
    emit_ping(fx.proxy, Path::Recv, reply, {100, 12'000'000});

    json j;
    fx.manager()->bucket(0)->to_json(j);
    CHECK(j["targets"]["lo"]["attempts"] == 1);
    CHECK(j["targets"]["lo"]["successes"] == 1);
    CHECK(j["targets"]["lo"]["response_max_us"] == 12000);
}

TEST_CASE("NetProbe ping: a looped-back request does not move a probe to another target", "[netprobe][unit]")
{
    // Two targets in one policy: only "local" probes here. The receiver hands each packet to
    // every probe in turn, so the looped-back request and the reply reach both, each under its
    // own target name.
    UnitFixture fx;
    const uint8_t payload[] = {0x01, 0x02};
    const std::vector<std::string> both{"local", "remote"};

    pcpp::IcmpLayer sent;
    sent.setEchoRequestData(0x2a, 1, 0, payload, sizeof(payload));
    emit_ping(fx.proxy, Path::Send, sent, {100, 0}, {"local"});

    pcpp::IcmpLayer looped;
    looped.setEchoRequestData(0x2a, 1, 0, payload, sizeof(payload));
    emit_ping(fx.proxy, Path::Recv, looped, {100, 1'000'000}, both);

    pcpp::IcmpLayer reply;
    reply.setEchoReplyData(0x2a, 1, 0, payload, sizeof(payload));
    emit_ping(fx.proxy, Path::Recv, reply, {100, 12'000'000}, both);

    json j;
    fx.manager()->bucket(0)->to_json(j);
    // "remote" sent nothing and was answered nothing: it has no metrics at all
    CHECK(!j["targets"].contains("remote"));
    CHECK(j["targets"]["local"]["attempts"] == 1);
    CHECK(j["targets"]["local"]["successes"] == 1);
    CHECK(j["targets"]["local"]["response_max_us"] == 12000);
}

TEST_CASE("NetProbe process_filtered increments event count", "[netprobe][unit]")
{
    UnitFixture fx;

    timespec stamp{200, 0};
    fx.manager()->process_filtered(stamp);
    fx.manager()->process_filtered(stamp);

    auto event_data = fx.manager()->bucket(0)->event_data_locked();
    CHECK(event_data.num_events->value() == 2);
}

TEST_CASE("NetProbe to_prometheus emits configured metrics", "[netprobe][unit]")
{
    UnitFixture fx;

    fx.manager()->process_failure(ErrorType::Timeout, "tprom");

    visor::PrometheusSerializer out;
    fx.manager()->bucket(0)->to_prometheus(out, {});
    auto s = out.finalize();

    // Counter name is registered in Target ctor as "packets_timeout".
    CHECK(s.find("packets_timeout") != std::string::npos);
    CHECK(s.find("tprom") != std::string::npos);
}

TEST_CASE("NetProbe to_opentelemetry emits gauge values per target", "[netprobe][unit]")
{
    UnitFixture fx;

    // tgt-ok: send (attempts++) then recv within ttl (successes++)
    timespec ts_send{500, 0};
    timespec ts_recv{500, 50'000'000};
    fx.manager()->process_netprobe_tcp(true, "tgt-ok", ts_send);
    fx.manager()->process_netprobe_tcp(false, "tgt-ok", ts_recv);

    // tgt-fail: bare Timeout failure (no attempts increment per process_failure)
    fx.manager()->process_failure(ErrorType::Timeout, "tgt-fail");
    fx.manager()->process_failure(ErrorType::DnsLookupFailure, "tgt-fail");

    opentelemetry::proto::metrics::v1::ScopeMetrics scope;
    timespec start_ts{500, 0};
    timespec end_ts{501, 0};
    fx.manager()->bucket(0)->to_opentelemetry(scope, start_ts, end_ts, {});

    using visor::test::otel_gauge_sum;
    // Each Counter::to_opentelemetry emits a separate metric entry per target,
    // so the bucket-level total for each name is the sum across all targets.
    CHECK(otel_gauge_sum(scope, "netprobe_attempts") == 1);
    CHECK(otel_gauge_sum(scope, "netprobe_successes") == 1);
    CHECK(otel_gauge_sum(scope, "netprobe_packets_timeout") == 1);
    CHECK(otel_gauge_sum(scope, "netprobe_dns_lookup_failures") == 1);
    CHECK(otel_gauge_sum(scope, "netprobe_connect_failures") == 0);
}

TEST_CASE("NetProbe specialized_merge aggregates targets across buckets", "[netprobe][unit]")
{
    UnitFixture fx_a(2);
    UnitFixture fx_b(2);

    fx_a.manager()->process_failure(ErrorType::Timeout, "shared");
    fx_a.manager()->process_failure(ErrorType::Timeout, "shared");
    fx_b.manager()->process_failure(ErrorType::Timeout, "shared");
    fx_b.manager()->process_failure(ErrorType::DnsLookupFailure, "only-in-b");

    UnitFixture fx_merged(2);
    auto *merged = const_cast<NetProbeMetricsBucket *>(fx_merged.manager()->bucket(0));
    merged->specialized_merge(*fx_a.manager()->bucket(0), visor::Metric::Aggregate::DEFAULT);
    merged->specialized_merge(*fx_b.manager()->bucket(0), visor::Metric::Aggregate::DEFAULT);

    json j;
    merged->to_json(j);
    CHECK(j["targets"]["shared"]["packets_timeout"] == 3);
    CHECK(j["targets"]["only-in-b"]["dns_lookup_failures"] == 1);
}

TEST_CASE("NetProbe HTTP status-aware metrics: counters and top_status_codes", "[netprobe][http][unit]")
{
    UnitFixture fx;

    timespec stamp{1000, 0};
    auto timings = visor::http::HttpTimings{/*total_us*/ 1234, /*dns_us*/ 100, /*connect_us*/ 200, /*tls_us*/ 300, /*ttfb_us*/ 400};

    // 200 → success; 404 → http_status_failures; ConnectFailure → connect_failures
    visor::http::HttpSample s200;
    s200.status = 200;
    s200.status_ok = (s200.status >= 200 && s200.status < 400);
    s200.timings = timings;
    visor::http::HttpSample s404;
    s404.status = 404;
    s404.status_ok = (s404.status >= 200 && s404.status < 400);
    s404.timings = timings;
    fx.manager()->process_netprobe_http_result(s200, "t1", stamp);
    fx.manager()->process_netprobe_http_result(s404, "t1", stamp);
    fx.manager()->process_netprobe_http_failure(ErrorType::ConnectFailure, "t1");

    json j;
    fx.manager()->bucket(0)->to_json(j);

    CHECK(j["targets"]["t1"]["attempts"] == 3);
    CHECK(j["targets"]["t1"]["successes"] == 1);
    CHECK(j["targets"]["t1"]["http_status_failures"] == 1);
    CHECK(j["targets"]["t1"]["connect_failures"] == 1);

    // top_status_codes should contain entries for "200" and "404"
    REQUIRE(j["targets"]["t1"].contains("top_status_codes"));
    auto &top = j["targets"]["t1"]["top_status_codes"];
    bool found_200 = false;
    bool found_404 = false;
    for (const auto &entry : top) {
        if (entry.contains("name") && entry["name"] == "200") {
            found_200 = true;
        }
        if (entry.contains("name") && entry["name"] == "404") {
            found_404 = true;
        }
    }
    CHECK(found_200);
    CHECK(found_404);

    // Histograms is default-ON so response_min_us and response_max_us should appear
    CHECK(j["targets"]["t1"].contains("response_min_us"));
    CHECK(j["targets"]["t1"].contains("response_max_us"));
}

TEST_CASE("NetProbe HTTP status boundary: 3xx is success, 1xx and 0 are failures", "[netprobe][http][unit]")
{
    UnitFixture fx;

    timespec stamp{2000, 0};
    auto timings = visor::http::HttpTimings{500, 50, 100, 0, 200};

    auto make_sample = [&timings](uint16_t status) {
        visor::http::HttpSample s;
        s.status = status;
        s.status_ok = (status >= 200 && status < 400);
        s.timings = timings;
        return s;
    };
    fx.manager()->process_netprobe_http_result(make_sample(301), "redir", stamp);  // 3xx → success
    fx.manager()->process_netprobe_http_result(make_sample(500), "redir", stamp);  // 5xx → http_status_failures
    fx.manager()->process_netprobe_http_result(make_sample(100), "redir", stamp);  // 1xx → http_status_failures
    fx.manager()->process_netprobe_http_result(make_sample(0),   "redir", stamp);  // 0   → http_status_failures

    json j;
    fx.manager()->bucket(0)->to_json(j);

    CHECK(j["targets"]["redir"]["attempts"] == 4);
    CHECK(j["targets"]["redir"]["successes"] == 1);
    CHECK(j["targets"]["redir"]["http_status_failures"] == 3);
}

TEST_CASE("NetProbe HTTP http_response_phases group: quantiles present when enabled", "[netprobe][http][unit]")
{
    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    NetProbeInputStream stream{"netprobe-http-phases"};
    auto *proxy = stream.add_event_proxy(c);
    auto handler = std::make_unique<NetProbeStreamHandler>("netprobe-http-phases", proxy, &c);
    // Enable http_response_phases group before starting (via "enable" config key)
    handler->config_set<visor::Configurable::StringList>("enable", {"http_response_phases"});
    handler->start();

    auto *mgr = const_cast<NetProbeMetricsManager *>(handler->metrics());

    timespec stamp{3000, 0};
    auto timings = visor::http::HttpTimings{2000, 150, 300, 400, 600};
    visor::http::HttpSample sample;
    sample.status = 200;
    sample.status_ok = (sample.status >= 200 && sample.status < 400);
    sample.timings = timings;
    mgr->process_netprobe_http_result(sample, "phases-tgt", stamp);

    json j;
    mgr->bucket(0)->to_json(j);

    // response_ttfb_us should appear when http_response_phases is enabled
    CHECK(j["targets"]["phases-tgt"].contains("response_ttfb_us"));
    CHECK(j["targets"]["phases-tgt"].contains("response_dns_us"));
    CHECK(j["targets"]["phases-tgt"].contains("response_connect_us"));
    CHECK(j["targets"]["phases-tgt"].contains("response_tls_us"));

    handler->stop();
}

TEST_CASE("NetProbe HTTP http_response_phases group: quantiles absent when not enabled", "[netprobe][http][unit]")
{
    // Default fixture has Counters + Histograms enabled, NOT HttpResponsePhases
    UnitFixture fx;

    timespec stamp{4000, 0};
    auto timings = visor::http::HttpTimings{2000, 150, 300, 400, 600};
    visor::http::HttpSample sample;
    sample.status = 200;
    sample.status_ok = (sample.status >= 200 && sample.status < 400);
    sample.timings = timings;
    fx.manager()->process_netprobe_http_result(sample, "no-phases", stamp);

    json j;
    fx.manager()->bucket(0)->to_json(j);

    CHECK(!j["targets"]["no-phases"].contains("response_ttfb_us"));
    CHECK(!j["targets"]["no-phases"].contains("response_dns_us"));
    CHECK(!j["targets"]["no-phases"].contains("response_connect_us"));
    CHECK(!j["targets"]["no-phases"].contains("response_tls_us"));
}

TEST_CASE("NetProbe HTTP metrics merge across buckets", "[netprobe][http][unit]")
{
    UnitFixture fx_a(2);
    UnitFixture fx_b(2);

    timespec stamp{5000, 0};
    auto timings = visor::http::HttpTimings{1000, 50, 100, 0, 300};

    auto make_sample = [&timings](uint16_t status) {
        visor::http::HttpSample s;
        s.status = status;
        s.status_ok = (status >= 200 && status < 400);
        s.timings = timings;
        return s;
    };
    fx_a.manager()->process_netprobe_http_result(make_sample(200), "shared", stamp);
    fx_a.manager()->process_netprobe_http_result(make_sample(404), "shared", stamp);
    fx_b.manager()->process_netprobe_http_result(make_sample(500), "shared", stamp);

    UnitFixture fx_merged(2);
    auto *merged = const_cast<NetProbeMetricsBucket *>(fx_merged.manager()->bucket(0));
    merged->specialized_merge(*fx_a.manager()->bucket(0), visor::Metric::Aggregate::DEFAULT);
    merged->specialized_merge(*fx_b.manager()->bucket(0), visor::Metric::Aggregate::DEFAULT);

    json j;
    merged->to_json(j);

    CHECK(j["targets"]["shared"]["successes"] == 1);
    CHECK(j["targets"]["shared"]["http_status_failures"] == 2);

    // top_status_codes should reflect merged counts
    REQUIRE(j["targets"]["shared"].contains("top_status_codes"));
}

TEST_CASE("NetProbe HTTP classification: content_failures vs successes vs http_status_failures", "[netprobe][http][unit]")
{
    UnitFixture fx;

    timespec stamp{9000, 0};
    auto timings = visor::http::HttpTimings{100, 10, 20, 0, 40};

    auto make_sample = [&timings](bool status_ok, uint8_t content_check) {
        visor::http::HttpSample s;
        s.status = status_ok ? 200 : 500;
        s.status_ok = status_ok;
        s.content_check = content_check;
        s.timings = timings;
        return s;
    };

    fx.manager()->process_netprobe_http_result(make_sample(true, 0), "t1", stamp);  // NotChecked  → successes
    fx.manager()->process_netprobe_http_result(make_sample(true, 1), "t1", stamp);  // Match       → successes
    fx.manager()->process_netprobe_http_result(make_sample(true, 2), "t1", stamp);  // Mismatch    → content_failures, NOT successes
    fx.manager()->process_netprobe_http_result(make_sample(false, 2), "t1", stamp); // bad status  → http_status_failures (content ignored)

    json j;
    fx.manager()->bucket(0)->to_json(j);

    CHECK(j["targets"]["t1"]["successes"] == 2);
    CHECK(j["targets"]["t1"]["content_failures"] == 1);
    CHECK(j["targets"]["t1"]["http_status_failures"] == 1);
}

TEST_CASE("NetProbe HTTP tls_cert_expiry_epoch_sec: latest non-zero wins, zero sample leaves unchanged, absent when never set", "[netprobe][http][unit]")
{
    UnitFixture fx;

    timespec stamp{9100, 0};
    auto timings = visor::http::HttpTimings{100, 10, 20, 0, 40};

    auto make_sample = [&timings](uint64_t cert_expiry_epoch) {
        visor::http::HttpSample s;
        s.status = 200;
        s.status_ok = true;
        s.cert_expiry_epoch = cert_expiry_epoch;
        s.timings = timings;
        return s;
    };

    // absent when never set (cert_expiry_epoch == 0 on every sample for this target)
    fx.manager()->process_netprobe_http_result(make_sample(0), "no-cert", stamp);
    json j0;
    fx.manager()->bucket(0)->to_json(j0);
    CHECK(!j0["targets"]["no-cert"].contains("tls_cert_expiry_epoch_sec"));

    fx.manager()->process_netprobe_http_result(make_sample(1786795200), "t1", stamp);
    json j1;
    fx.manager()->bucket(0)->to_json(j1);
    CHECK(j1["targets"]["t1"]["tls_cert_expiry_epoch_sec"] == 1786795200);

    // a later sample with a SMALLER non-zero value REPLACES it (latest-wins, not max)
    fx.manager()->process_netprobe_http_result(make_sample(1700000000), "t1", stamp);
    json j2;
    fx.manager()->bucket(0)->to_json(j2);
    CHECK(j2["targets"]["t1"]["tls_cert_expiry_epoch_sec"] == 1700000000);

    // a zero sample leaves the prior non-zero value unchanged
    fx.manager()->process_netprobe_http_result(make_sample(0), "t1", stamp);
    json j3;
    fx.manager()->bucket(0)->to_json(j3);
    CHECK(j3["targets"]["t1"]["tls_cert_expiry_epoch_sec"] == 1700000000);
}

// Feeds 50 HTTPS targets, reads the bucket once alone, then from four threads at once: a Prometheus
// scrape, an OpenTelemetry export and two JSON reads hold the bucket's lock shared, so they can run at
// the same time. Returns how many of the reads at once differ from the read alone.
namespace {
int reads_at_once_that_differ(NetProbeMetricsManager *manager)
{
    timespec stamp{9100, 0};
    auto make_sample = [](uint64_t total_us) {
        visor::http::HttpSample s;
        s.status = 200;
        s.status_ok = true;
        s.cert_expiry_epoch = 1786795200;
        s.timings = visor::http::HttpTimings{total_us, 10, 20, 0, 40};
        return s;
    };
    for (int i = 0; i < 50; ++i) {
        auto target = "t" + std::to_string(i);
        manager->process_netprobe_http_result(make_sample(100), target, stamp);
        manager->process_netprobe_http_result(make_sample(300), target, stamp);
    }
    const auto *bucket = manager->bucket(0);

    timespec start_ts{9100, 0};
    timespec end_ts{9101, 0};
    std::function<std::string()> json_once = [bucket] {
        json j;
        bucket->to_json(j);
        return j.dump();
    };
    std::function<std::string()> prometheus_once = [bucket] {
        visor::PrometheusSerializer out;
        bucket->to_prometheus(out, {});
        return out.finalize();
    };
    std::function<std::string()> opentelemetry_once = [bucket, start_ts, end_ts]() mutable {
        opentelemetry::proto::metrics::v1::ScopeMetrics scope;
        bucket->to_opentelemetry(scope, start_ts, end_ts, {});
        return scope.SerializeAsString();
    };

    // Read once alone first. This also builds each sketch's sorted view, which a read builds lazily.
    const auto json_alone = json_once();
    const auto prometheus_alone = prometheus_once();
    const auto opentelemetry_alone = opentelemetry_once();
    auto t0 = json::parse(json_alone)["targets"]["t0"];
    REQUIRE(t0["tls_cert_expiry_epoch_sec"] == 1786795200);
    REQUIRE(t0["response_min_us"] == 100);
    REQUIRE(t0["response_max_us"] == 300);

    std::atomic<int> different{0};
    auto read = [&different](const std::function<std::string()> &once, const std::string &alone) {
        for (int n = 0; n < 300; ++n) {
            if (once() != alone) {
                ++different;
            }
        }
    };
    std::thread json_reader(read, json_once, json_alone);
    std::thread prometheus_reader(read, prometheus_once, prometheus_alone);
    std::thread opentelemetry_reader(read, opentelemetry_once, opentelemetry_alone);
    std::thread second_json_reader(read, json_once, json_alone);
    json_reader.join();
    prometheus_reader.join();
    opentelemetry_reader.join();
    second_json_reader.join();
    return different;
}
}

TEST_CASE("NetProbe serialisers that run at once write the same output as one alone", "[netprobe][http][unit]")
{
    // The certificate expiry and the response min and max are values computed while serialising.
    SECTION("min and max from histograms")
    {
        UnitFixture fx;
        CHECK(reads_at_once_that_differ(fx.manager()) == 0);
    }
    SECTION("min and max from quantiles")
    {
        QuantilesFixture fx("netprobe-unit", 1, {"histograms"});
        CHECK(reads_at_once_that_differ(fx.manager()) == 0);
    }
}

TEST_CASE("NetProbe HTTP response_size_bytes: quantiles present when enabled", "[netprobe][http][unit]")
{
    QuantilesFixture fx("netprobe-http-respsize");

    timespec stamp{9200, 0};
    visor::http::HttpSample sample;
    sample.status = 200;
    sample.status_ok = true;
    sample.response_size = 512;
    sample.timings = visor::http::HttpTimings{100, 10, 20, 0, 40};
    fx.manager()->process_netprobe_http_result(sample, "respsize-tgt", stamp);

    json j;
    fx.manager()->bucket(0)->to_json(j);

    REQUIRE(j["targets"]["respsize-tgt"].contains("response_size_bytes"));
    CHECK(j["targets"]["respsize-tgt"]["response_size_bytes"]["p50"] == 512);
}

TEST_CASE("NetProbe HTTP response_size_bytes: absent when quantiles group not enabled", "[netprobe][http][unit]")
{
    // Default fixture has Counters + Histograms enabled, NOT Quantiles
    UnitFixture fx;

    timespec stamp{9300, 0};
    visor::http::HttpSample sample;
    sample.status = 200;
    sample.status_ok = true;
    sample.response_size = 512;
    sample.timings = visor::http::HttpTimings{100, 10, 20, 0, 40};
    fx.manager()->process_netprobe_http_result(sample, "no-respsize", stamp);

    json j;
    fx.manager()->bucket(0)->to_json(j);

    CHECK(!j["targets"]["no-respsize"].contains("response_size_bytes"));
}

TEST_CASE("NetProbe HTTP merge: content_failures sums, tls_cert_expiry_epoch_sec keeps the newest window (not max), q_response_size survives merge", "[netprobe][http][unit]")
{
    QuantilesFixture fx_a("netprobe-http-merge-a", 2);
    QuantilesFixture fx_b("netprobe-http-merge-b", 2);

    timespec stamp{9400, 0};
    auto make_sample = [](bool status_ok, uint8_t content_check, uint64_t cert_expiry_epoch, uint64_t response_size) {
        visor::http::HttpSample s;
        s.status = status_ok ? 200 : 500;
        s.status_ok = status_ok;
        s.content_check = content_check;
        s.cert_expiry_epoch = cert_expiry_epoch;
        s.response_size = response_size;
        s.timings = visor::http::HttpTimings{100, 10, 20, 0, 40};
        return s;
    };

    // fx_a is merged first (it stands in for the NEWEST window) and carries the SHORTER-lived cert
    // (1700000000); fx_b (older) carries a LATER date (1800000000). Newest must win, so the merged
    // value is fx_a's — proving we do NOT take the max, which would keep the stale later date and
    // suppress expiry alerts after a cert reissue/rollback to a shorter-lived cert.
    fx_a.manager()->process_netprobe_http_result(make_sample(true, 2, 1700000000, 256), "shared", stamp);
    fx_a.manager()->process_netprobe_http_result(make_sample(true, 2, 0, 512), "shared", stamp);
    fx_b.manager()->process_netprobe_http_result(make_sample(true, 2, 1800000000, 1024), "shared", stamp);

    QuantilesFixture fx_merged("netprobe-http-merge-out", 2);
    auto *merged = const_cast<NetProbeMetricsBucket *>(fx_merged.manager()->bucket(0));
    merged->specialized_merge(*fx_a.manager()->bucket(0), visor::Metric::Aggregate::DEFAULT);
    merged->specialized_merge(*fx_b.manager()->bucket(0), visor::Metric::Aggregate::DEFAULT);

    json j;
    merged->to_json(j);

    CHECK(j["targets"]["shared"]["content_failures"] == 3);
    CHECK(j["targets"]["shared"]["tls_cert_expiry_epoch_sec"] == 1700000000);
    REQUIRE(j["targets"]["shared"].contains("response_size_bytes"));
}

TEST_CASE("NetProbe DoH DNS-aware metrics: counters and top_rcodes", "[netprobe][doh][unit]")
{
    UnitFixture fx;

    timespec stamp{6000, 0};
    auto timings = visor::http::HttpTimings{/*total_us*/ 1234, /*dns_us*/ 100, /*connect_us*/ 200, /*tls_us*/ 300, /*ttfb_us*/ 400};

    // 200 + rcode 0 + parse_ok=true  → success
    fx.manager()->process_netprobe_doh_result(200, 0, true, 0, timings, "t1", stamp);
    // 200 + rcode 2 + parse_ok=true  → dns_response_failures (SRVFAIL)
    fx.manager()->process_netprobe_doh_result(200, 2, true, 0, timings, "t1", stamp);
    // 200 + rcode 0 + parse_ok=false → dns_response_failures (PARSE_ERROR)
    fx.manager()->process_netprobe_doh_result(200, 0, false, 0, timings, "t1", stamp);
    // 503 + parse_ok=false           → http_status_failures
    fx.manager()->process_netprobe_doh_result(503, 0, false, 0, timings, "t1", stamp);
    // transport failure              → connect_failures
    fx.manager()->process_netprobe_doh_failure(ErrorType::ConnectFailure, "t1");

    json j;
    fx.manager()->bucket(0)->to_json(j);

    CHECK(j["targets"]["t1"]["attempts"] == 5);
    CHECK(j["targets"]["t1"]["successes"] == 1);
    CHECK(j["targets"]["t1"]["dns_response_failures"] == 2);
    CHECK(j["targets"]["t1"]["http_status_failures"] == 1);
    CHECK(j["targets"]["t1"]["connect_failures"] == 1);

    // top_rcodes should contain entries for "NOERROR", "SRVFAIL", "PARSE_ERROR"
    REQUIRE(j["targets"]["t1"].contains("top_rcodes"));
    auto &top = j["targets"]["t1"]["top_rcodes"];
    bool found_noerror = false;
    bool found_srvfail = false;
    bool found_parse_error = false;
    for (const auto &entry : top) {
        if (entry.contains("name") && entry["name"] == "NOERROR") {
            found_noerror = true;
            CHECK(entry["estimate"] == 1); // fed exactly once
        }
        if (entry.contains("name") && entry["name"] == "SRVFAIL") {
            found_srvfail = true;
            CHECK(entry["estimate"] == 1);
        }
        if (entry.contains("name") && entry["name"] == "PARSE_ERROR") {
            found_parse_error = true;
            CHECK(entry["estimate"] == 1);
        }
    }
    CHECK(found_noerror);
    CHECK(found_srvfail);
    CHECK(found_parse_error);
    // The 503 (HTTP-failure) response must NOT add an rcode entry — top_rcodes is only
    // recorded for HTTP-success responses, so exactly the three above are present.
    CHECK(top.size() == 3);

    // Histograms is default-ON so response_min_us and response_max_us should appear
    CHECK(j["targets"]["t1"].contains("response_min_us"));
    CHECK(j["targets"]["t1"].contains("response_max_us"));
}

TEST_CASE("NetProbe DoH populates tls_cert_expiry_epoch_sec", "[netprobe][doh][unit]")
{
    UnitFixture fx;

    timespec stamp{9500, 0};
    auto timings = visor::http::HttpTimings{100, 10, 20, 30, 40};
    fx.manager()->process_netprobe_doh_result(200, 0, true, 1786795200, timings, "t1", stamp);

    json j;
    fx.manager()->bucket(0)->to_json(j);

    CHECK(j["targets"]["t1"]["tls_cert_expiry_epoch_sec"] == 1786795200);
}

TEST_CASE("NetProbe DoH http_response_phases group: quantiles present when enabled", "[netprobe][doh][unit]")
{
    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    NetProbeInputStream stream{"netprobe-doh-phases"};
    auto *proxy = stream.add_event_proxy(c);
    auto handler = std::make_unique<NetProbeStreamHandler>("netprobe-doh-phases", proxy, &c);
    handler->config_set<visor::Configurable::StringList>("enable", {"http_response_phases"});
    handler->start();

    auto *mgr = const_cast<NetProbeMetricsManager *>(handler->metrics());

    timespec stamp{7000, 0};
    auto timings = visor::http::HttpTimings{2000, 150, 300, 400, 600};
    mgr->process_netprobe_doh_result(200, 0, true, 0, timings, "doh-phases-tgt", stamp);

    json j;
    mgr->bucket(0)->to_json(j);

    CHECK(j["targets"]["doh-phases-tgt"].contains("response_ttfb_us"));
    CHECK(j["targets"]["doh-phases-tgt"].contains("response_dns_us"));
    CHECK(j["targets"]["doh-phases-tgt"].contains("response_connect_us"));
    CHECK(j["targets"]["doh-phases-tgt"].contains("response_tls_us"));
    // Value assertions (single update => p50 is the fed value): proves each phase field is
    // wired to the right HttpTimings member (dns_us=150, ttfb_us=600), not swapped.
    CHECK(j["targets"]["doh-phases-tgt"]["response_dns_us"]["p50"] == 150);
    CHECK(j["targets"]["doh-phases-tgt"]["response_ttfb_us"]["p50"] == 600);

    handler->stop();
}

TEST_CASE("NetProbe DoH top_rcodes honors topn_count", "[netprobe][doh][unit]")
{
    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    c.config_set<uint64_t>("topn_count", 2); // cap TopN output at 2 entries
    NetProbeInputStream stream{"netprobe-doh-topn"};
    auto *proxy = stream.add_event_proxy(c);
    auto handler = std::make_unique<NetProbeStreamHandler>("netprobe-doh-topn", proxy, &c);
    handler->start();

    auto *mgr = const_cast<NetProbeMetricsManager *>(handler->metrics());
    timespec stamp{7000, 0};
    auto timings = visor::http::HttpTimings{1000, 0, 0, 0, 0};
    // Feed 3 distinct rcodes; with topn_count=2 the settings must be applied to the per-target
    // TopN, so top_rcodes emits at most 2 entries (without the fix it would emit all 3).
    mgr->process_netprobe_doh_result(200, 0, true, 0, timings, "t1", stamp); // NOERROR
    mgr->process_netprobe_doh_result(200, 2, true, 0, timings, "t1", stamp); // SRVFAIL
    mgr->process_netprobe_doh_result(200, 3, true, 0, timings, "t1", stamp); // NXDOMAIN

    json j;
    mgr->bucket(0)->to_json(j);
    REQUIRE(j["targets"]["t1"].contains("top_rcodes"));
    CHECK(j["targets"]["t1"]["top_rcodes"].size() <= 2);

    handler->stop();
}

TEST_CASE("NetProbe DoH http_response_phases group: quantiles absent when not enabled", "[netprobe][doh][unit]")
{
    // Default fixture has Counters + Histograms enabled, NOT HttpResponsePhases
    UnitFixture fx;

    timespec stamp{8000, 0};
    auto timings = visor::http::HttpTimings{2000, 150, 300, 400, 600};
    fx.manager()->process_netprobe_doh_result(200, 0, true, 0, timings, "doh-no-phases", stamp);

    json j;
    fx.manager()->bucket(0)->to_json(j);

    CHECK(!j["targets"]["doh-no-phases"].contains("response_ttfb_us"));
    CHECK(!j["targets"]["doh-no-phases"].contains("response_dns_us"));
    CHECK(!j["targets"]["doh-no-phases"].contains("response_connect_us"));
    CHECK(!j["targets"]["doh-no-phases"].contains("response_tls_us"));
}

namespace {

json json_of(const NetProbeMetricsBucket *bucket)
{
    json j;
    bucket->to_json(j);
    return j;
}

std::string prometheus_of(const NetProbeMetricsBucket *bucket)
{
    visor::PrometheusSerializer out;
    bucket->to_prometheus(out, {});
    return out.finalize();
}

opentelemetry::proto::metrics::v1::ScopeMetrics opentelemetry_of(const NetProbeMetricsBucket *bucket)
{
    opentelemetry::proto::metrics::v1::ScopeMetrics scope;
    timespec start_ts{0, 0};
    timespec end_ts{1, 0};
    bucket->to_opentelemetry(scope, start_ts, end_ts, {});
    return scope;
}

const visor::http::HttpTimings sample_timings{/*total_us*/ 1000, /*dns_us*/ 100, /*connect_us*/ 200, /*tls_us*/ 300, /*ttfb_us*/ 400};

visor::http::HttpSample http_sample(uint16_t status, uint64_t cert_expiry_epoch = 0, uint8_t content_check = 0)
{
    visor::http::HttpSample s;
    s.status = status;
    s.status_ok = (status >= 200 && status < 400);
    s.timings = sample_timings;
    s.content_check = content_check;
    s.cert_expiry_epoch = cert_expiry_epoch;
    return s;
}

// The HTTP and DoH failure paths stamp their event with the wall clock, so window tests do too.
timespec now()
{
    timespec ts;
    std::timespec_get(&ts, TIME_UTC);
    return ts;
}

// The failure counters, which the availability group writes only while they are above 0.
const std::vector<std::string> failure_counters{"connect_failures", "dns_lookup_failures", "packets_timeout", "http_status_failures", "content_failures", "dns_response_failures"};

}

TEST_CASE("counters: an HTTP target writes no DoH series", "[netprobe][doh][unit]")
{
    UnitFixture fx;
    fx.manager()->process_netprobe_http_result(http_sample(200), "web", timespec{9000, 0});
    fx.manager()->process_netprobe_http_failure(ErrorType::ConnectFailure, "web");
    auto *bucket = fx.manager()->bucket(0);

    auto j = json_of(bucket);
    CHECK(!j["targets"]["web"].contains("dns_response_failures"));
    CHECK(!j["targets"]["web"].contains("top_rcodes"));
    CHECK(j["targets"]["web"]["connect_failures"] == 1);

    auto s = prometheus_of(bucket);
    CHECK(s.find("netprobe_dns_response_failures") == std::string::npos);
    CHECK(s.find("netprobe_top_rcodes") == std::string::npos);

    CHECK(visor::test::otel_gauge_sum(opentelemetry_of(bucket), "netprobe_dns_response_failures") == -1);
}

TEST_CASE("counters: a ping or TCP target writes no DoH series", "[netprobe][doh][unit]")
{
    UnitFixture fx;
    fx.manager()->process_failure(ErrorType::Timeout, "gw");

    auto j = json_of(fx.manager()->bucket(0));
    CHECK(!j["targets"]["gw"].contains("dns_response_failures"));
    CHECK(!j["targets"]["gw"].contains("top_rcodes"));
    CHECK(j["targets"]["gw"]["packets_timeout"] == 1);
}

TEST_CASE("counters: a DoH response marks its target as DoH by itself", "[netprobe][doh][unit]")
{
    UnitFixture fx;
    fx.manager()->live_bucket()->process_netprobe_doh(false, 200, 2, true, 0, sample_timings, "doh");

    auto j = json_of(fx.manager()->bucket(0));
    CHECK(j["targets"]["doh"]["dns_response_failures"] == 1);
    CHECK(j["targets"]["doh"].contains("top_rcodes"));
}

TEST_CASE("counters: a DoH target still writes its DoH series", "[netprobe][doh][unit]")
{
    UnitFixture fx;
    fx.manager()->process_netprobe_doh_result(200, 0, true, 0, sample_timings, "doh", timespec{9100, 0});
    auto *bucket = fx.manager()->bucket(0);

    auto j = json_of(bucket);
    CHECK(j["targets"]["doh"]["dns_response_failures"] == 0);
    CHECK(j["targets"]["doh"].contains("top_rcodes"));
    CHECK(prometheus_of(bucket).find("netprobe_dns_response_failures{") != std::string::npos);
    CHECK(visor::test::otel_gauge_sum(opentelemetry_of(bucket), "netprobe_dns_response_failures") == 0);
}

TEST_CASE("counters: a DoH target with only transport failures still writes dns_response_failures", "[netprobe][doh][unit]")
{
    UnitFixture fx;
    fx.manager()->process_netprobe_doh_failure(ErrorType::ConnectFailure, "doh");

    auto j = json_of(fx.manager()->bucket(0));
    CHECK(j["targets"]["doh"]["dns_response_failures"] == 0);
}

TEST_CASE("counters: the DoH flag survives a merge", "[netprobe][doh][unit]")
{
    UnitFixture fx_a(2);
    fx_a.manager()->process_netprobe_doh_failure(ErrorType::ConnectFailure, "doh");

    UnitFixture fx_merged(2);
    auto *merged = const_cast<NetProbeMetricsBucket *>(fx_merged.manager()->bucket(0));
    merged->specialized_merge(*fx_a.manager()->bucket(0), visor::Metric::Aggregate::DEFAULT);

    auto j = json_of(merged);
    CHECK(j["targets"]["doh"]["dns_response_failures"] == 0);
}

TEST_CASE("availability: the group name is accepted and an unknown one is still refused", "[netprobe][availability][unit]")
{
    CHECK_NOTHROW(AvailabilityFixture());
    CHECK_THROWS_AS(GroupsFixture({"no_such_group"}), visor::StreamHandlerException);
}

TEST_CASE("availability: a healthy HTTPS target writes only the always-sent series", "[netprobe][availability][unit]")
{
    AvailabilityFixture fx;
    fx.manager()->process_netprobe_http_result(http_sample(200, 1900000000), "web", now());
    fx.manager()->process_netprobe_http_result(http_sample(200, 1900000000), "web", now());
    auto *bucket = fx.manager()->bucket(0);

    auto j = json_of(bucket);
    std::set<std::string> keys;
    for (const auto &item : j["targets"]["web"].items()) {
        keys.insert(item.key());
    }
    CHECK(keys == std::set<std::string>{"attempts", "successes", "top_status_codes", "tls_cert_expiry_epoch_sec"});
    CHECK(j["targets"]["web"]["attempts"] == 2);
    CHECK(j["targets"]["web"]["successes"] == 2);

    auto s = prometheus_of(bucket);
    for (const std::string name : {"netprobe_attempts{", "netprobe_successes{", "netprobe_top_status_codes{", "netprobe_tls_cert_expiry_epoch_sec{"}) {
        INFO(name);
        CHECK(s.find(name) != std::string::npos);
    }
    for (const auto &name : failure_counters) {
        INFO(name);
        CHECK(s.find("netprobe_" + name) == std::string::npos);
    }
    CHECK(s.find("netprobe_response_histogram_us") == std::string::npos);
    CHECK(s.find("netprobe_response_min_us") == std::string::npos);

    auto scope = opentelemetry_of(bucket);
    CHECK(visor::test::otel_gauge_sum(scope, "netprobe_attempts") == 2);
    CHECK(visor::test::otel_gauge_sum(scope, "netprobe_successes") == 2);
    CHECK(visor::test::otel_gauge_sum(scope, "netprobe_tls_cert_expiry_epoch_sec") == 1900000000);
    for (const auto &name : failure_counters) {
        INFO(name);
        CHECK(visor::test::otel_gauge_sum(scope, "netprobe_" + name) == -1);
    }
}

TEST_CASE("availability: a failing target adds its failure counter for that window only", "[netprobe][availability][unit]")
{
    AvailabilityFixture fx(2);
    fx.manager()->process_netprobe_http_failure(ErrorType::ConnectFailure, "web");
    fx.manager()->process_netprobe_http_result(http_sample(200), "web", now());
    auto *bucket = fx.manager()->bucket(0);

    auto j = json_of(bucket);
    auto s = prometheus_of(bucket);
    auto scope = opentelemetry_of(bucket);
    CHECK(j["targets"]["web"]["connect_failures"] == 1);
    CHECK(s.find("netprobe_connect_failures{") != std::string::npos);
    CHECK(visor::test::otel_gauge_sum(scope, "netprobe_connect_failures") == 1);
    for (const auto &name : failure_counters) {
        if (name == "connect_failures") {
            continue;
        }
        INFO(name);
        CHECK(!j["targets"]["web"].contains(name));
        CHECK(s.find("netprobe_" + name) == std::string::npos);
        CHECK(visor::test::otel_gauge_sum(scope, "netprobe_" + name) == -1);
    }

    auto later = now();
    later.tv_sec += 61;
    fx.handler->check_period_shift(later);
    REQUIRE(fx.manager()->current_periods() == 2);
    fx.manager()->process_netprobe_http_result(http_sample(200), "web", later);

    auto next = json_of(fx.manager()->bucket(0));
    CHECK(next["targets"]["web"]["attempts"] == 1);
    CHECK(!next["targets"]["web"].contains("connect_failures"));
}

TEST_CASE("availability: a target that fails every probe still writes successes as 0", "[netprobe][availability][unit]")
{
    AvailabilityFixture fx;
    fx.manager()->process_netprobe_http_failure(ErrorType::Timeout, "down");
    fx.manager()->process_netprobe_http_failure(ErrorType::Timeout, "down");
    auto *bucket = fx.manager()->bucket(0);

    auto j = json_of(bucket);
    REQUIRE(j["targets"]["down"].contains("successes"));
    CHECK(j["targets"]["down"]["successes"] == 0);
    CHECK(j["targets"]["down"]["attempts"] == 2);
    CHECK(j["targets"]["down"]["packets_timeout"] == 2);
    CHECK(visor::test::otel_gauge_sum(opentelemetry_of(bucket), "netprobe_successes") == 0);
    CHECK(prometheus_of(bucket).find("netprobe_successes{") != std::string::npos);
}

TEST_CASE("availability: content and status failures are written while they happen", "[netprobe][availability][unit]")
{
    AvailabilityFixture fx;
    fx.manager()->process_netprobe_http_result(http_sample(503), "web", now());
    fx.manager()->process_netprobe_http_result(http_sample(200, 0, 2), "web", now());

    auto j = json_of(fx.manager()->bucket(0));
    CHECK(j["targets"]["web"]["http_status_failures"] == 1);
    CHECK(j["targets"]["web"]["content_failures"] == 1);
    CHECK(j["targets"]["web"]["successes"] == 0);
}

TEST_CASE("availability: a DoH target writes dns_response_failures only while above 0", "[netprobe][availability][unit]")
{
    AvailabilityFixture fx_ok;
    fx_ok.manager()->process_netprobe_doh_result(200, 0, true, 0, sample_timings, "doh", now());
    auto ok = json_of(fx_ok.manager()->bucket(0));
    CHECK(ok["targets"]["doh"]["successes"] == 1);
    CHECK(!ok["targets"]["doh"].contains("dns_response_failures"));
    CHECK(!ok["targets"]["doh"].contains("top_rcodes"));

    AvailabilityFixture fx_bad;
    fx_bad.manager()->process_netprobe_doh_result(200, 2, true, 0, sample_timings, "doh", now());
    auto bad = json_of(fx_bad.manager()->bucket(0));
    CHECK(bad["targets"]["doh"]["dns_response_failures"] == 1);
    // availability does not write top_rcodes: a bad rcode shows as dns_response_failures
    CHECK(!bad["targets"]["doh"].contains("top_rcodes"));
    CHECK(prometheus_of(fx_bad.manager()->bucket(0)).find("netprobe_top_rcodes") == std::string::npos);
    CHECK(visor::test::otel_gauge_sum(opentelemetry_of(fx_bad.manager()->bucket(0)), "netprobe_top_rcodes") == -1);
}

TEST_CASE("availability: a TCP target writes timeouts only while above 0", "[netprobe][availability][unit]")
{
    AvailabilityFixture fx;
    fx.manager()->process_netprobe_tcp(true, "gw", now());
    fx.manager()->process_failure(ErrorType::Timeout, "gw");

    auto j = json_of(fx.manager()->bucket(0));
    CHECK(j["targets"]["gw"]["attempts"] == 1);
    REQUIRE(j["targets"]["gw"].contains("successes"));
    CHECK(j["targets"]["gw"]["successes"] == 0);
    CHECK(j["targets"]["gw"]["packets_timeout"] == 1);
    CHECK(!j["targets"]["gw"].contains("connect_failures"));
}

TEST_CASE("availability: a failure counter above 0 in one bucket survives a merge", "[netprobe][availability][unit]")
{
    AvailabilityFixture fx_a(2);
    AvailabilityFixture fx_b(2);
    fx_a.manager()->process_netprobe_http_result(http_sample(200), "web", now());
    fx_b.manager()->process_netprobe_http_failure(ErrorType::ConnectFailure, "web");

    AvailabilityFixture fx_merged(2);
    auto *merged = const_cast<NetProbeMetricsBucket *>(fx_merged.manager()->bucket(0));
    merged->specialized_merge(*fx_a.manager()->bucket(0), visor::Metric::Aggregate::DEFAULT);
    merged->specialized_merge(*fx_b.manager()->bucket(0), visor::Metric::Aggregate::DEFAULT);

    auto j = json_of(merged);
    CHECK(j["targets"]["web"]["attempts"] == 2);
    CHECK(j["targets"]["web"]["successes"] == 1);
    CHECK(j["targets"]["web"]["connect_failures"] == 1);
}

TEST_CASE("availability with counters on writes what counters writes", "[netprobe][availability][unit]")
{
    // an HTTP target and a DoH target, each with a success and failures
    auto feed = [](NetProbeMetricsManager *m) {
        m->process_netprobe_http_result(http_sample(200), "web", now());
        m->process_netprobe_http_failure(ErrorType::ConnectFailure, "web");
        m->process_netprobe_doh_result(200, 0, true, 0, sample_timings, "doh", now());
        m->process_netprobe_doh_result(200, 2, true, 0, sample_timings, "doh", now());
        m->process_netprobe_doh_failure(ErrorType::ConnectFailure, "doh");
    };
    auto check_same_output = [](const NetProbeMetricsBucket *bucket, const NetProbeMetricsBucket *reference) {
        CHECK(json_of(bucket) == json_of(reference));
        CHECK(prometheus_of(bucket) == prometheus_of(reference));
        CHECK(opentelemetry_of(bucket).SerializeAsString() == opentelemetry_of(reference).SerializeAsString());
    };

    SECTION("availability and counters, against the default groups")
    {
        GroupsFixture fx({"availability", "counters"});
        UnitFixture reference;
        feed(fx.manager());
        feed(reference.manager());
        check_same_output(fx.manager()->bucket(0), reference.manager()->bucket(0));
    }

    SECTION("all, against every other group")
    {
        GroupsFixture fx({"all"});
        GroupsFixture reference({"counters", "histograms", "quantiles", "http_response_phases"});
        feed(fx.manager());
        feed(reference.manager());
        check_same_output(fx.manager()->bucket(0), reference.manager()->bucket(0));
    }
}

TEST_CASE("Net Probe TCP tests", "[netprobe][tcp]")
{
    // Requires external network (www.google.com:80) and only asserts
    // attempts >= 0 (always true). The unit tests above cover TCP send/recv
    // and timeout deterministically.
    SKIP("requires external network");
    NetProbeInputStream stream{"net-probe-test"};
    stream.config_set("test_type", "tcp");
    auto targets = std::make_shared<visor::Configurable>();
    auto target = std::make_shared<visor::Configurable>();
    target->config_set("target", "www.google.com");
    target->config_set<uint64_t>("port", 80);
    targets->config_set<std::shared_ptr<visor::Configurable>>("my_target", target);
    stream.config_set<std::shared_ptr<visor::Configurable>>("targets", targets);

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto stream_proxy = stream.add_event_proxy(c);
    NetProbeStreamHandler netprobe_handler{"net-probe-test", stream_proxy, &c};

    netprobe_handler.start();
    stream.start();
    std::this_thread::sleep_for(1s);
    netprobe_handler.stop();
    stream.stop();

    auto event_data = netprobe_handler.metrics()->bucket(0)->event_data_locked();

    CHECK(netprobe_handler.metrics()->current_periods() == 1);
    CHECK(netprobe_handler.metrics()->bucket(0)->period_length() >= 1);

    json j;
    netprobe_handler.metrics()->bucket(0)->to_json(j);

    CHECK(j["targets"]["my_target"]["attempts"] >= 0);
}

namespace {

using Labels = std::map<std::string, std::string>;

std::shared_ptr<const visor::TargetAttributes> gw1_attributes()
{
    return std::make_shared<const visor::TargetAttributes>(visor::TargetAttributes{
        {"gw1", {{"netbox.site.name", "dc-east"}, {"netbox_id", "netbox-device-1"}}}});
}

// What a policy hands its handlers: its own attributes, then `policy` and `handler`.
const visor::LabelMap policy_labels{{"netbox.site.name", "dc-west"}, {"policy", "p"}, {"handler", "h"}};

// The attributes of every datapoint in the scope, by the target they are for.
std::multimap<std::string, Labels> datapoints_by_target(const opentelemetry::proto::metrics::v1::ScopeMetrics &scope)
{
    std::multimap<std::string, Labels> points;
    auto add = [&points](const auto &kvs) {
        Labels labels;
        for (const auto &kv : kvs) {
            labels[kv.key()] = kv.value().string_value();
        }
        points.emplace(labels["target"], labels);
    };
    for (const auto &metric : scope.metrics()) {
        for (const auto &point : metric.gauge().data_points()) {
            add(point.attributes());
        }
        for (const auto &point : metric.summary().data_points()) {
            add(point.attributes());
        }
        for (const auto &point : metric.histogram().data_points()) {
            add(point.attributes());
        }
    }
    return points;
}

// gw1's series carry its own attributes over the policy's; gw2's only the policy's.
void check_target_datapoints(const opentelemetry::proto::metrics::v1::ScopeMetrics &scope)
{
    auto points = datapoints_by_target(scope);
    REQUIRE(points.count("gw1") > 0);
    REQUIRE(points.count("gw2") > 0);
    CHECK(points.size() == points.count("gw1") + points.count("gw2"));
    for (auto [it, end] = points.equal_range("gw1"); it != end; ++it) {
        const auto &labels = it->second;
        CHECK(labels.at("netbox.site.name") == "dc-east");
        CHECK(labels.at("netbox_id") == "netbox-device-1");
        CHECK(labels.at("policy") == "p");
        CHECK(labels.at("handler") == "h");
    }
    for (auto [it, end] = points.equal_range("gw2"); it != end; ++it) {
        const auto &labels = it->second;
        CHECK(labels.at("netbox.site.name") == "dc-west");
        CHECK(labels.count("netbox_id") == 0);
        CHECK(labels.at("policy") == "p");
        CHECK(labels.at("handler") == "h");
    }
}

// The same in Prometheus output, where netbox.site.name is written netbox_site_name.
void check_target_samples(const std::string &text)
{
    size_t gw1 = 0;
    size_t gw2 = 0;
    std::istringstream in(text);
    for (std::string line; std::getline(in, line);) {
        if (line.empty() || line[0] == '#') {
            continue;
        }
        CHECK(line.find("netbox.site.name") == std::string::npos);
        CHECK(line.find("policy=\"p\"") != std::string::npos);
        if (line.find("target=\"gw1\"") != std::string::npos) {
            ++gw1;
            CHECK(line.find("netbox_site_name=\"dc-east\"") != std::string::npos);
            CHECK(line.find("netbox_id=\"netbox-device-1\"") != std::string::npos);
        } else if (line.find("target=\"gw2\"") != std::string::npos) {
            ++gw2;
            CHECK(line.find("netbox_site_name=\"dc-west\"") != std::string::npos);
            CHECK(line.find("netbox_id=") == std::string::npos);
        } else {
            FAIL("a sample for neither target: " << line);
        }
    }
    CHECK(gw1 > 0);
    CHECK(gw2 > 0);
}

void check_target_series(const NetProbeMetricsBucket &bucket)
{
    opentelemetry::proto::metrics::v1::ScopeMetrics scope;
    timespec start_ts{0, 0};
    timespec end_ts{60, 0};
    bucket.to_opentelemetry(scope, start_ts, end_ts, policy_labels);
    check_target_datapoints(scope);

    visor::PrometheusSerializer ser;
    bucket.to_prometheus(ser, policy_labels);
    check_target_samples(ser.finalize());
}

}

TEST_CASE("Per-target attributes override the policy's on that target's series only", "[netprobe][attributes]")
{
    UnitFixture fx(1, gw1_attributes());
    fx.manager()->live_bucket()->process_attempts(false, "gw1");
    fx.manager()->live_bucket()->process_attempts(false, "gw2");

    check_target_series(*fx.manager()->bucket(0));
}

TEST_CASE("Per-target attributes survive a merge", "[netprobe][attributes]")
{
    UnitFixture fx_a(1, gw1_attributes());
    UnitFixture fx_b(1, gw1_attributes());
    fx_a.manager()->live_bucket()->process_attempts(false, "gw1");
    fx_b.manager()->live_bucket()->process_attempts(false, "gw2");

    // as a policy merges like handlers: the first merge starts a fresh bucket, the next merges into it
    auto merged = fx_a.handler->merge(nullptr, 0, false, false);
    REQUIRE(merged);
    CHECK_FALSE(fx_b.handler->merge(merged.get(), 0, false, false));

    check_target_series(static_cast<const NetProbeMetricsBucket &>(*merged));
}

TEST_CASE("Per-target attributes reach the bucket a period shift opens", "[netprobe][attributes]")
{
    UnitFixture fx(2, gw1_attributes());
    timespec later;
    timespec_get(&later, TIME_UTC);
    later.tv_sec += 61;
    fx.handler->check_period_shift(later);
    REQUIRE(fx.manager()->current_periods() == 2);
    fx.manager()->live_bucket()->process_attempts(false, "gw1");
    fx.manager()->live_bucket()->process_attempts(false, "gw2");

    check_target_series(*fx.manager()->bucket(0));
}

namespace {

// Whether the scope has a metric of that name, of any type.
bool otel_has(const opentelemetry::proto::metrics::v1::ScopeMetrics &scope, const std::string &name)
{
    for (const auto &m : scope.metrics()) {
        if (m.name() == name) {
            return true;
        }
    }
    return false;
}

// The estimate top_rcodes holds for `rcode`, or -1 when it holds none.
int64_t top_rcode(const json &target, const std::string &rcode)
{
    for (const auto &entry : target["top_rcodes"]) {
        if (entry["name"] == rcode) {
            return entry["estimate"].get<int64_t>();
        }
    }
    return -1;
}

// The series only HTTP and DoH targets write.
const std::vector<std::string> http_only_series{"top_status_codes", "tls_cert_expiry_epoch_sec", "response_dns_us", "response_connect_us", "response_tls_us", "response_ttfb_us", "response_size_bytes"};

}

TEST_CASE("dns: results and failures count attempts, successes, rcodes and each failure", "[netprobe][dns][unit]")
{
    UnitFixture fx;
    timespec stamp{9200, 0};
    fx.manager()->process_netprobe_dns_result(0, true, 1500, "resolver", stamp);
    fx.manager()->process_netprobe_dns_result(3, true, 1600, "resolver", stamp);
    fx.manager()->process_netprobe_dns_result(2, true, 1700, "resolver", stamp);
    fx.manager()->process_netprobe_dns_result(0, false, 1800, "resolver", stamp);
    fx.manager()->process_netprobe_dns_failure(ErrorType::Timeout, "resolver");
    fx.manager()->process_netprobe_dns_failure(ErrorType::ConnectFailure, "resolver");
    fx.manager()->process_netprobe_dns_failure(ErrorType::InvalidIp, "resolver");
    fx.manager()->process_netprobe_dns_failure(ErrorType::SocketError, "resolver");
    fx.manager()->process_netprobe_dns_failure(ErrorType::DnsLookupFailure, "resolver");

    auto j = json_of(fx.manager()->bucket(0));
    auto &t = j["targets"]["resolver"];
    CHECK(t["attempts"] == 9);
    // only NOERROR that parsed is a success
    CHECK(t["successes"] == 1);
    CHECK(t["dns_response_failures"] == 3);
    CHECK(t["packets_timeout"] == 1);
    CHECK(t["connect_failures"] == 3);
    CHECK(t["dns_lookup_failures"] == 1);
    CHECK(top_rcode(t, "NOERROR") == 1);
    CHECK(top_rcode(t, "NXDOMAIN") == 1);
    CHECK(top_rcode(t, "SRVFAIL") == 1);
    CHECK(top_rcode(t, "PARSE_ERROR") == 1);
    CHECK(t["top_rcodes"].size() == 4);
    // every answer's round trip, under the default histograms group
    CHECK(t["response_min_us"] == 1500);
    CHECK(t["response_max_us"] == 1800);
}

TEST_CASE("dns: the input's signals reach the dns paths, and a failure counts an attempt", "[netprobe][dns][unit]")
{
    UnitFixture fx;
    auto *proxy = static_cast<NetProbeInputEventProxy *>(fx.proxy);
    proxy->probe_dns_result_cb(0, true, 900, "resolver", timespec{9300, 0});
    proxy->probe_fail_cb(ErrorType::Timeout, TestType::DNS, "resolver");
    proxy->probe_fail_cb(ErrorType::ConnectFailure, TestType::DNS, "resolver");

    auto j = json_of(fx.manager()->bucket(0));
    auto &t = j["targets"]["resolver"];
    CHECK(t["attempts"] == 3);
    CHECK(t["successes"] == 1);
    CHECK(t["packets_timeout"] == 1);
    CHECK(t["connect_failures"] == 1);
    CHECK(t["dns_response_failures"] == 0);
    CHECK(top_rcode(t, "NOERROR") == 1);
}

TEST_CASE("dns: a target writes its rcode series and no HTTP-only series", "[netprobe][dns][unit]")
{
    GroupsFixture fx({"all"});
    fx.manager()->process_netprobe_dns_result(0, true, 1000, "resolver", now());
    fx.manager()->process_netprobe_dns_result(3, true, 1200, "resolver", now());
    fx.manager()->process_netprobe_dns_failure(ErrorType::Timeout, "resolver");
    auto *bucket = fx.manager()->bucket(0);

    auto s = prometheus_of(bucket);
    CHECK(s.find("netprobe_attempts{") != std::string::npos);
    CHECK(s.find("netprobe_dns_response_failures{") != std::string::npos);
    CHECK(s.find("rcode=\"NOERROR\"") != std::string::npos);
    CHECK(s.find("rcode=\"NXDOMAIN\"") != std::string::npos);
    CHECK(s.find("netprobe_response_quantiles_us") != std::string::npos);
    CHECK(s.find("netprobe_response_histogram_us") != std::string::npos);
    for (const auto &name : http_only_series) {
        INFO(name);
        CHECK(s.find("netprobe_" + name) == std::string::npos);
    }

    auto scope = opentelemetry_of(bucket);
    CHECK(visor::test::otel_gauge_sum(scope, "netprobe_attempts") == 3);
    CHECK(visor::test::otel_gauge_sum(scope, "netprobe_dns_response_failures") == 1);
    CHECK(visor::test::otel_gauge_sum(scope, "netprobe_top_rcodes") == 2);
    for (const auto &name : http_only_series) {
        INFO(name);
        CHECK_FALSE(otel_has(scope, "netprobe_" + name));
    }

    auto j = json_of(bucket);
    auto &t = j["targets"]["resolver"];
    CHECK(top_rcode(t, "NXDOMAIN") == 1);
    CHECK(t.contains("response_quantiles_us"));
    for (const auto &name : http_only_series) {
        INFO(name);
        // the JSON writes an empty top_status_codes for every target that is not HTTP
        CHECK((!t.contains(name) || (name == "top_status_codes" && t[name].empty())));
    }
}

TEST_CASE("dns: availability writes dns_response_failures and timeouts only while above 0, and no top_rcodes", "[netprobe][dns][availability][unit]")
{
    AvailabilityFixture fx_ok;
    fx_ok.manager()->process_netprobe_dns_result(0, true, 1000, "resolver", now());
    auto ok = prometheus_of(fx_ok.manager()->bucket(0));
    CHECK(ok.find("netprobe_attempts{") != std::string::npos);
    CHECK(ok.find("netprobe_successes{") != std::string::npos);
    for (const auto &name : failure_counters) {
        INFO(name);
        CHECK(ok.find("netprobe_" + name) == std::string::npos);
    }
    CHECK(ok.find("netprobe_top_rcodes") == std::string::npos);

    AvailabilityFixture fx_bad;
    fx_bad.manager()->process_netprobe_dns_result(2, true, 1000, "resolver", now());
    fx_bad.manager()->process_netprobe_dns_failure(ErrorType::Timeout, "resolver");
    auto bad = json_of(fx_bad.manager()->bucket(0));
    CHECK(bad["targets"]["resolver"]["attempts"] == 2);
    CHECK(bad["targets"]["resolver"]["successes"] == 0);
    CHECK(bad["targets"]["resolver"]["dns_response_failures"] == 1);
    CHECK(bad["targets"]["resolver"]["packets_timeout"] == 1);
    CHECK(!bad["targets"]["resolver"].contains("connect_failures"));
    CHECK(!bad["targets"]["resolver"].contains("top_rcodes"));
}

TEST_CASE("dns: counts and rcodes survive a merge", "[netprobe][dns][unit]")
{
    UnitFixture fx_a(2);
    UnitFixture fx_b(2);
    fx_a.manager()->process_netprobe_dns_result(0, true, 1000, "resolver", now());
    fx_b.manager()->process_netprobe_dns_result(3, true, 1000, "resolver", now());
    fx_b.manager()->process_netprobe_dns_failure(ErrorType::ConnectFailure, "resolver");

    UnitFixture fx_merged(2);
    auto *merged = const_cast<NetProbeMetricsBucket *>(fx_merged.manager()->bucket(0));
    merged->specialized_merge(*fx_a.manager()->bucket(0), visor::Metric::Aggregate::DEFAULT);
    merged->specialized_merge(*fx_b.manager()->bucket(0), visor::Metric::Aggregate::DEFAULT);

    auto j = json_of(merged);
    auto &t = j["targets"]["resolver"];
    CHECK(t["attempts"] == 3);
    CHECK(t["successes"] == 1);
    CHECK(t["dns_response_failures"] == 1);
    CHECK(t["connect_failures"] == 1);
    CHECK(top_rcode(t, "NOERROR") == 1);
    CHECK(top_rcode(t, "NXDOMAIN") == 1);
}
