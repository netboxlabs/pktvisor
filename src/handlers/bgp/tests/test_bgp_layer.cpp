#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_test_visor.hpp>
#include <catch2/otel_helpers.hpp>

#include <opentelemetry/proto/metrics/v1/metrics.pb.h>
#include <sstream>

#include "PcapInputStream.h"
#include "BgpStreamHandler.h"

using namespace visor::handler::bgp;
using namespace visor::input::pcap;
using namespace nlohmann;

TEST_CASE("Parse BGP tests", "[pcap][bgp]")
{
    PcapInputStream stream{"pcap-test"};
    stream.config_set("pcap_file", "tests/fixtures/bgp.pcap");
    stream.config_set("bpf", "");

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto stream_proxy = stream.add_event_proxy(c);
    BgpStreamHandler bgp_handler{"bgp-test", stream_proxy, &c};

    bgp_handler.start();
    stream.start();
    bgp_handler.stop();
    stream.stop();

    auto counters = bgp_handler.metrics()->bucket(0)->counters();
    auto event_data = bgp_handler.metrics()->bucket(0)->event_data_locked();

    CHECK(bgp_handler.metrics()->current_periods() == 1);
    CHECK(bgp_handler.metrics()->start_tstamp().tv_sec == 1453594491);
    CHECK(bgp_handler.metrics()->start_tstamp().tv_nsec == 508326000);

    CHECK(bgp_handler.metrics()->end_tstamp().tv_sec == 1453594495);
    CHECK(bgp_handler.metrics()->end_tstamp().tv_nsec == 971400000);

    CHECK(bgp_handler.metrics()->bucket(0)->period_length() == 4);

    json j;
    bgp_handler.metrics()->bucket(0)->to_json(j);

    CHECK(event_data.num_events->value() == 9);

    CHECK(counters.OPEN.value() == 2);
    CHECK(counters.UPDATE.value() == 4);
    CHECK(counters.NOTIFICATION.value() == 0);
    CHECK(counters.KEEPALIVE.value() == 3);
    CHECK(counters.ROUTEREFRESH.value() == 0);
    CHECK(counters.filtered.value() == 0);
    CHECK(counters.total.value() == 9);

}

TEST_CASE("Parse BGP sessions the capture joined without their SYN", "[pcap][bgp]")
{
    // no SYN in this capture: PcapPlusPlus skips the empty ACK, so it opens the session on a BGP message
    PcapInputStream stream{"pcap-test"};
    stream.config_set("pcap_file", "tests/fixtures/bgp_no_syn.pcap");
    stream.config_set("bpf", "");

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto stream_proxy = stream.add_event_proxy(c);
    BgpStreamHandler bgp_handler{"bgp-test", stream_proxy, &c};

    bgp_handler.start();
    stream.start();
    bgp_handler.stop();
    stream.stop();

    auto counters = bgp_handler.metrics()->bucket(0)->counters();

    CHECK(counters.OPEN.value() == 2);
    CHECK(counters.UPDATE.value() == 4);
    CHECK(counters.KEEPALIVE.value() == 3);
    CHECK(counters.total.value() == 9);
}

TEST_CASE("Parse BGP messages that share or span TCP segments", "[pcap][bgp]")
{
    // two KEEPALIVEs in one segment; an UPDATE split inside its length, whose second part also carries a KEEPALIVE;
    // and an UPDATE split inside its marker
    PcapInputStream stream{"pcap-test"};
    stream.config_set("pcap_file", "tests/fixtures/bgp_split_messages.pcap");
    stream.config_set("bpf", "");

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto stream_proxy = stream.add_event_proxy(c);
    BgpStreamHandler bgp_handler{"bgp-test", stream_proxy, &c};

    bgp_handler.start();
    stream.start();
    bgp_handler.stop();
    stream.stop();

    auto counters = bgp_handler.metrics()->bucket(0)->counters();

    CHECK(counters.OPEN.value() == 2);
    CHECK(counters.UPDATE.value() == 2);
    CHECK(counters.KEEPALIVE.value() == 3);
    CHECK(counters.total.value() == 7);
}

TEST_CASE("Parse BGP sessions the capture joined in the middle of a message", "[pcap][bgp]")
{
    // the first segment starts with the tail of an UPDATE that ends in ones, then a KEEPALIVE
    PcapInputStream stream{"pcap-test"};
    stream.config_set("pcap_file", "tests/fixtures/bgp_no_syn_mid_message.pcap");
    stream.config_set("bpf", "");

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto stream_proxy = stream.add_event_proxy(c);
    BgpStreamHandler bgp_handler{"bgp-test", stream_proxy, &c};

    bgp_handler.start();
    stream.start();
    bgp_handler.stop();
    stream.stop();

    auto counters = bgp_handler.metrics()->bucket(0)->counters();

    CHECK(counters.UPDATE.value() == 1);
    CHECK(counters.KEEPALIVE.value() == 2);
    CHECK(counters.total.value() == 3);
}

TEST_CASE("Parse BGP sessions that carry data that is not BGP between messages", "[pcap][bgp]")
{
    // a KEEPALIVE, data that is not BGP and ends in ones, then a KEEPALIVE whose marker continues the run of ones
    PcapInputStream stream{"pcap-test"};
    stream.config_set("pcap_file", "tests/fixtures/bgp_non_bgp_data.pcap");
    stream.config_set("bpf", "");

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto stream_proxy = stream.add_event_proxy(c);
    BgpStreamHandler bgp_handler{"bgp-test", stream_proxy, &c};

    bgp_handler.start();
    stream.start();
    bgp_handler.stop();
    stream.stop();

    auto counters = bgp_handler.metrics()->bucket(0)->counters();

    CHECK(counters.KEEPALIVE.value() == 2);
    CHECK(counters.total.value() == 2);
}

TEST_CASE("Parse BGP messages into the period of their own packet", "[pcap][bgp]")
{
    // one session: a keepalive from each side, then two more 70 s later, in the next period
    PcapInputStream stream{"pcap-test"};
    stream.config_set("pcap_file", "tests/fixtures/bgp_keepalives_two_periods.pcap");
    stream.config_set("bpf", "");

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 2);
    auto stream_proxy = stream.add_event_proxy(c);
    BgpStreamHandler bgp_handler{"bgp-test", stream_proxy, &c};

    bgp_handler.start();
    stream.start();
    bgp_handler.stop();
    stream.stop();

    CHECK(bgp_handler.metrics()->current_periods() == 2);
    CHECK(bgp_handler.metrics()->bucket(0)->counters().KEEPALIVE.value() == 2);
    CHECK(bgp_handler.metrics()->bucket(1)->counters().KEEPALIVE.value() == 2);
}

TEST_CASE("BGP to_prometheus and to_opentelemetry backends", "[pcap][bgp][backends]")
{
    PcapInputStream stream{"pcap-test"};
    stream.config_set("pcap_file", "tests/fixtures/bgp.pcap");
    stream.config_set("bpf", "");

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto stream_proxy = stream.add_event_proxy(c);
    BgpStreamHandler bgp_handler{"bgp-test", stream_proxy, &c};

    bgp_handler.start();
    stream.start();
    bgp_handler.stop();
    stream.stop();

    // Counter values come from the existing parse test: total=9, OPEN=2,
    // UPDATE=4, KEEPALIVE=3. They must round-trip identically through both
    // backends.
    visor::PrometheusSerializer prom;
    bgp_handler.metrics()->bucket(0)->to_prometheus(prom, {});
    auto prom_text = prom.finalize();
    CHECK(prom_text.find("bgp_wire_packets_total{} 9") != std::string::npos);
    CHECK(prom_text.find("bgp_wire_packets_open{} 2") != std::string::npos);
    CHECK(prom_text.find("bgp_wire_packets_update{} 4") != std::string::npos);
    CHECK(prom_text.find("bgp_wire_packets_keepalive{} 3") != std::string::npos);

    opentelemetry::proto::metrics::v1::ScopeMetrics scope;
    timespec start_ts{}, end_ts{};
    bgp_handler.metrics()->bucket(0)->to_opentelemetry(scope, start_ts, end_ts, {});
    using visor::test::otel_gauge_value;
    CHECK(otel_gauge_value(scope, "bgp_wire_packets_total") == 9);
    CHECK(otel_gauge_value(scope, "bgp_wire_packets_open") == 2);
    CHECK(otel_gauge_value(scope, "bgp_wire_packets_keepalive") == 3);
}
