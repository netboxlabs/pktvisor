#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_test_visor.hpp>
#include <catch2/matchers/catch_matchers.hpp>

#include <catch2/otel_helpers.hpp>
#include <opentelemetry/proto/metrics/v1/metrics.pb.h>
#include <atomic>
#include <chrono>
#include <limits>
#include <optional>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/PcapFileDevice.h>
#include <pcapplusplus/UdpLayer.h>
#include <set>
#include <sstream>
#include <thread>
#include <type_traits>
#include <uv.h>
#include <variant>

#include "FlowInputStream.h"
#include "FlowStreamHandler.h"
#include "IpPort.h"
#include "PrometheusSerializer.h"

using namespace visor::handler::flow;

namespace {
// A NetFlow sample with one flow of 3 packets and 4,500 bytes, in at interface 1 and out at interface 2, that the
// exporter sent with the given sampling rate (0 when it sent none)
NFSample netflow_sample(uint32_t sampling_rate)
{
    NFSample sample{};
    sample.version = 9;
    NFSample::Flows flow{};
    flow.src_ip = {198, 51, 100, 1};
    flow.dst_ip = {203, 0, 113, 1};
    flow.if_index_in = 1;
    flow.if_index_out = 2;
    flow.protocol = 17;
    flow.src_port = 5000;
    flow.dst_port = 53;
    flow.flow_packets = 3;
    flow.flow_octets = 4500;
    flow.sampling_rate = sampling_rate;
    sample.flows.push_back(flow);
    return sample;
}

// A device_map entry named name, with no interfaces, and the given sample_rate unless it is empty
std::shared_ptr<visor::Configurable> device_with_sample_rate(const std::string &name, std::optional<std::variant<uint64_t, std::string>> sample_rate)
{
    auto device = std::make_shared<visor::Configurable>();
    device->config_set("name", name);
    device->config_set<std::shared_ptr<visor::Configurable>>("interfaces", std::make_shared<visor::Configurable>());
    if (sample_rate.has_value()) {
        std::visit([&device](auto &&value) { device->config_set("sample_rate", value); }, *sample_rate);
    }
    return device;
}
}

TEST_CASE("Parse sflow stream", "[sflow][flow]")
{

    FlowInputStream stream{"sflow-test"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("pcap_file", "tests/fixtures/ecmp.pcap");
    visor::network::IpPort::set_csv_iana_ports("tests/fixtures/pktvisor-port-service-names.csv");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    flow_handler.config_set<visor::Configurable::StringList>("enable", visor::Configurable::StringList({"top_tos"}));

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    auto event_data = flow_handler.metrics()->bucket(0)->event_data_locked();

    // confirmed with wireshark
    CHECK(event_data.num_events->value() == 9279);
    CHECK(event_data.num_samples->value() == 9279);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);

    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["cardinality"]["dst_ips_out"] == 4);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["cardinality"]["src_ips_in"] == 4);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["cardinality"]["dst_ports_out"] == 23);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["cardinality"]["src_ports_in"] == 9);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_in_src_ips_bytes"][0]["estimate"] == 108027400000);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_in_src_ips_bytes"][0]["name"] == "10.4.1.2");
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_out_src_ips_packets"][0]["estimate"] == 5160000);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_out_src_ips_packets"][0]["name"] == "10.4.4.2");
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_in_dst_ports_bytes"][0]["estimate"] == 170879120000);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_in_dst_ports_bytes"][0]["name"] == "commplex-link");
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_in_src_ports_bytes"][0]["name"] == "dynamic-client");
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_in_src_ip_ports_bytes"][0]["estimate"] == 108027400000);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_in_src_ip_ports_bytes"][0]["name"] == "10.4.1.2:dynamic-client");
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_in_dscp_bytes"][0]["estimate"] == 170879120000);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_in_dscp_bytes"][0]["name"] == "CS0");
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_in_ecn_packets"][0]["estimate"] == 112600000);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_in_ecn_packets"][0]["name"] == "ECT(0)");
}

namespace {
// Reads pcap_file through a flow handler holding num_periods periods, as pktvisor-reader does
void read_flow_pcap_file(FlowStreamHandler &flow_handler, FlowInputStream &stream)
{
    flow_handler.config_set("recorded_stream", true);
    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();
}
}

TEST_CASE("sflow pcap file period is the capture's", "[sflow][flow][file]")
{
    // ecmp.pcap holds 600 s of sFlow, from 1426272354 to 1426272954
    FlowInputStream stream{"sflow-period-test"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("pcap_file", "tests/fixtures/ecmp.pcap");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-period-test", stream_proxy, &c};
    read_flow_pcap_file(flow_handler, stream);

    CHECK(flow_handler.metrics()->current_periods() == 1);
    CHECK(flow_handler.metrics()->bucket(0)->start_tstamp().tv_sec == 1426272354);
    CHECK(flow_handler.metrics()->bucket(0)->period_length() == 600);
}

TEST_CASE("netflow pcap file period is the capture's", "[netflow][flow][file]")
{
    // nf9.pcap holds 348 s of NetFlow v9, from 1508409869 to 1508410217
    FlowInputStream stream{"netflow-period-test"};
    stream.config_set("flow_type", "netflow");
    stream.config_set("pcap_file", "tests/fixtures/nf9.pcap");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-period-test", stream_proxy, &c};
    read_flow_pcap_file(flow_handler, stream);

    CHECK(flow_handler.metrics()->current_periods() == 1);
    CHECK(flow_handler.metrics()->bucket(0)->start_tstamp().tv_sec == 1508409869);
    CHECK(flow_handler.metrics()->bucket(0)->period_length() == 348);
}

TEST_CASE("sflow pcap file shifts periods on capture time", "[sflow][flow][file]")
{
    // ecmp.pcap's 600 s fill every one of 5 periods; the live one ends with the capture
    FlowInputStream stream{"sflow-shift-test"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("pcap_file", "tests/fixtures/ecmp.pcap");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 5);
    FlowStreamHandler flow_handler{"flow-shift-test", stream_proxy, &c};
    read_flow_pcap_file(flow_handler, stream);

    CHECK(flow_handler.metrics()->current_periods() == 5);
    auto live = flow_handler.metrics()->bucket(0);
    CHECK(live->start_tstamp().tv_sec > 1426272954 - 60);
    CHECK(live->end_tstamp().tv_sec == 1426272954);
    CHECK(live->period_length() == 1426272954 - live->start_tstamp().tv_sec);
    auto oldest = flow_handler.metrics()->bucket(4);
    CHECK(oldest->period_length() == 60);
}

TEST_CASE("netflow pcap file shifts periods on capture time, not export time", "[netflow][flow][file]")
{
    // nf9.pcap's packets are captured at 1508409869 (3), 1508409985 and 1508410217, and each carries an export
    // time 20 s after its capture time; periods open at the capture times
    FlowInputStream stream{"netflow-shift-test"};
    stream.config_set("flow_type", "netflow");
    stream.config_set("pcap_file", "tests/fixtures/nf9.pcap");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 5);
    FlowStreamHandler flow_handler{"flow-shift-test", stream_proxy, &c};
    read_flow_pcap_file(flow_handler, stream);

    REQUIRE(flow_handler.metrics()->current_periods() == 3);
    CHECK(flow_handler.metrics()->bucket(0)->start_tstamp().tv_sec == 1508410217);
    CHECK(flow_handler.metrics()->bucket(0)->period_length() == 0);
    CHECK(flow_handler.metrics()->bucket(1)->start_tstamp().tv_sec == 1508409985);
    CHECK(flow_handler.metrics()->bucket(1)->period_length() == 232);
    CHECK(flow_handler.metrics()->bucket(2)->start_tstamp().tv_sec == 1508409869);
    CHECK(flow_handler.metrics()->bucket(2)->period_length() == 116);
}

TEST_CASE("Parse sflow with enrichment", "[sflow][flow]")
{
    FlowInputStream stream{"sflow-test"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("pcap_file", "tests/fixtures/ecmp.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    auto device_map = std::make_shared<visor::Configurable>();

    auto device = std::make_shared<visor::Configurable>();
    device->config_set("name", "route1");
    device->config_set("description", "cisco");
    auto interface = std::make_shared<visor::Configurable>();
    interface->config_set("name", "eth0");
    interface->config_set("description", "provide Y");
    auto interfaces_map = std::make_shared<visor::Configurable>();
    interfaces_map->config_set<std::shared_ptr<visor::Configurable>>("37", interface);
    device->config_set<std::shared_ptr<visor::Configurable>>("interfaces", interfaces_map);
    device_map->config_set<std::shared_ptr<visor::Configurable>>("192.168.0.11", device);

    device = std::make_shared<visor::Configurable>();
    device->config_set("name", "route2");
    interface = std::make_shared<visor::Configurable>();
    interface->config_set("name", "eth3");
    interfaces_map = std::make_shared<visor::Configurable>();
    interfaces_map->config_set<std::shared_ptr<visor::Configurable>>("4", interface);
    device->config_set<std::shared_ptr<visor::Configurable>>("interfaces", interfaces_map);
    device_map->config_set<std::shared_ptr<visor::Configurable>>("192.168.0.12", device);

    flow_handler.config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);

    auto devices = std::make_shared<visor::Configurable>();
    devices->config_set<visor::Configurable::StringList>("192.168.0.11", {"37", "4", "52"});
    devices->config_set<visor::Configurable::StringList>("192.168.0.12", {"37", "4", "52"});
    devices->config_set<visor::Configurable::StringList>("192.168.0.13", {"37", "4", "52"});
    flow_handler.config_set<std::shared_ptr<visor::Configurable>>("only_device_interfaces", devices);
    flow_handler.config_set<visor::Configurable::StringList>("enable", visor::Configurable::StringList({"top_interfaces"}));

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    auto event_data = flow_handler.metrics()->bucket(0)->event_data_locked();

    // confirmed with wireshark
    CHECK(event_data.num_events->value() == 9279);
    CHECK(event_data.num_samples->value() == 9279);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    CHECK(j["devices"]["route1"]["top_in_interfaces_bytes"][0]["name"] == "eth0");
    CHECK(j["devices"]["route2"]["top_in_interfaces_bytes"][0]["name"] == "eth3");
    CHECK(j["devices"]["192.168.0.13"]["top_in_interfaces_bytes"][0]["name"] == "52");
}

TEST_CASE("Parse sflow stream without sampling", "[sflow][flow]")
{

    FlowInputStream stream{"sflow-test"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("pcap_file", "tests/fixtures/ecmp.pcap");
    visor::network::IpPort::set_csv_iana_ports("tests/fixtures/pktvisor-port-service-names.csv");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    flow_handler.config_set<bool>("sample_rate_scaling", false);

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    auto event_data = flow_handler.metrics()->bucket(0)->event_data_locked();

    // confirmed with wireshark
    CHECK(event_data.num_events->value() == 9279);
    CHECK(event_data.num_samples->value() == 9279);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);

    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["cardinality"]["dst_ips_out"] == 4);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["cardinality"]["src_ips_in"] == 4);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["cardinality"]["dst_ports_out"] == 23);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["cardinality"]["src_ports_in"] == 9);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_in_src_ips_bytes"][0]["estimate"] == 5401370);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_in_src_ips_bytes"][0]["name"] == "10.4.1.2");
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_out_src_ips_packets"][0]["estimate"] == 258);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_out_src_ips_packets"][0]["name"] == "10.4.4.2");
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_out_dst_ports_bytes"][0]["estimate"] == 18060);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_out_src_ip_ports_bytes"][0]["estimate"] == 18060);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_out_src_ip_ports_bytes"][0]["name"] == "10.4.4.2:commplex-link");
}

TEST_CASE("Parse sflow stream with ip filter", "[sflow][flow]")
{
    visor::network::IpPort::set_csv_iana_ports("tests/fixtures/pktvisor-port-service-names.csv");

    FlowInputStream stream{"sflow-test"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("pcap_file", "tests/fixtures/ecmp.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    flow_handler.config_set<visor::Configurable::StringList>("only_ips", {"10.4.3.2/24"});

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    auto event_data = flow_handler.metrics()->bucket(0)->event_data_locked();

    // confirmed with wireshark
    CHECK(event_data.num_events->value() == 9279);
    CHECK(event_data.num_samples->value() == 9279);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);

    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["cardinality"]["dst_ips_out"] == 2);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["cardinality"]["src_ips_in"] == 2);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["cardinality"]["dst_ports_out"] == 13);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["cardinality"]["src_ports_in"] == 4);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_in_src_ips_bytes"][0]["estimate"] == 62851720000);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_in_src_ips_bytes"][0]["name"] == "10.4.3.2");
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_out_src_ips_packets"][0]["estimate"] == 5160000);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_out_src_ips_packets"][0]["name"] == "10.4.4.2");
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_in_dst_ports_bytes"][0]["estimate"] == 62851720000);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_in_src_ip_ports_bytes"][0]["estimate"] == 62851720000);
    CHECK(j["devices"]["192.168.0.13"]["interfaces"]["52"]["top_in_src_ip_ports_bytes"][0]["name"] == "10.4.3.2:registered-40k");
}

TEST_CASE("Parse sflow stream with device filter", "[sflow][flow]")
{
    visor::network::IpPort::set_csv_iana_ports("tests/fixtures/pktvisor-port-service-names.csv");

    FlowInputStream stream{"sflow-test"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("pcap_file", "tests/fixtures/ecmp.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    auto devices = std::make_shared<visor::Configurable>();
    devices->config_set<visor::Configurable::StringList>("192.168.0.11", {"*"});
    flow_handler.config_set<std::shared_ptr<visor::Configurable>>("only_device_interfaces", devices);

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    auto event_data = flow_handler.metrics()->bucket(0)->event_data_locked();

    // confirmed with wireshark
    CHECK(event_data.num_events->value() == 9279);
    CHECK(event_data.num_samples->value() == 9279);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);

    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["cardinality"]["dst_ips_out"] == 2);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["cardinality"]["src_ips_in"] == 2);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["cardinality"]["dst_ports_out"] == 16);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["cardinality"]["src_ports_in"] == 16);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["top_in_src_ips_bytes"][0]["estimate"] == 264021720000);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["top_in_src_ips_bytes"][0]["name"] == "10.4.1.2");
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["top_out_src_ips_packets"][0]["estimate"] == 8040000);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["top_out_src_ips_packets"][0]["name"] == "10.4.2.2");
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["top_in_dst_ports_bytes"][0]["estimate"] == 264021720000);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["top_out_src_ip_ports_bytes"][0]["estimate"] == 563840000);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["top_out_src_ip_ports_bytes"][0]["name"] == "10.4.2.2:commplex-link");

    CHECK(j["devices"]["192.168.0.13"]["records_filtered"] == 7189);
}

TEST_CASE("Parse sflow stream with port filter", "[sflow][flow]")
{
    visor::network::IpPort::set_csv_iana_ports("tests/fixtures/pktvisor-port-service-names.csv");

    FlowInputStream stream{"sflow-test"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("pcap_file", "tests/fixtures/ecmp.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    flow_handler.config_set<visor::Configurable::StringList>("only_ports", {"40265", "40400-40500"});

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    auto event_data = flow_handler.metrics()->bucket(0)->event_data_locked();

    // confirmed with wireshark
    CHECK(event_data.num_events->value() == 9279);
    CHECK(event_data.num_samples->value() == 9279);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);

    CHECK(j["devices"]["192.168.0.11"]["records_flows"] == 892);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"] == nullptr);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["38"]["cardinality"]["dst_ips_out"] == 2);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["38"]["cardinality"]["src_ips_in"] == 2);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["38"]["cardinality"]["dst_ports_out"] == 2);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["38"]["cardinality"]["src_ports_in"] == 2);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["38"]["top_out_src_ips_bytes"][0]["estimate"] == 71400000);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["38"]["top_out_src_ips_bytes"][0]["name"] == "10.4.4.2");
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["38"]["top_in_src_ips_packets"][0]["estimate"] == 16820000);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["38"]["top_in_src_ips_packets"][0]["name"] == "10.4.3.2");
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["38"]["top_in_dst_ports_bytes"][0]["estimate"] == 25532760000);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["38"]["top_out_src_ip_ports_bytes"][0]["estimate"] == 71400000);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["38"]["top_out_src_ip_ports_bytes"][0]["name"] == "10.4.4.2:commplex-link");
}

TEST_CASE("Parse sflow stream with subnet summary", "[sflow][flow]")
{

    FlowInputStream stream{"sflow-test"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("pcap_file", "tests/fixtures/ecmp.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    flow_handler.config_set<visor::Configurable::StringList>("subnets_for_summarization", {"10.4.0.0/16"});
    flow_handler.config_set<visor::Configurable::StringList>("exclude_ips_from_summarization", {"10.4.4.0/24"});
    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    auto event_data = flow_handler.metrics()->bucket(0)->event_data_locked();

    // confirmed with wireshark
    CHECK(event_data.num_events->value() == 9279);
    CHECK(event_data.num_samples->value() == 9279);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);

    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["4"]["top_in_src_ips_bytes"][0]["estimate"] == 399800000);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["4"]["top_in_src_ips_bytes"][0]["name"] == "10.4.4.2");
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["38"]["top_in_src_ips_bytes"][0]["estimate"] == 249921240000);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["38"]["top_in_src_ips_bytes"][0]["name"] == "10.4.0.0/16");
}

TEST_CASE("Parse sflow stream with subnet summary wildcard", "[sflow][flow]")
{

    FlowInputStream stream{"sflow-test"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("pcap_file", "tests/fixtures/ecmp.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    flow_handler.config_set<visor::Configurable::StringList>("subnets_for_summarization", {"0.0.0.0/16"});
    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    auto event_data = flow_handler.metrics()->bucket(0)->event_data_locked();

    // confirmed with wireshark
    CHECK(event_data.num_events->value() == 9279);
    CHECK(event_data.num_samples->value() == 9279);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);

    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["4"]["top_in_src_ips_bytes"][0]["estimate"] == 738240000);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["4"]["top_in_src_ips_bytes"][0]["name"] == "10.4.0.0/16");
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["38"]["top_in_src_ips_bytes"][0]["estimate"] == 249921240000);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["38"]["top_in_src_ips_bytes"][0]["name"] == "10.4.0.0/16");
}

TEST_CASE("Flow handler error with multiple wildcards", "[sflow][flow]")
{
    FlowInputStream stream{"sflow-test"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("pcap_file", "tests/fixtures/ecmp.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    flow_handler.config_set<visor::Configurable::StringList>("subnets_for_summarization", {"0.0.0.0/16", "0.0.0.0/24"});
    REQUIRE_THROWS_WITH(flow_handler.start(), "FlowHandler: 'subnets_for_summarization' only allows one ipv4 and one ipv6 wildcard");
}

TEST_CASE("Parse sflow stream with interfaces filter", "[sflow][flow]")
{

    FlowInputStream stream{"sflow-test"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("pcap_file", "tests/fixtures/ecmp.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    auto devices = std::make_shared<visor::Configurable>();
    devices->config_set<visor::Configurable::StringList>("192.168.0.11", {"37", "4", "35-37"});
    flow_handler.config_set<std::shared_ptr<visor::Configurable>>("only_device_interfaces", devices);
    flow_handler.config_set<visor::Configurable::StringList>("only_directions", {"in"});

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    auto event_data = flow_handler.metrics()->bucket(0)->event_data_locked();

    // confirmed with wireshark
    CHECK(event_data.num_events->value() == 9279);
    CHECK(event_data.num_samples->value() == 9279);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);

    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["cardinality"]["dst_ips_out"] == 1);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["cardinality"]["src_ips_in"] == 1);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["cardinality"]["dst_ports_out"] == 1);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["cardinality"]["src_ports_in"] == 15);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["top_in_src_ips_bytes"][0]["estimate"] == 264021720000);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["top_in_src_ips_bytes"][0]["name"] == "10.4.1.2");
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["top_out_src_ips_packets"][0]["name"] == nullptr);
    CHECK(j["devices"]["192.168.0.11"]["interfaces"]["37"]["top_out_src_ips_and_port_bytes"][0]["estimate"] == nullptr);
}

TEST_CASE("Parse netflow v5 stream", "[netflow][flow]")
{

    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    stream.config_set("pcap_file", "tests/fixtures/nf5.pcap");
    visor::network::IpPort::set_csv_iana_ports("tests/fixtures/pktvisor-port-service-names.csv");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    flow_handler.config_set<visor::Configurable::StringList>("enable", visor::Configurable::StringList({"top_tos"}));

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    auto event_data = flow_handler.metrics()->bucket(0)->event_data_locked();

    // confirmed with wireshark
    CHECK(event_data.num_events->value() == 2);
    CHECK(event_data.num_samples->value() == 2);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);

    CHECK(j["devices"]["10.0.0.2"]["records_flows"] == 3);
    CHECK(j["devices"]["10.0.0.2"]["interfaces"]["0"]["cardinality"]["dst_ips_out"] == 2);
    CHECK(j["devices"]["10.0.0.2"]["interfaces"]["0"]["cardinality"]["src_ips_in"] == 1);
    CHECK(j["devices"]["10.0.0.2"]["interfaces"]["0"]["cardinality"]["dst_ports_out"] == 3);
    CHECK(j["devices"]["10.0.0.2"]["interfaces"]["0"]["cardinality"]["src_ports_in"] == 2);
    CHECK(j["devices"]["10.0.0.2"]["interfaces"]["0"]["top_in_src_ips_bytes"][0]["estimate"] == 1720);
    CHECK(j["devices"]["10.0.0.2"]["interfaces"]["0"]["top_in_src_ips_packets"][0]["estimate"] == 33);
    CHECK(j["devices"]["10.0.0.2"]["interfaces"]["0"]["top_in_dscp_bytes"][0]["estimate"] == 1220);
    CHECK(j["devices"]["10.0.0.2"]["interfaces"]["0"]["top_in_dscp_bytes"][0]["name"] == "CS6");
    CHECK(j["devices"]["10.0.0.2"]["interfaces"]["0"]["top_in_ecn_packets"][0]["estimate"] == 33);
    CHECK(j["devices"]["10.0.0.2"]["interfaces"]["0"]["top_in_ecn_packets"][0]["name"] == "Not-ECT");
    CHECK(j["devices"]["10.0.0.2"]["interfaces"]["0"]["top_in_dst_ports_bytes"][0]["estimate"] == 1128);
    CHECK(j["devices"]["10.0.0.2"]["interfaces"]["0"]["top_in_dst_ports_bytes"][0]["name"] == "telnet");
}

TEST_CASE("Flow device keys in IPv4-mapped form match IPv4 devices", "[netflow][flow]")
{
    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    stream.config_set("pcap_file", "tests/fixtures/nf5.pcap");
    visor::network::IpPort::set_csv_iana_ports("tests/fixtures/pktvisor-port-service-names.csv");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};

    // keys written for a :: listener, which used to name IPv4 exporters by their IPv4-mapped address
    auto interface = std::make_shared<visor::Configurable>();
    interface->config_set("name", "uplink");
    auto interfaces_map = std::make_shared<visor::Configurable>();
    interfaces_map->config_set<std::shared_ptr<visor::Configurable>>("0", interface);
    auto device = std::make_shared<visor::Configurable>();
    device->config_set("name", "router-a");
    device->config_set<std::shared_ptr<visor::Configurable>>("interfaces", interfaces_map);
    auto device_map = std::make_shared<visor::Configurable>();
    device_map->config_set<std::shared_ptr<visor::Configurable>>("::ffff:10.0.0.2", device);
    flow_handler.config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);

    auto devices = std::make_shared<visor::Configurable>();
    devices->config_set<visor::Configurable::StringList>("::ffff:10.0.0.2", {"*"});
    flow_handler.config_set<std::shared_ptr<visor::Configurable>>("only_device_interfaces", devices);

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    CHECK(j["devices"]["router-a"]["records_flows"] == 3);
    CHECK_FALSE(j["devices"].contains("10.0.0.2"));
}

TEST_CASE("Flow device keys in IPv4 form take precedence over the same device in IPv4-mapped form", "[netflow][flow]")
{
    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    stream.config_set("pcap_file", "tests/fixtures/nf5.pcap");
    visor::network::IpPort::set_csv_iana_ports("tests/fixtures/pktvisor-port-service-names.csv");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};

    // any spelling of the IPv4-mapped address names the same device
    std::string mapped;
    SECTION("dotted")
    {
        mapped = "::ffff:10.0.0.2";
    }
    SECTION("uppercase")
    {
        mapped = "::FFFF:10.0.0.2";
    }
    SECTION("hex")
    {
        mapped = "::ffff:a00:2";
    }
    SECTION("expanded")
    {
        mapped = "0:0:0:0:0:ffff:10.0.0.2";
    }

    // the mapped key is set first, so it is the one read last here
    auto device_map = std::make_shared<visor::Configurable>();
    for (const auto &[key, name] : {std::pair{mapped, "router-mapped"}, std::pair{std::string{"10.0.0.2"}, "router-ipv4"}}) {
        auto device = std::make_shared<visor::Configurable>();
        device->config_set("name", name);
        device->config_set<std::shared_ptr<visor::Configurable>>("interfaces", std::make_shared<visor::Configurable>());
        device_map->config_set<std::shared_ptr<visor::Configurable>>(key, device);
    }
    flow_handler.config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);

    // the exporter's flows are on interface 0: only the IPv4 key keeps them
    auto devices = std::make_shared<visor::Configurable>();
    devices->config_set<visor::Configurable::StringList>(mapped, {"99"});
    devices->config_set<visor::Configurable::StringList>("10.0.0.2", {"*"});
    flow_handler.config_set<std::shared_ptr<visor::Configurable>>("only_device_interfaces", devices);

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    CHECK(j["devices"]["router-ipv4"]["records_flows"] == 3);
    CHECK_FALSE(j["devices"].contains("router-mapped"));
}

TEST_CASE("Flow sFlow agent with an IPv4-mapped address matches its IPv4 device key", "[sflow][flow]")
{
    FlowInputStream stream{"sflow-test"};
    stream.config_set("flow_type", "sflow");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};

    auto device = std::make_shared<visor::Configurable>();
    device->config_set("name", "switch-a");
    device->config_set<std::shared_ptr<visor::Configurable>>("interfaces", std::make_shared<visor::Configurable>());
    auto device_map = std::make_shared<visor::Configurable>();
    device_map->config_set<std::shared_ptr<visor::Configurable>>("192.0.2.7", device);
    flow_handler.config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);
    flow_handler.start();

    // a valid sFlow datagram whose agent reports its IPv4 address as IPv6, in IPv4-mapped form
    auto reader = std::unique_ptr<pcpp::IFileReaderDevice>(pcpp::IFileReaderDevice::getReader("tests/fixtures/sflow_keyed.pcap"));
    REQUIRE(reader->open());
    pcpp::RawPacket raw;
    REQUIRE(reader->getNextPacket(raw));
    pcpp::Packet packet(&raw);
    auto udp = packet.getLayerOfType<pcpp::UdpLayer>();
    REQUIRE(udp);
    SFSample sample{};
    sample.rawSample = udp->getLayerPayload();
    sample.rawSampleLen = static_cast<uint32_t>(udp->getLayerPayloadSize());
    REQUIRE_NOTHROW(read_sflow_datagram(&sample));
    REQUIRE(sample.elements.size() > 0);
    sample.agent_addr = SFLAddress{};
    sample.agent_addr.type = SFLADDRESSTYPE_IP_V6;
    REQUIRE(uv_inet_pton(AF_INET6, "::ffff:192.0.2.7", &sample.agent_addr.address.ip_v6.addr) == 0);
    static_cast<FlowInputEventProxy *>(stream_proxy)->sflow_cb(sample, sample.rawSampleLen);
    flow_handler.stop();

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    CHECK(j["devices"].contains("switch-a"));
    CHECK_FALSE(j["devices"].contains("::ffff:192.0.2.7"));
}

TEST_CASE("Parse netflow v9 stream", "[netflow][flow]")
{

    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    stream.config_set("pcap_file", "tests/fixtures/nf9.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    flow_handler.config_set<visor::Configurable::StringList>("enable", visor::Configurable::StringList({"top_tos"}));

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    auto event_data = flow_handler.metrics()->bucket(0)->event_data_locked();

    // nf9.pcap has 5 total datagrams; 4 are template/options-only (zero
    // flow records) and were previously miscounted as parse errors instead
    // of successfully ingested samples. records_flows below is unaffected,
    // since those datagrams carry no flow data.
    CHECK(event_data.num_events->value() == 5);
    CHECK(event_data.num_samples->value() == 5);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);

    CHECK(j["devices"]["192.168.100.1"]["records_flows"] == 24);
    CHECK(j["devices"]["192.168.100.1"]["interfaces"]["800"]["cardinality"]["dst_ips_out"] == 24);
    CHECK(j["devices"]["192.168.100.1"]["interfaces"]["800"]["cardinality"]["src_ips_in"] == 24);
    CHECK(j["devices"]["192.168.100.1"]["interfaces"]["800"]["cardinality"]["dst_ports_out"] == 0);
    CHECK(j["devices"]["192.168.100.1"]["interfaces"]["800"]["cardinality"]["src_ports_in"] == 0);
    CHECK(j["devices"]["192.168.100.1"]["interfaces"]["800"]["top_in_src_ips_bytes"][0]["estimate"] == 6066232);
    CHECK(j["devices"]["192.168.100.1"]["interfaces"]["800"]["top_in_src_ips_packets"][0]["estimate"] == 7858);
    CHECK(j["devices"]["192.168.100.1"]["interfaces"]["800"]["top_in_dscp_bytes"][0]["estimate"] == 142139882);
    CHECK(j["devices"]["192.168.100.1"]["interfaces"]["800"]["top_in_dscp_bytes"][0]["name"] == "CS0");
    CHECK(j["devices"]["192.168.100.1"]["interfaces"]["800"]["top_in_ecn_packets"][0]["estimate"] == 183920);
    CHECK(j["devices"]["192.168.100.1"]["interfaces"]["800"]["top_in_ecn_packets"][0]["name"] == "Not-ECT");
}

TEST_CASE("Parse IPFIX stream", "[netflow][flow]")
{

    FlowInputStream stream{"ipfix-test"};
    stream.config_set("flow_type", "netflow");
    stream.config_set("pcap_file", "tests/fixtures/ipfix.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    auto event_data = flow_handler.metrics()->bucket(0)->event_data_locked();

    // ipfix.pcap has 43 total datagrams; 20 are template/options-only
    // (zero flow records) and were previously miscounted as parse errors
    // instead of successfully ingested samples. records_flows below is
    // unaffected, since those datagrams carry no flow data.
    CHECK(event_data.num_events->value() == 43);
    CHECK(event_data.num_samples->value() == 43);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);

    CHECK(j["devices"]["192.168.100.2"]["records_flows"] == 23);
    CHECK(j["devices"]["192.168.100.2"]["interfaces"]["0"]["cardinality"]["dst_ips_out"] == 1);
    CHECK(j["devices"]["192.168.100.2"]["interfaces"]["0"]["cardinality"]["src_ips_in"] == 1);
    CHECK(j["devices"]["192.168.100.2"]["interfaces"]["0"]["cardinality"]["dst_ports_out"] == 9);
    CHECK(j["devices"]["192.168.100.2"]["interfaces"]["0"]["cardinality"]["src_ports_in"] == 16);
    CHECK(j["devices"]["192.168.100.2"]["interfaces"]["0"]["top_out_src_ips_bytes"][0]["estimate"] == 120000);
    CHECK(j["devices"]["192.168.100.2"]["interfaces"]["0"]["top_out_src_ips_bytes"][0]["name"] == "::1");
    CHECK(j["devices"]["192.168.100.2"]["interfaces"]["0"]["top_out_src_ips_packets"][0]["estimate"] == 1472);
}

TEST_CASE("Parse IPFIX stream with subnet summary wildcard", "[netflow][flow]")
{

    FlowInputStream stream{"ipfix-test"};
    stream.config_set("flow_type", "netflow");
    stream.config_set("pcap_file", "tests/fixtures/ipfix.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    flow_handler.config_set<visor::Configurable::StringList>("subnets_for_summarization", {"0.0.0.0/16", "::0/24"});

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    auto event_data = flow_handler.metrics()->bucket(0)->event_data_locked();

    // ipfix.pcap has 43 total datagrams; 20 are template/options-only
    // (zero flow records) and were previously miscounted as parse errors
    // instead of successfully ingested samples. records_flows below is
    // unaffected, since those datagrams carry no flow data.
    CHECK(event_data.num_events->value() == 43);
    CHECK(event_data.num_samples->value() == 43);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);

    CHECK(j["devices"]["192.168.100.2"]["records_flows"] == 23);
    CHECK(j["devices"]["192.168.100.2"]["interfaces"]["0"]["cardinality"]["dst_ips_out"] == 1);
    CHECK(j["devices"]["192.168.100.2"]["interfaces"]["0"]["cardinality"]["src_ips_in"] == 1);
    CHECK(j["devices"]["192.168.100.2"]["interfaces"]["0"]["cardinality"]["dst_ports_out"] == 9);
    CHECK(j["devices"]["192.168.100.2"]["interfaces"]["0"]["cardinality"]["src_ports_in"] == 16);
    CHECK(j["devices"]["192.168.100.2"]["interfaces"]["0"]["top_out_src_ips_bytes"][0]["estimate"] == 120000);
    CHECK(j["devices"]["192.168.100.2"]["interfaces"]["0"]["top_out_src_ips_bytes"][0]["name"] == "::/24");
    CHECK(j["devices"]["192.168.100.2"]["interfaces"]["0"]["top_out_src_ips_packets"][0]["estimate"] == 1472);
}

TEST_CASE("Flow invalid config", "[flow][filter][config]")
{
    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    stream.config_set("pcap_file", "tests/fixtures/nf9.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    flow_handler.config_set<bool>("invalid_config", true);
    REQUIRE_THROWS_WITH(flow_handler.start(), "invalid_config is an invalid/unsupported config or filter. The valid configs/filters are: device_map, enrichment, only_device_interfaces, only_ips, only_ports, only_directions, geoloc_notfound, asn_notfound, summarize_ips_by_asn, subnets_for_summarization, exclude_asns_from_summarization, exclude_unknown_asns_from_summarization, exclude_ips_from_summarization, sample_rate_scaling, recorded_stream, deep_sample_rate, num_periods, topn_count, topn_percentile_threshold");
}

TEST_CASE("flow to_prometheus and to_opentelemetry backends", "[sflow][flow][backends]")
{
    visor::input::flow::FlowInputStream stream{"flow-test"};
    stream.config_set("pcap_file", "tests/fixtures/ecmp.pcap");
    stream.config_set("flow_type", "sflow");

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto stream_proxy = stream.add_event_proxy(c);
    visor::handler::flow::FlowStreamHandler handler{"flow-test", stream_proxy, &c};

    handler.start();
    stream.start();
    handler.stop();
    stream.stop();

    visor::PrometheusSerializer prom;
    handler.metrics()->bucket(0)->to_prometheus(prom, {});
    CHECK(prom.finalize().find("flow_") != std::string::npos);

    opentelemetry::proto::metrics::v1::ScopeMetrics scope;
    timespec start_ts{}, end_ts{};
    handler.metrics()->bucket(0)->to_opentelemetry(scope, start_ts, end_ts, {});
    CHECK(scope.metrics_size() > 0);
}

TEST_CASE("flow prometheus: one HELP/TYPE per family, contiguous series (#716)", "[flow][prometheus][regression]")
{
    visor::input::flow::FlowInputStream stream{"flow-test"};
    stream.config_set("pcap_file", "tests/fixtures/ecmp.pcap");
    stream.config_set("flow_type", "sflow");

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto stream_proxy = stream.add_event_proxy(c);
    visor::handler::flow::FlowStreamHandler handler{"flow-test", stream_proxy, &c};
    // Enable every group so counters + top_ports emit per-interface families.
    handler.config_set<visor::Configurable::StringList>("enable", visor::Configurable::StringList({"all"}));

    handler.start();
    stream.start();
    handler.stop();
    stream.stop();

    visor::PrometheusSerializer ser;
    handler.metrics()->bucket(0)->to_prometheus(ser, {});
    const std::string out = ser.finalize();

    const std::string family = "flow_top_out_dst_ports_bytes";
    auto count = [&](const std::string &needle) {
        size_t n = 0, pos = 0;
        while ((pos = out.find(needle, pos)) != std::string::npos) {
            ++n;
            pos += needle.size();
        }
        return n;
    };
    // Exactly one HELP and one TYPE for the family.
    CHECK(count("# HELP " + family + " ") == 1);
    CHECK(count("# TYPE " + family + " ") == 1);
    // The fixture must emit this family for >=2 interfaces, else the test is vacuous.
    CHECK(count(family + "{") >= 2);
    // Series are contiguous: no other family's "# TYPE " appears between first and last series.
    auto first = out.find(family + "{");
    auto last = out.rfind(family + "{");
    REQUIRE(first != std::string::npos);
    CHECK(out.find("# TYPE ", first) > last);
}

TEST_CASE("Flow specialized_merge + to_prometheus + to_opentelemetry with all groups enabled", "[sflow][flow][unit]")
{
    auto build = [](const std::string &name,
                    std::shared_ptr<visor::input::flow::FlowInputStream> &stream,
                    std::shared_ptr<visor::Config> &c,
                    std::shared_ptr<FlowStreamHandler> &handler) {
        stream = std::make_shared<visor::input::flow::FlowInputStream>(name + "-stream");
        stream->config_set("flow_type", "sflow");
        stream->config_set("pcap_file", std::string("tests/fixtures/ecmp.pcap"));
        c = std::make_shared<visor::Config>();
        c->config_set<uint64_t>("num_periods", 1);
        auto proxy = stream->add_event_proxy(*c);
        handler = std::make_shared<FlowStreamHandler>(name, proxy, c.get());
        // Switch on every group — exercises Conversations, TopTos, TopGeo,
        // TopInterfaces in addition to the defaults — so to_prometheus and
        // to_opentelemetry walk every group_enabled() branch.
        handler->config_set<visor::Configurable::StringList>("enable", visor::Configurable::StringList({"all"}));
        handler->start();
        stream->start();
        handler->stop();
        stream->stop();
    };

    std::shared_ptr<visor::input::flow::FlowInputStream> s1, s2;
    std::shared_ptr<visor::Config> c1, c2;
    std::shared_ptr<FlowStreamHandler> h1, h2;
    build("flow-merge-a", s1, c1, h1);
    build("flow-merge-b", s2, c2, h2);

    auto *target = const_cast<FlowMetricsBucket *>(h1->metrics()->bucket(0));

    // Capture record counts from each bucket before merging.
    using visor::test::otel_gauge_value;
    auto snapshot_records = [](const FlowMetricsBucket *b) {
        opentelemetry::proto::metrics::v1::ScopeMetrics s;
        timespec st{}, et{};
        b->to_opentelemetry(s, st, et, {});
        return otel_gauge_value(s, "flow_records_flows");
    };
    auto pre_b1 = snapshot_records(h1->metrics()->bucket(0));
    auto pre_b2 = snapshot_records(h2->metrics()->bucket(0));
    REQUIRE(pre_b1 > 0);
    REQUIRE(pre_b2 > 0);

    REQUIRE_NOTHROW(target->specialized_merge(*h2->metrics()->bucket(0), visor::Metric::Aggregate::DEFAULT));

    // After merging both runs of ecmp.pcap, the flow records counter must equal
    // the sum of the two input buckets' counts.
    visor::PrometheusSerializer prom;
    target->to_prometheus(prom, {});
    // Flow's prometheus output decorates per-device/per-interface labels, so
    // grep the line by name+value rather than an exact-prefix match.
    CHECK(prom.finalize().find("flow_records_flows") != std::string::npos);

    opentelemetry::proto::metrics::v1::ScopeMetrics scope;
    timespec start_ts{}, end_ts{};
    target->to_opentelemetry(scope, start_ts, end_ts, {});
    CHECK(otel_gauge_value(scope, "flow_records_flows") == pre_b1 + pre_b2);
}

// The fixtures below were hand-rolled to exercise parser branches the
// pre-existing nf5/nf9/ipfix/ecmp captures don't touch — NetflowData.h's
// v1 and v7 dispatch arms and SflowData.h's IPv6 sample-header path.

TEST_CASE("Parse netflow v1 stream", "[netflow][flow]")
{
    FlowInputStream stream{"netflow-v1-test"};
    stream.config_set("flow_type", "netflow");
    stream.config_set("pcap_file", "tests/fixtures/nf1.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-v1", stream_proxy, &c};

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    auto event_data = flow_handler.metrics()->bucket(0)->event_data_locked();
    CHECK(event_data.num_events->value() == 1);
    CHECK(event_data.num_samples->value() == 1);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    // Fixture has 2 v1 records (UDP + TCP) sourced from 10.0.0.1.
    CHECK(j["devices"]["10.0.0.1"]["records_flows"] == 2);
}

TEST_CASE("Parse netflow v7 stream", "[netflow][flow]")
{
    FlowInputStream stream{"netflow-v7-test"};
    stream.config_set("flow_type", "netflow");
    stream.config_set("pcap_file", "tests/fixtures/nf7.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-v7", stream_proxy, &c};

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    auto event_data = flow_handler.metrics()->bucket(0)->event_data_locked();
    CHECK(event_data.num_events->value() == 1);
    CHECK(event_data.num_samples->value() == 1);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    // Fixture has 2 v7 records (UDP + TCP) from agent 10.0.0.1.
    CHECK(j["devices"]["10.0.0.1"]["records_flows"] == 2);
}

TEST_CASE("Parse sflow IPv6 sample", "[sflow][flow]")
{
    FlowInputStream stream{"sflow-ipv6-test"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("pcap_file", "tests/fixtures/sflow_ipv6.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-sflow-v6", stream_proxy, &c};

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    auto event_data = flow_handler.metrics()->bucket(0)->event_data_locked();
    // Single sFlow datagram with one flow sample carrying an IPv6 packet.
    CHECK(event_data.num_events->value() == 1);
    CHECK(event_data.num_samples->value() == 1);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    auto &dev = j["devices"]["10.0.0.99"];
    CHECK(dev["records_flows"] == 1);
    // Embedded payload is IPv6/UDP; assert IPv6-specific counters to
    // prove decodeIPV6 actually ran (a bare records_flows check would
    // still pass if the protocol classification regressed).
    CHECK(dev["interfaces"]["1"]["in_ipv6_packets"] == 1);
    CHECK(dev["interfaces"]["1"]["in_udp_packets"] == 1);
}

TEST_CASE("Parse sflow IPv4/IPv6 keyed sample elements", "[sflow][flow]")
{
    // Two flow_samples in the datagram, each carrying a non-header element:
    //   SFLFLOW_IPV4 (tag=3) → readFlowSample_IPv4 in SflowData.h
    //   SFLFLOW_IPV6 (tag=4) → readFlowSample_IPv6 in SflowData.h
    // Existing sflow fixtures only emit SFLFLOW_HEADER (tag=1).
    FlowInputStream stream{"sflow-keyed-test"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("pcap_file", "tests/fixtures/sflow_keyed.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-sflow-keyed", stream_proxy, &c};

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    auto event_data = flow_handler.metrics()->bucket(0)->event_data_locked();
    CHECK(event_data.num_events->value() == 1);
    CHECK(event_data.num_samples->value() == 1);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    auto &dev = j["devices"]["10.0.0.77"];
    CHECK(dev["records_flows"] == 2);
    // The IPv4 element: src 192.0.2.10 → dst 192.0.2.20, TCP, length 1500.
    // The IPv6 element: src 2001:db8::1 → dst 2001:db8::2, UDP, length 1280.
    auto &iface = dev["interfaces"]["1"];
    CHECK(iface["in_ipv4_packets"] == 1);
    CHECK(iface["in_ipv6_packets"] == 1);
    CHECK(iface["in_tcp_bytes"] == 1500);
    CHECK(iface["in_udp_bytes"] == 1280);
}

TEST_CASE("Parse netflow v9 stream with options flowset", "[netflow][flow]")
{
    // Fixture carries a datagram with a real data flowset alongside an
    // options flowset that has no registered data template (the real flow
    // record must survive), followed by a pure template-refresh datagram
    // with zero data flowsets (must not be a parse error).
    FlowInputStream stream{"netflow-v9-options-test"};
    stream.config_set("flow_type", "netflow");
    stream.config_set("pcap_file", "tests/fixtures/nf9_options.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-v9-options", stream_proxy, &c};

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    nlohmann::json info;
    stream.info_json(info);
    CHECK(info["flow"]["packet_errors"] == 0);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    // Only the first datagram carries a flow record; the second is
    // template-only.
    CHECK(j["devices"]["10.0.0.5"]["records_flows"] == 1);
}

TEST_CASE("Parse IPFIX stream with options set", "[netflow][flow]")
{
    // Same layout as above, using IPFIX (v10) set IDs instead of NetFlow v9
    // flowset IDs.
    FlowInputStream stream{"ipfix-options-test"};
    stream.config_set("flow_type", "netflow");
    stream.config_set("pcap_file", "tests/fixtures/ipfix_options.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-ipfix-options", stream_proxy, &c};

    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    nlohmann::json info;
    stream.info_json(info);
    CHECK(info["flow"]["packet_errors"] == 0);

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    CHECK(j["devices"]["10.0.0.7"]["records_flows"] == 1);
}

TEST_CASE("NetFlow counts are scaled by the sampling rate their exporter sent", "[netflow][flow][sampling]")
{
    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    flow_handler.start();
    static_cast<FlowInputEventProxy *>(stream_proxy)->netflow_cb("192.0.2.1", netflow_sample(1000), 0);
    flow_handler.stop();

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    auto device = j["devices"]["192.0.2.1"];
    CHECK(device["interfaces"]["1"]["in_bytes"] == 4500000);
    CHECK(device["interfaces"]["1"]["in_packets"] == 3000);
    CHECK(device["interfaces"]["2"]["out_bytes"] == 4500000);
    CHECK(device["interfaces"]["2"]["out_packets"] == 3000);
    REQUIRE(device["top_sampling_rates"].size() == 1);
    CHECK(device["top_sampling_rates"][0]["name"] == "1000");
    CHECK(device["top_sampling_rates"][0]["estimate"] == 1);
    CHECK(device["records_unknown_sampling_rate"] == 0);

    visor::PrometheusSerializer prom;
    flow_handler.metrics()->bucket(0)->to_prometheus(prom, {});
    auto text = prom.finalize();
    CHECK(text.find("flow_top_sampling_rates{device=\"192.0.2.1\",sampling_rate=\"1000\"} 1") != std::string::npos);
    CHECK(text.find("flow_records_unknown_sampling_rate{device=\"192.0.2.1\"} 0") != std::string::npos);

    opentelemetry::proto::metrics::v1::ScopeMetrics scope;
    timespec start_ts{}, end_ts{};
    flow_handler.metrics()->bucket(0)->to_opentelemetry(scope, start_ts, end_ts, {});
    CHECK(visor::test::otel_gauge_value(scope, "flow_top_sampling_rates") == 1);
    CHECK(visor::test::otel_gauge_value(scope, "flow_records_unknown_sampling_rate") == 0);
}

TEST_CASE("a device's sample_rate scales the NetFlow flows its exporter sent no rate for", "[netflow][flow][sampling]")
{
    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    auto device_map = std::make_shared<visor::Configurable>();
    device_map->config_set<std::shared_ptr<visor::Configurable>>("192.0.2.1", device_with_sample_rate("router-a", uint64_t{100}));
    flow_handler.config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);
    bool enrichment{true};
    std::string device_name;
    SECTION("with enrichment")
    {
        device_name = "router-a";
    }
    SECTION("without enrichment, which only names devices and interfaces")
    {
        enrichment = false;
        device_name = "192.0.2.1";
    }
    flow_handler.config_set<bool>("enrichment", enrichment);
    flow_handler.start();
    // the device's rate applies to the first, and the rate the exporter sent wins for the second
    static_cast<FlowInputEventProxy *>(stream_proxy)->netflow_cb("192.0.2.1", netflow_sample(0), 0);
    static_cast<FlowInputEventProxy *>(stream_proxy)->netflow_cb("192.0.2.1", netflow_sample(1000), 0);
    flow_handler.stop();

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    auto device = j["devices"][device_name];
    CHECK(device["interfaces"]["1"]["in_bytes"] == 4500 * 100 + 4500 * 1000);
    CHECK(device["interfaces"]["1"]["in_packets"] == 3 * 100 + 3 * 1000);
    CHECK(device["records_unknown_sampling_rate"] == 0);
    REQUIRE(device["top_sampling_rates"].size() == 2);
    std::set<std::string> rates;
    for (const auto &rate : device["top_sampling_rates"]) {
        CHECK(rate["estimate"] == 1);
        rates.insert(rate["name"].get<std::string>());
    }
    CHECK(rates == std::set<std::string>{"100", "1000"});
}

TEST_CASE("NetFlow flows with no known sampling rate are counted as sent", "[netflow][flow][sampling]")
{
    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    flow_handler.start();
    static_cast<FlowInputEventProxy *>(stream_proxy)->netflow_cb("192.0.2.1", netflow_sample(0), 0);
    flow_handler.stop();

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    auto device = j["devices"]["192.0.2.1"];
    CHECK(device["interfaces"]["1"]["in_bytes"] == 4500);
    CHECK(device["interfaces"]["1"]["in_packets"] == 3);
    CHECK(device["records_unknown_sampling_rate"] == 1);
    CHECK(device["top_sampling_rates"].empty());
}

TEST_CASE("NetFlow counts are not scaled when sample_rate_scaling is false", "[netflow][flow][sampling]")
{
    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    auto device_map = std::make_shared<visor::Configurable>();
    device_map->config_set<std::shared_ptr<visor::Configurable>>("192.0.2.1", device_with_sample_rate("router-a", uint64_t{100}));
    flow_handler.config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);
    flow_handler.config_set<bool>("sample_rate_scaling", false);
    flow_handler.start();
    static_cast<FlowInputEventProxy *>(stream_proxy)->netflow_cb("192.0.2.1", netflow_sample(0), 0);
    static_cast<FlowInputEventProxy *>(stream_proxy)->netflow_cb("192.0.2.1", netflow_sample(1000), 0);
    flow_handler.stop();

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    auto device = j["devices"]["router-a"];
    CHECK(device["interfaces"]["1"]["in_bytes"] == 4500 * 2);
    CHECK(device["interfaces"]["1"]["in_packets"] == 3 * 2);
    // the rates are still reported, so the numbers can be read for what they are
    CHECK(device["top_sampling_rates"].size() == 2);
    CHECK(device["records_unknown_sampling_rate"] == 0);
}

TEST_CASE("a device_map sample_rate must be a whole number from 1 to 4294967295", "[netflow][flow][sampling][config]")
{
    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    std::variant<uint64_t, std::string> sample_rate;
    SECTION("0")
    {
        sample_rate = uint64_t{0};
    }
    SECTION("too large for 32 bits")
    {
        sample_rate = uint64_t{0x100000000};
    }
    SECTION("not a number")
    {
        sample_rate = std::string{"1:1000"};
    }
    auto device_map = std::make_shared<visor::Configurable>();
    device_map->config_set<std::shared_ptr<visor::Configurable>>("192.0.2.1", device_with_sample_rate("router-a", sample_rate));
    flow_handler.config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);
    REQUIRE_THROWS_WITH(flow_handler.start(), "FlowHandler: 'device_map' config with device IP 192.0.2.1 has an invalid 'sample_rate': it must be a whole number from 1 to 4294967295");
}

TEST_CASE("sFlow flows report the sampling rate each sample carried", "[sflow][flow][sampling]")
{
    FlowInputStream stream{"sflow-test"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("pcap_file", "tests/fixtures/ecmp.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    auto device = j["devices"]["192.168.0.13"];
    // the capture samples 1 in 20,000: "Parse sflow stream" and "Parse sflow stream without sampling" differ by that
    REQUIRE(device["top_sampling_rates"].size() == 1);
    CHECK(device["top_sampling_rates"][0]["name"] == "20000");
    CHECK(device["top_sampling_rates"][0]["estimate"] == device["records_flows"]);
    CHECK(device["records_unknown_sampling_rate"] == 0);
}

TEST_CASE("merged flow buckets add up their sampling rates and their records with no known rate", "[netflow][flow][sampling]")
{
    auto run = [](const std::string &name, std::shared_ptr<FlowInputStream> &stream, std::shared_ptr<visor::Config> &c, std::shared_ptr<FlowStreamHandler> &handler) {
        stream = std::make_shared<FlowInputStream>(name + "-stream");
        stream->config_set("flow_type", "netflow");
        c = std::make_shared<visor::Config>();
        c->config_set<uint64_t>("num_periods", 1);
        auto proxy = stream->add_event_proxy(*c);
        handler = std::make_shared<FlowStreamHandler>(name, proxy, c.get());
        handler->start();
        static_cast<FlowInputEventProxy *>(proxy)->netflow_cb("192.0.2.1", netflow_sample(1000), 0);
        static_cast<FlowInputEventProxy *>(proxy)->netflow_cb("192.0.2.1", netflow_sample(0), 0);
        handler->stop();
    };
    std::shared_ptr<FlowInputStream> s1, s2;
    std::shared_ptr<visor::Config> c1, c2;
    std::shared_ptr<FlowStreamHandler> h1, h2;
    run("flow-sampling-merge-a", s1, c1, h1);
    run("flow-sampling-merge-b", s2, c2, h2);

    auto *target = const_cast<FlowMetricsBucket *>(h1->metrics()->bucket(0));
    REQUIRE_NOTHROW(target->specialized_merge(*h2->metrics()->bucket(0), visor::Metric::Aggregate::DEFAULT));

    nlohmann::json j;
    target->to_json(j);
    auto device = j["devices"]["192.0.2.1"];
    REQUIRE(device["top_sampling_rates"].size() == 1);
    CHECK(device["top_sampling_rates"][0]["name"] == "1000");
    CHECK(device["top_sampling_rates"][0]["estimate"] == 2);
    CHECK(device["records_unknown_sampling_rate"] == 2);
}

TEST_CASE("scaled NetFlow counts can pass 32 bits", "[netflow][flow][sampling]")
{
    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    flow_handler.start();
    auto sample = netflow_sample(1000);
    sample.flows[0].flow_packets = 5000000;
    static_cast<FlowInputEventProxy *>(stream_proxy)->netflow_cb("192.0.2.1", sample, 0);
    flow_handler.stop();

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    CHECK(j["devices"]["192.0.2.1"]["interfaces"]["1"]["in_packets"] == 5000000000);
}

TEST_CASE("a device's sample_rate_override replaces the rate its exporter sent", "[netflow][flow][sampling]")
{
    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    auto device = device_with_sample_rate("router-a", uint64_t{100});
    device->config_set("sample_rate_override", true);
    auto device_map = std::make_shared<visor::Configurable>();
    device_map->config_set<std::shared_ptr<visor::Configurable>>("192.0.2.1", device);
    flow_handler.config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);
    flow_handler.start();
    static_cast<FlowInputEventProxy *>(stream_proxy)->netflow_cb("192.0.2.1", netflow_sample(1000), 0);
    static_cast<FlowInputEventProxy *>(stream_proxy)->netflow_cb("192.0.2.1", netflow_sample(0), 0);
    flow_handler.stop();

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    auto device_json = j["devices"]["router-a"];
    CHECK(device_json["interfaces"]["1"]["in_bytes"] == 4500 * 100 * 2);
    CHECK(device_json["interfaces"]["1"]["in_packets"] == 3 * 100 * 2);
    REQUIRE(device_json["top_sampling_rates"].size() == 1);
    CHECK(device_json["top_sampling_rates"][0]["name"] == "100");
    CHECK(device_json["top_sampling_rates"][0]["estimate"] == 2);
    CHECK(device_json["records_unknown_sampling_rate"] == 0);
}

TEST_CASE("a device_map sample_rate_override must be true or false, and true needs a sample_rate", "[netflow][flow][sampling][config]")
{
    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    auto device_map = std::make_shared<visor::Configurable>();
    SECTION("true without a sample_rate")
    {
        auto device = device_with_sample_rate("router-a", std::nullopt);
        device->config_set("sample_rate_override", true);
        device_map->config_set<std::shared_ptr<visor::Configurable>>("192.0.2.1", device);
        flow_handler.config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);
        REQUIRE_THROWS_WITH(flow_handler.start(), "FlowHandler: 'device_map' config with device IP 192.0.2.1 has 'sample_rate_override' but no 'sample_rate'");
    }
    SECTION("not true or false")
    {
        auto device = device_with_sample_rate("router-a", uint64_t{100});
        device->config_set("sample_rate_override", std::string{"yes"});
        device_map->config_set<std::shared_ptr<visor::Configurable>>("192.0.2.1", device);
        flow_handler.config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);
        REQUIRE_THROWS_WITH(flow_handler.start(), "FlowHandler: 'device_map' config with device IP 192.0.2.1 has an invalid 'sample_rate_override': it must be true or false");
    }
    SECTION("false without a sample_rate is accepted")
    {
        auto device = device_with_sample_rate("router-a", std::nullopt);
        device->config_set("sample_rate_override", false);
        device_map->config_set<std::shared_ptr<visor::Configurable>>("192.0.2.1", device);
        flow_handler.config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);
        REQUIRE_NOTHROW(flow_handler.start());
        flow_handler.stop();
    }
}

TEST_CASE("a device_map sample_rate of 1 or 4294967295 is accepted", "[netflow][flow][sampling][config]")
{
    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    uint64_t rate{0};
    SECTION("1")
    {
        rate = 1;
    }
    SECTION("4294967295")
    {
        rate = 4294967295;
    }
    auto device_map = std::make_shared<visor::Configurable>();
    device_map->config_set<std::shared_ptr<visor::Configurable>>("192.0.2.1", device_with_sample_rate("router-a", rate));
    flow_handler.config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);
    flow_handler.start();
    static_cast<FlowInputEventProxy *>(stream_proxy)->netflow_cb("192.0.2.1", netflow_sample(0), 0);
    flow_handler.stop();

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    auto device = j["devices"]["router-a"];
    CHECK(device["interfaces"]["1"]["in_packets"] == 3 * rate);
    REQUIRE(device["top_sampling_rates"].size() == 1);
    CHECK(device["top_sampling_rates"][0]["name"] == std::to_string(rate));
}

TEST_CASE("a device_map key in IPv4-mapped form gives its sample_rate to the IPv4 device", "[netflow][flow][sampling]")
{
    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    auto device_map = std::make_shared<visor::Configurable>();
    device_map->config_set<std::shared_ptr<visor::Configurable>>("::ffff:192.0.2.1", device_with_sample_rate("router-a", uint64_t{100}));
    flow_handler.config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);
    flow_handler.start();
    static_cast<FlowInputEventProxy *>(stream_proxy)->netflow_cb("192.0.2.1", netflow_sample(0), 0);
    flow_handler.stop();

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    CHECK(j["devices"]["router-a"]["interfaces"]["1"]["in_bytes"] == 4500 * 100);
}

TEST_CASE("two IPv4-mapped spellings of one device give it the name and sample_rate of the same entry", "[netflow][flow][sampling]")
{
    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    // which spelling wins depends on the order of device_map's keys, which is not defined: the two sections put the
    // rate on each spelling in turn, so one of them has the entry with no rate win
    auto device_map = std::make_shared<visor::Configurable>();
    SECTION("the rate on the first spelling")
    {
        device_map->config_set<std::shared_ptr<visor::Configurable>>("::ffff:192.0.2.1", device_with_sample_rate("router-with-rate", uint64_t{100}));
        device_map->config_set<std::shared_ptr<visor::Configurable>>("::ffff:c000:201", device_with_sample_rate("router-without-rate", std::nullopt));
    }
    SECTION("the rate on the second spelling")
    {
        device_map->config_set<std::shared_ptr<visor::Configurable>>("::ffff:192.0.2.1", device_with_sample_rate("router-without-rate", std::nullopt));
        device_map->config_set<std::shared_ptr<visor::Configurable>>("::ffff:c000:201", device_with_sample_rate("router-with-rate", uint64_t{100}));
    }
    flow_handler.config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);
    flow_handler.start();
    static_cast<FlowInputEventProxy *>(stream_proxy)->netflow_cb("192.0.2.1", netflow_sample(0), 0);
    flow_handler.stop();

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    REQUIRE(j["devices"].size() == 1);
    if (j["devices"].contains("router-with-rate")) {
        CHECK(j["devices"]["router-with-rate"]["interfaces"]["1"]["in_bytes"] == 4500 * 100);
    } else {
        REQUIRE(j["devices"].contains("router-without-rate"));
        CHECK(j["devices"]["router-without-rate"]["interfaces"]["1"]["in_bytes"] == 4500);
        CHECK(j["devices"]["router-without-rate"]["records_unknown_sampling_rate"] == 1);
    }
}

TEST_CASE("scaled NetFlow counts stop at the largest 64-bit count", "[netflow][flow][sampling]")
{
    // size_t is 32 bits on a 32-bit build, where a scaled count would wrap
    static_assert(std::is_same_v<decltype(FlowData::packets), uint64_t>);
    static_assert(std::is_same_v<decltype(FlowData::payload_size), uint64_t>);
    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    flow_handler.start();
    auto sample = netflow_sample(1000);
    sample.flows[0].flow_packets = uint64_t{1} << 60;
    sample.flows[0].flow_octets = uint64_t{1} << 60;
    static_cast<FlowInputEventProxy *>(stream_proxy)->netflow_cb("192.0.2.1", sample, 0);
    flow_handler.stop();

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    auto interface = j["devices"]["192.0.2.1"]["interfaces"]["1"];
    CHECK(interface["in_packets"] == std::numeric_limits<uint64_t>::max());
    CHECK(interface["in_bytes"] == std::numeric_limits<uint64_t>::max());
}

TEST_CASE("NetFlow counts are scaled with the counters group disabled", "[netflow][flow][sampling]")
{
    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    auto device_map = std::make_shared<visor::Configurable>();
    device_map->config_set<std::shared_ptr<visor::Configurable>>("192.0.2.1", device_with_sample_rate("router-a", uint64_t{100}));
    flow_handler.config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);
    flow_handler.config_set<visor::Configurable::StringList>("enable", visor::Configurable::StringList({"top_interfaces"}));
    flow_handler.config_set<visor::Configurable::StringList>("disable", visor::Configurable::StringList({"counters"}));
    flow_handler.start();
    static_cast<FlowInputEventProxy *>(stream_proxy)->netflow_cb("192.0.2.1", netflow_sample(0), 0);
    flow_handler.stop();

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    auto device = j["devices"]["router-a"];
    REQUIRE(device["top_in_interfaces_bytes"].size() == 1);
    CHECK(device["top_in_interfaces_bytes"][0]["estimate"] == 4500 * 100);
    CHECK_FALSE(device.contains("top_sampling_rates"));
    CHECK_FALSE(device.contains("records_unknown_sampling_rate"));
}

TEST_CASE("topn_percentile_threshold does not hide sampling rates", "[netflow][flow][sampling]")
{
    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    c.config_set<uint64_t>("topn_percentile_threshold", 90);
    FlowStreamHandler flow_handler{"flow-test", stream_proxy, &c};
    flow_handler.start();
    for (int i = 0; i < 9; i++) {
        static_cast<FlowInputEventProxy *>(stream_proxy)->netflow_cb("192.0.2.1", netflow_sample(1000), 0);
    }
    static_cast<FlowInputEventProxy *>(stream_proxy)->netflow_cb("192.0.2.1", netflow_sample(100), 0);
    flow_handler.stop();

    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    std::set<std::string> rates;
    for (const auto &rate : j["devices"]["192.0.2.1"]["top_sampling_rates"]) {
        rates.insert(rate["name"].get<std::string>());
    }
    CHECK(rates == std::set<std::string>{"100", "1000"});
}

namespace {
// A flow handler on a proxy the test calls itself, as the flow input does for each datagram
class DatagramHandler
{
public:
    explicit DatagramHandler(uint64_t num_periods = 1)
    {
        _config.config_set("num_periods", num_periods);
        _stream.config_set("flow_type", "netflow");
        _proxy = static_cast<FlowInputEventProxy *>(_stream.add_event_proxy(_config));
        handler = std::make_unique<FlowStreamHandler>("flow-datagrams", _proxy, &_config);
    }
    ~DatagramHandler()
    {
        handler->stop();
    }
    void decoded(const std::string &exporter, uint32_t sets_without_template = 0)
    {
        auto sample = netflow_sample(1);
        sample.sets_without_template = sets_without_template;
        _proxy->netflow_cb(exporter, sample, 0);
    }
    void failed(const std::string &exporter, DecodeFailure failure, uint32_t sets_without_template = 0)
    {
        _proxy->failed_datagram_cb({exporter, failure, sets_without_template, 0});
    }
    // the devices of a window: 0 is the live one
    nlohmann::json devices(uint64_t period = 0) const
    {
        nlohmann::json j;
        handler->metrics()->bucket(period)->to_json(j);
        return j.contains("devices") ? j["devices"] : nlohmann::json::object();
    }

    std::unique_ptr<FlowStreamHandler> handler;

private:
    visor::Config _config;
    FlowInputStream _stream{"flow-datagrams-stream"};
    FlowInputEventProxy *_proxy{nullptr};
};

// Reads a capture as flow_type and gives the devices of the one window
nlohmann::json devices_of_capture(const std::string &capture, const std::string &flow_type)
{
    FlowInputStream stream{"flow-datagrams-capture"};
    stream.config_set("flow_type", flow_type);
    stream.config_set("pcap_file", capture);
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    FlowStreamHandler flow_handler{"flow-datagrams", stream_proxy, &c};
    flow_handler.start();
    stream.start();
    stream.stop();
    flow_handler.stop();
    nlohmann::json j;
    flow_handler.metrics()->bucket(0)->to_json(j);
    return j["devices"];
}

std::shared_ptr<visor::Configurable> only_devices(const std::vector<std::string> &devices)
{
    auto list = std::make_shared<visor::Configurable>();
    for (const auto &device : devices) {
        list->config_set<visor::Configurable::StringList>(device, {"*"});
    }
    return list;
}

const nlohmann::json NO_FAILURES{{"truncated", 0}, {"unsupported_version", 0}, {"malformed", 0}};
}

TEST_CASE("an exporter sending sFlow the input decodes counts its datagrams and no failure", "[sflow][flow][datagrams]")
{
    auto devices = devices_of_capture("tests/fixtures/ecmp.pcap", "sflow");
    REQUIRE(devices.contains("192.168.0.13"));
    uint64_t received = 0;
    for (const auto &device : devices) {
        CHECK(device["datagrams_received"] > 0);
        CHECK(device["datagrams_failed"] == NO_FAILURES);
        CHECK(device["sets_without_template"] == 0);
        received += device["datagrams_received"].get<uint64_t>();
    }
    // the datagrams in the capture, confirmed with wireshark
    CHECK(received == 9279);
}

TEST_CASE("an exporter sending NetFlow to an sFlow input counts each datagram as failed", "[sflow][netflow][flow][datagrams]")
{
    auto devices = devices_of_capture("tests/fixtures/nf5.pcap", "sflow");
    REQUIRE(devices.size() == 1);
    auto device = devices["10.0.0.2"];
    CHECK(device["datagrams_received"] > 0);
    CHECK(device["datagrams_failed"]["unsupported_version"] == device["datagrams_received"]);
    CHECK(device["datagrams_failed"]["truncated"] == 0);
    CHECK(device["datagrams_failed"]["malformed"] == 0);
    // no flow of it was read, so it has none of the flow metrics
    CHECK_FALSE(device.contains("records_flows"));
}

TEST_CASE("an exporter's datagram counts are written with its device, and its failures by reason", "[flow][datagrams][backends]")
{
    DatagramHandler flow;
    auto device_map = std::make_shared<visor::Configurable>();
    device_map->config_set<std::shared_ptr<visor::Configurable>>("192.0.2.1", device_with_sample_rate("router-a", std::nullopt));
    flow.handler->config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);
    flow.handler->start();
    flow.decoded("192.0.2.1", 2);
    flow.failed("192.0.2.1", DecodeFailure::Truncated, 1);
    flow.failed("192.0.2.1", DecodeFailure::Malformed);
    flow.failed("192.0.2.1", DecodeFailure::Malformed);
    flow.failed("192.0.2.2", DecodeFailure::UnsupportedVersion);

    visor::PrometheusSerializer ser;
    flow.handler->metrics()->bucket(0)->to_prometheus(ser, {{"policy", "p"}});
    auto prometheus = ser.finalize();
    for (const auto &line : {
             R"(flow_datagrams_received{device="router-a",policy="p"} 4)",
             R"(flow_datagrams_failed{device="router-a",policy="p",reason="truncated"} 1)",
             R"(flow_datagrams_failed{device="router-a",policy="p",reason="unsupported_version"} 0)",
             R"(flow_datagrams_failed{device="router-a",policy="p",reason="malformed"} 2)",
             R"(flow_sets_without_template{device="router-a",policy="p"} 3)",
             R"(flow_datagrams_received{device="192.0.2.2",policy="p"} 1)",
             R"(flow_datagrams_failed{device="192.0.2.2",policy="p",reason="unsupported_version"} 1)",
             R"(flow_sets_without_template{device="192.0.2.2",policy="p"} 0)",
         }) {
        INFO(line);
        CHECK(prometheus.find(std::string(line) + "\n") != std::string::npos);
    }

    opentelemetry::proto::metrics::v1::ScopeMetrics scope;
    timespec start_ts{}, end_ts{};
    flow.handler->metrics()->bucket(0)->to_opentelemetry(scope, start_ts, end_ts, {{"policy", "p"}});
    std::map<std::string, int64_t> pushed;
    for (const auto &metric : scope.metrics()) {
        if (metric.name() != "flow_datagrams_received" && metric.name() != "flow_datagrams_failed" && metric.name() != "flow_sets_without_template") {
            continue;
        }
        for (const auto &point : metric.gauge().data_points()) {
            std::map<std::string, std::string> labels;
            for (const auto &attribute : point.attributes()) {
                labels[attribute.key()] = attribute.value().string_value();
            }
            CHECK(labels["policy"] == "p");
            pushed[metric.name() + "/" + labels["device"] + "/" + labels["reason"]] = point.as_int();
        }
    }
    CHECK(pushed == std::map<std::string, int64_t>{
              {"flow_datagrams_received/router-a/", 4},
              {"flow_datagrams_failed/router-a/truncated", 1},
              {"flow_datagrams_failed/router-a/unsupported_version", 0},
              {"flow_datagrams_failed/router-a/malformed", 2},
              {"flow_sets_without_template/router-a/", 3},
              {"flow_datagrams_received/192.0.2.2/", 1},
              {"flow_datagrams_failed/192.0.2.2/truncated", 0},
              {"flow_datagrams_failed/192.0.2.2/unsupported_version", 1},
              {"flow_datagrams_failed/192.0.2.2/malformed", 0},
              {"flow_sets_without_template/192.0.2.2/", 0},
          });
}

TEST_CASE("an exporter that stops sending reads 0 datagrams in the windows after, and has no flow metrics there", "[flow][datagrams]")
{
    DatagramHandler flow(3);
    flow.handler->start();
    flow.decoded("192.0.2.1");
    flow.failed("192.0.2.2", DecodeFailure::Malformed);

    timespec later{};
    std::timespec_get(&later, TIME_UTC);
    for (int window = 0; window < 2; ++window) {
        later.tv_sec += FlowMetricsManager::PERIOD_SEC;
        flow.handler->check_period_shift(later);
        REQUIRE(flow.handler->metrics()->current_periods() == static_cast<size_t>(window + 2));
        auto devices = flow.devices();
        REQUIRE(devices.size() == 2);
        for (const auto &exporter : {"192.0.2.1", "192.0.2.2"}) {
            CHECK(devices[exporter]["datagrams_received"] == 0);
            CHECK(devices[exporter]["datagrams_failed"] == NO_FAILURES);
            CHECK(devices[exporter]["sets_without_template"] == 0);
            // dashboards find a quiet exporter by the last window that holds its records
            CHECK_FALSE(devices[exporter].contains("records_flows"));
        }
    }
    // the window they sent in keeps its counts
    CHECK(flow.devices(2)["192.0.2.1"]["datagrams_received"] == 1);
    CHECK(flow.devices(2)["192.0.2.2"]["datagrams_failed"]["malformed"] == 1);
}

TEST_CASE("only_device_interfaces leaves out the datagrams of the exporters it does not list", "[flow][filter][datagrams]")
{
    DatagramHandler flow;
    // a listed exporter that has sent nothing has no series yet
    flow.handler->config_set<std::shared_ptr<visor::Configurable>>("only_device_interfaces", only_devices({"192.0.2.1", "192.0.2.3"}));
    flow.handler->start();
    flow.decoded("192.0.2.1");
    flow.failed("192.0.2.1", DecodeFailure::Malformed);
    flow.decoded("192.0.2.2");
    flow.failed("192.0.2.2", DecodeFailure::Malformed);
    flow.failed("192.0.2.4", DecodeFailure::Malformed);

    auto devices = flow.devices();
    CHECK(devices["192.0.2.1"]["datagrams_received"] == 2);
    CHECK(devices["192.0.2.1"]["datagrams_failed"]["malformed"] == 1);
    CHECK(devices["192.0.2.2"]["records_filtered"] == 1);
    CHECK_FALSE(devices["192.0.2.2"].contains("datagrams_received"));
    CHECK_FALSE(devices.contains("192.0.2.3"));
    CHECK_FALSE(devices.contains("192.0.2.4"));
}

TEST_CASE("two exporters that device_map gives one name are one device in the datagram counts", "[flow][datagrams][backends]")
{
    DatagramHandler flow;
    auto device_map = std::make_shared<visor::Configurable>();
    device_map->config_set<std::shared_ptr<visor::Configurable>>("192.0.2.1", device_with_sample_rate("router-a", std::nullopt));
    device_map->config_set<std::shared_ptr<visor::Configurable>>("2001:db8::1", device_with_sample_rate("router-a", std::nullopt));
    flow.handler->config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);
    flow.handler->start();
    flow.decoded("192.0.2.1", 1);
    flow.failed("2001:db8::1", DecodeFailure::Malformed, 2);

    auto devices = flow.devices();
    REQUIRE(devices.size() == 1);
    CHECK(devices["router-a"]["datagrams_received"] == 2);
    CHECK(devices["router-a"]["datagrams_failed"]["malformed"] == 1);
    CHECK(devices["router-a"]["sets_without_template"] == 3);

    visor::PrometheusSerializer ser;
    flow.handler->metrics()->bucket(0)->to_prometheus(ser, {});
    auto prometheus = ser.finalize();
    auto series = std::string(R"(flow_datagrams_received{device="router-a"} )");
    auto at = prometheus.find(series);
    REQUIRE(at != std::string::npos);
    CHECK(prometheus.compare(at, series.size() + 2, series + "2\n") == 0);
    CHECK(prometheus.find(series, at + 1) == std::string::npos);
}

TEST_CASE("a datagram whose exporter has no name is not counted for a device", "[sflow][flow][datagrams]")
{
    DatagramHandler flow;
    flow.handler->start();
    flow.decoded("");
    auto devices = flow.devices();
    CHECK(devices[""]["records_flows"] == 1);
    CHECK_FALSE(devices[""].contains("datagrams_received"));
}

TEST_CASE("the datagram counts are in the counters group", "[flow][datagrams]")
{
    DatagramHandler flow;
    flow.handler->config_set<visor::Configurable::StringList>("disable", {"counters"});
    flow.handler->start();
    flow.decoded("192.0.2.1");
    flow.failed("192.0.2.2", DecodeFailure::Malformed);

    auto devices = flow.devices();
    CHECK_FALSE(devices["192.0.2.1"].contains("datagrams_received"));
    CHECK_FALSE(devices.contains("192.0.2.2"));
}

TEST_CASE("merged flow buckets add up their exporters' datagram counts", "[flow][datagrams]")
{
    DatagramHandler a, b;
    a.handler->start();
    b.handler->start();
    a.decoded("192.0.2.1", 1);
    b.failed("192.0.2.1", DecodeFailure::Truncated, 2);
    b.failed("192.0.2.2", DecodeFailure::Malformed);

    auto *target = const_cast<FlowMetricsBucket *>(a.handler->metrics()->bucket(0));
    REQUIRE_NOTHROW(target->specialized_merge(*b.handler->metrics()->bucket(0), visor::Metric::Aggregate::DEFAULT));

    auto devices = a.devices();
    CHECK(devices["192.0.2.1"]["datagrams_received"] == 2);
    CHECK(devices["192.0.2.1"]["datagrams_failed"]["truncated"] == 1);
    CHECK(devices["192.0.2.1"]["sets_without_template"] == 3);
    CHECK(devices["192.0.2.2"]["datagrams_failed"]["malformed"] == 1);
}

namespace {
// The clock the manager times its exporters by, which the test moves
FlowMetricsManager::ExporterClock::time_point exporter_clock_now{};

void use_exporter_clock(const FlowStreamHandler &handler)
{
    exporter_clock_now = FlowMetricsManager::ExporterClock::time_point{} + std::chrono::hours(1);
    const_cast<FlowMetricsManager *>(handler.metrics())->set_exporter_clock([] { return exporter_clock_now; });
}
}

TEST_CASE("the exporters a flow policy does not name are bounded, and forgotten after a day without a datagram", "[flow][datagrams]")
{
    uint64_t num_periods{0};
    SECTION("with windows that follow each other")
    {
        num_periods = 2;
    }
    SECTION("with one window that never ends")
    {
        num_periods = 1;
    }
    DatagramHandler flow(num_periods);
    use_exporter_clock(*flow.handler);
    auto device_map = std::make_shared<visor::Configurable>();
    device_map->config_set<std::shared_ptr<visor::Configurable>>("192.0.2.1", device_with_sample_rate("router-a", std::nullopt));
    flow.handler->config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);
    flow.handler->start();

    auto unnamed = [](size_t i) { return "10.0." + std::to_string(i / 256) + "." + std::to_string(i % 256); };
    for (size_t i = 0; i <= FlowMetricsManager::MAX_UNNAMED_EXPORTERS; ++i) {
        flow.failed(unnamed(i), DecodeFailure::Malformed);
    }
    flow.failed("192.0.2.1", DecodeFailure::Malformed);
    auto devices = flow.devices();
    CHECK(devices.size() == FlowMetricsManager::MAX_UNNAMED_EXPORTERS + 1);
    CHECK_FALSE(devices.contains(unnamed(FlowMetricsManager::MAX_UNNAMED_EXPORTERS)));
    CHECK(devices["router-a"]["datagrams_received"] == 1);

    // with one window, this opens none
    timespec later{};
    std::timespec_get(&later, TIME_UTC);
    auto next_window = [&] {
        later.tv_sec += FlowMetricsManager::PERIOD_SEC;
        flow.handler->check_period_shift(later);
    };
    exporter_clock_now += std::chrono::minutes(1);
    flow.failed(unnamed(0), DecodeFailure::Malformed);
    // the others have been quiet for a day less a second
    exporter_clock_now += FlowMetricsManager::EXPORTER_MEMORY - std::chrono::minutes(1) - std::chrono::seconds(1);
    next_window();
    flow.failed("198.51.100.1", DecodeFailure::Malformed);
    CHECK(flow.devices().size() == FlowMetricsManager::MAX_UNNAMED_EXPORTERS + 1);
    CHECK_FALSE(flow.devices().contains("198.51.100.1"));

    // and now for a day: they are forgotten, which makes room for others
    exporter_clock_now += std::chrono::seconds(FlowMetricsManager::PERIOD_SEC);
    next_window();
    flow.failed("198.51.100.1", DecodeFailure::Malformed);
    devices = flow.devices();
    CHECK(devices.size() == 3);
    CHECK(devices.contains(unnamed(0)));
    CHECK(devices.contains("router-a"));
    CHECK(devices["198.51.100.1"]["datagrams_received"] == 1);
}

TEST_CASE("a window opens with the names of its devices", "[flow][datagrams]")
{
    // reads the live window all the while others open, as the API can. Before, a window got its names only after it could
    // be read, and showed the exporters it opened with by their addresses until then
    DatagramHandler flow(2);
    auto device_map = std::make_shared<visor::Configurable>();
    device_map->config_set<std::shared_ptr<visor::Configurable>>("192.0.2.1", device_with_sample_rate("router-a", std::nullopt));
    flow.handler->config_set<std::shared_ptr<visor::Configurable>>("device_map", device_map);
    flow.handler->start();
    flow.failed("192.0.2.1", DecodeFailure::Malformed);

    std::atomic<bool> done{false};
    std::atomic<size_t> reads{0}, by_address{0};
    std::thread reader([&] {
        while (!done) {
            nlohmann::json j;
            flow.handler->metrics()->window_single_json(j, "flow", 0);
            ++reads;
            if (!j["flow"].contains("devices") || !j["flow"]["devices"].contains("router-a") || j["flow"]["devices"].size() != 1) {
                ++by_address;
            }
        }
    });
    timespec later{};
    std::timespec_get(&later, TIME_UTC);
    for (int window = 0; window < 5000 || reads < 100; ++window) {
        later.tv_sec += FlowMetricsManager::PERIOD_SEC;
        flow.handler->check_period_shift(later);
    }
    done = true;
    reader.join();
    CHECK(by_address == 0);
}
