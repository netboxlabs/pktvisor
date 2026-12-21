#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_test_visor.hpp>

#include <opentelemetry/proto/metrics/v1/metrics.pb.h>
#include <sstream>

#include "DnstapInputStream.h"
#include "FlowInputStream.h"
#include "InputResourcesStreamHandler.h"
#include "PcapInputStream.h"
#include "Policies.h"

using namespace visor::handler::resources;

namespace {
// a handler that does nothing: a policy only counts it
class IdleHandler final : public visor::AbstractRunnableModule
{
public:
    explicit IdleHandler(const std::string &name)
        : visor::AbstractRunnableModule(name)
    {
    }

    void start() override
    {
    }

    void stop() override
    {
    }

    std::string schema_key() const override
    {
        return "idle";
    }
};
}

TEST_CASE("Check resources for pcap input", "[pcap][resources]")
{
    PcapInputStream stream{"pcap-test"};
    stream.config_set("pcap_file", "tests/fixtures/dns_ipv4_udp.pcap");
    stream.config_set("bpf", std::string());

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    InputResourcesStreamHandler resources_handler{"resource-test", stream_proxy, &c};

    resources_handler.start();
    stream.start();
    // add and remove policy
    auto policy = std::make_unique<visor::Policy>("policy-test");
    stream.add_policy(policy.get());
    stream.remove_policy(policy.get());
    resources_handler.stop();
    stream.stop();

    auto event_data = resources_handler.metrics()->bucket(0)->event_data_locked();

    CHECK(resources_handler.metrics()->current_periods() == 1);
    CHECK(event_data.num_events->value() >= 1);

    nlohmann::json j;
    resources_handler.metrics()->bucket(0)->to_json(j);

    CHECK(j["cpu_usage"]["p50"] != nullptr);
    CHECK(j["memory_bytes"]["p50"] != nullptr);
    CHECK(j["policy_count"] == 0);
    CHECK(j["handler_count"] == 0);

    std::stringstream output;
    std::string line;
    visor::PrometheusSerializer ser;
    resources_handler.metrics()->bucket(0)->to_prometheus(ser, {{"policy", "default"}});
    output << ser.finalize();
    std::getline(output, line);
    CHECK(line == "# HELP base_total Total number of events");
    std::getline(output, line);
    CHECK(line == "# TYPE base_total gauge");
}

// A policy load attaches a policy with several taps to each tap's input once the policy's handlers there are added,
// so when it is attached to one input its handlers on the next are still to come. An input counts only the
// policy's handlers on it, the same when the policy is attached and when it is detached, so detaching it leaves the
// count where it was, whichever input the policy reached first.
TEST_CASE("An input counts only a policy's own handlers on it", "[pcap][resources]")
{
    PcapInputStream stream{"pcap-test"};
    stream.config_set("pcap_file", "tests/fixtures/dns_ipv4_udp.pcap");
    stream.config_set("bpf", std::string());

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    InputResourcesStreamHandler resources_handler{"resource-test", stream.add_event_proxy(c), &c};
    resources_handler.start();
    auto counted = [&resources_handler](const std::string &name) {
        nlohmann::json j;
        resources_handler.metrics()->bucket(0)->to_json(j);
        return j[name];
    };

    // another policy on the input, so that a detach that took off too much shows, rather than stopping at 0
    IdleHandler other_handler{"other-test-handler"};
    visor::Policy other{"other-test"};
    other.add_module(&other_handler, stream.name());
    stream.add_policy(&other);
    REQUIRE(counted("handler_count") == 1);

    IdleHandler here_a{"policy-test-here-a"}, here_b{"policy-test-here-b"};
    IdleHandler there_a{"policy-test-there-a"}, there_b{"policy-test-there-b"};
    visor::Policy policy{"policy-test"};
    SECTION("the policy's first input")
    {
        policy.add_module(&here_a, stream.name());
        policy.add_module(&here_b, stream.name());
        stream.add_policy(&policy);
        CHECK(counted("handler_count") == 3);
        // its handlers on its second tap's input, which the load adds next
        policy.add_module(&there_a, "pcap-other");
        policy.add_module(&there_b, "pcap-other");
    }
    SECTION("the policy's second input")
    {
        policy.add_module(&there_a, "pcap-other");
        policy.add_module(&there_b, "pcap-other");
        policy.add_module(&here_a, stream.name());
        policy.add_module(&here_b, stream.name());
        stream.add_policy(&policy);
        CHECK(counted("handler_count") == 3);
    }
    SECTION("a sequence: its first handler reads the input")
    {
        policy.set_modules_sequence(true);
        policy.add_module(&here_a, stream.name());
        policy.add_module(&here_b, stream.name());
        stream.add_policy(&policy);
        CHECK(counted("handler_count") == 2);
        policy.add_module(&there_a, "pcap-other");
        policy.add_module(&there_b, "pcap-other");
    }
    CHECK(counted("policy_count") == 2);

    stream.remove_policy(&policy);
    CHECK(counted("policy_count") == 1);
    CHECK(counted("handler_count") == 1);
    resources_handler.stop();
}

TEST_CASE("Check resources for dnstap input", "[dnstap][resources][!mayfail]")
{
    DnstapInputStream stream{"dnstap-test"};
    stream.config_set("dnstap_file", "inputs/dnstap/tests/fixtures/fixture.dnstap");
    stream.config_set<visor::Configurable::StringList>("only_hosts", {"192.168.0.0/24", "2001:db8::/48"});
    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    InputResourcesStreamHandler resources_handler{"resource-test", stream_proxy, &c};

    resources_handler.start();
    stream.start();
    stream.stop();
    resources_handler.stop();

    auto event_data = resources_handler.metrics()->bucket(0)->event_data_locked();

    CHECK(resources_handler.metrics()->current_periods() == 1);
    CHECK(event_data.num_events->value() == 1);

    nlohmann::json j;
    resources_handler.metrics()->bucket(0)->to_json(j);

    CHECK(j["cpu_usage"]["p50"] != nullptr);
    CHECK(j["memory_bytes"]["p50"] != nullptr);
    CHECK(j["policy_count"] == 0);
    CHECK(j["handler_count"] == 0);
}

TEST_CASE("Check resources for sflow input", "[sflow][resources]")
{
    FlowInputStream stream{"sflow-test"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("pcap_file", "tests/fixtures/ecmp.pcap");

    visor::Config c;
    auto stream_proxy = stream.add_event_proxy(c);
    c.config_set<uint64_t>("num_periods", 1);
    InputResourcesStreamHandler resources_handler{"resource-test", stream_proxy, &c};

    resources_handler.start();
    stream.start();
    stream.stop();
    resources_handler.stop();

    auto event_data = resources_handler.metrics()->bucket(0)->event_data_locked();

    CHECK(resources_handler.metrics()->current_periods() == 1);
    CHECK(event_data.num_events->value() == 1);

    nlohmann::json j;
    resources_handler.metrics()->bucket(0)->to_json(j);

    CHECK(j["cpu_usage"]["p50"] != nullptr);
    CHECK(j["memory_bytes"]["p50"] != nullptr);
    CHECK(j["policy_count"] == 0);
    CHECK(j["handler_count"] == 0);
}

TEST_CASE("input_resources to_prometheus and to_opentelemetry backends", "[pcap][input_resources][backends]")
{
    visor::input::pcap::PcapInputStream stream{"pcap-test"};
    stream.config_set("pcap_file", "tests/fixtures/dns_ipv4_udp.pcap");
    stream.config_set("bpf", "");

    visor::Config c;
    c.config_set<uint64_t>("num_periods", 1);
    auto stream_proxy = stream.add_event_proxy(c);
    visor::handler::resources::InputResourcesStreamHandler handler{"input_resources-test", stream_proxy, &c};

    handler.start();
    stream.start();
    handler.stop();
    stream.stop();

    visor::PrometheusSerializer prom;
    handler.metrics()->bucket(0)->to_prometheus(prom, {});
    // input_resources emits cross-schema metrics (base_, cpu_usage, memory_bytes,
    // etc.) so just assert the backend produced something.
    CHECK(!prom.finalize().empty());

    opentelemetry::proto::metrics::v1::ScopeMetrics scope;
    timespec start_ts{}, end_ts{};
    handler.metrics()->bucket(0)->to_opentelemetry(scope, start_ts, end_ts, {});
    CHECK(scope.metrics_size() > 0);
}
