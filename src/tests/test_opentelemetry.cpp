#include "OpenTelemetry.h"

#include <atomic>
#include <chrono>
#include <future>
#include <memory>
#include <thread>

#include <catch2/catch_test_macros.hpp>

using namespace visor;

// The exporter collects metrics on its timer thread, so it can be destroyed while a collection is in progress.
TEST_CASE("An OpenTelemetry exporter waits for the collection in progress when destroyed", "[opentelemetry][threads]")
{
    OtelConfig config;
    config.interval_sec = 1;
    auto otel = std::make_unique<OpenTelemetry>(config);
    std::promise<void> entered;
    std::promise<void> release;
    std::atomic<bool> finished{false};
    otel->OnInterval([&entered, released = release.get_future().share(), &finished](metrics::v1::ResourceMetrics &) {
        entered.set_value();
        released.wait();
        finished = true;
        return false;
    });
    entered.get_future().wait();
    bool finished_when_destroyed = false;
    std::thread destroyer([&otel, &finished, &finished_when_destroyed] {
        otel.reset();
        finished_when_destroyed = finished;
    });
    // time for a destructor that does not wait to return before the collection finishes
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    release.set_value();
    destroyer.join();
    CHECK(finished_when_destroyed);
}

// A collector that does not answer keeps a push waiting for its answer for up to 300 seconds: a destroyed exporter
// must not wait as long.
TEST_CASE("An OpenTelemetry exporter destroyed during a push does not wait for the collector to answer", "[opentelemetry][threads]")
{
    httplib::Server collector;
    std::promise<void> received;
    std::atomic<bool> received_once{false};
    std::promise<void> answer;
    collector.Post("/v1/metrics", [&received, &received_once, answered = answer.get_future().share()](const httplib::Request &, httplib::Response &) {
        if (!received_once.exchange(true)) {
            received.set_value();
        }
        answered.wait();
    });
    auto port = collector.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    std::thread listener([&collector] { collector.listen_after_bind(); });

    OtelConfig config;
    config.endpoint = "127.0.0.1";
    config.port_number = static_cast<uint32_t>(port);
    config.interval_sec = 1;
    auto otel = std::make_unique<OpenTelemetry>(config);
    otel->OnInterval([](metrics::v1::ResourceMetrics &resource) {
        // the exporter does not send a request this small without a metric
        resource.add_scope_metrics()->add_metrics()->set_name(std::string(100, 'm'));
        return true;
    });
    received.get_future().wait();
    std::atomic<bool> destroyed{false};
    std::thread destroyer([&otel, &destroyed] {
        otel.reset();
        destroyed = true;
    });
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!destroyed && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    bool destroyed_before_answer = destroyed;
    answer.set_value();
    destroyer.join();
    collector.stop();
    listener.join();
    CHECK(destroyed_before_answer);
}
