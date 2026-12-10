#include "OpenTelemetry.h"
#include "capture_sink.h"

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

namespace {

// A collector that receives pushes and does not answer them until told to: a push to it waits for its answer for up
// to 10 seconds.
class SilentCollector
{
    httplib::Server _server;
    std::thread _listener;
    std::promise<void> _received;
    std::atomic<bool> _received_once{false};
    std::promise<void> _answer;
    bool _answered{false};
    int _port{0};

public:
    SilentCollector()
    {
        _server.Post("/v1/metrics", [this, answered = _answer.get_future().share()](const httplib::Request &, httplib::Response &) {
            if (!_received_once.exchange(true)) {
                _received.set_value();
            }
            answered.wait();
        });
        _port = _server.bind_to_any_port("127.0.0.1");
        _listener = std::thread([this] { _server.listen_after_bind(); });
    }

    ~SilentCollector()
    {
        answer();
        _server.stop();
        _listener.join();
    }

    void answer()
    {
        if (!_answered) {
            _answered = true;
            _answer.set_value();
        }
    }

    OtelConfig config() const
    {
        OtelConfig config;
        config.endpoint = "127.0.0.1";
        config.port_number = static_cast<uint32_t>(_port);
        config.interval_sec = 1;
        return config;
    }

    void wait_for_push()
    {
        _received.get_future().wait();
    }

    bool received() const
    {
        return _received_once;
    }
};

// the exporter sends no request this small without a metric
bool add_metric(metrics::v1::ResourceMetrics &resource)
{
    resource.add_scope_metrics()->add_metrics()->set_name(std::string(100, 'm'));
    return true;
}

// Destroys the exporter on another thread, and says whether that took less than 5 seconds.
bool destroyed_within_5_seconds(std::unique_ptr<OpenTelemetry> &otel, std::thread &destroyer)
{
    auto destroyed = std::make_shared<std::atomic<bool>>(false);
    destroyer = std::thread([&otel, destroyed] {
        otel.reset();
        *destroyed = true;
    });
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!*destroyed && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return *destroyed;
}

}

TEST_CASE("An OpenTelemetry exporter destroyed during a push does not wait for the collector to answer", "[opentelemetry][threads]")
{
    SilentCollector collector;
    auto otel = std::make_unique<OpenTelemetry>(collector.config());
    otel->OnInterval(add_metric);
    collector.wait_for_push();
    std::thread destroyer;
    CHECK(destroyed_within_5_seconds(otel, destroyer));
    // an exporter that waits for the collector returns once it answers
    collector.answer();
    destroyer.join();
}

// A collection that is still running when the exporter is destroyed would start a push the client was not yet in, so
// stopping the client could not end it.
TEST_CASE("An OpenTelemetry exporter destroyed during a collection starts no push", "[opentelemetry][threads]")
{
    SilentCollector collector;
    auto otel = std::make_unique<OpenTelemetry>(collector.config());
    std::promise<void> entered;
    std::promise<void> release;
    std::atomic<bool> first{true};
    otel->OnInterval([&first, &entered, released = release.get_future().share()](metrics::v1::ResourceMetrics &resource) {
        if (first.exchange(false)) {
            entered.set_value();
            released.wait();
        }
        return add_metric(resource);
    });
    entered.get_future().wait();
    std::thread destroyer;
    auto releaser = std::thread([&release] {
        // time for the destructor to begin before the collection finishes
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        release.set_value();
    });
    CHECK(destroyed_within_5_seconds(otel, destroyer));
    CHECK_FALSE(collector.received());
    collector.answer();
    releaser.join();
    destroyer.join();
}

// A tick that has finished collecting when the destructor begins still serializes its request before it pushes, and
// the client only counts the push once it starts: stopping the client before then ends nothing.
TEST_CASE("An OpenTelemetry exporter destroyed while it prepares a push does not wait for the collector to answer", "[opentelemetry][threads]")
{
    SilentCollector collector;
    auto otel = std::make_unique<OpenTelemetry>(collector.config());
    std::promise<void> collected;
    std::atomic<bool> first{true};
    otel->OnInterval([&first, &collected](metrics::v1::ResourceMetrics &resource) {
        // a request large enough to take a while to serialize
        auto scope = resource.add_scope_metrics();
        for (int i = 0; i < 200000; ++i) {
            scope->add_metrics()->set_name(std::string(100, 'm'));
        }
        if (first.exchange(false)) {
            collected.set_value();
        }
        return true;
    });
    collected.get_future().wait();
    std::thread destroyer;
    CHECK(destroyed_within_5_seconds(otel, destroyer));
    collector.answer();
    destroyer.join();
}

// A collector that is down logs once, not once a push, and once it is back the exporter says so.
TEST_CASE("An OpenTelemetry exporter logs the first push that fails and the first that succeeds after it", "[opentelemetry]")
{
    httplib::Server server;
    std::atomic<int> pushes{0};
    server.Post("/v1/metrics", [&pushes](const httplib::Request &, httplib::Response &res) {
        res.status = ++pushes <= 2 ? 503 : 200;
    });
    auto port = server.bind_to_any_port("127.0.0.1");
    std::thread listener([&server] { server.listen_after_bind(); });
    {
        OtelConfig config;
        config.endpoint = "127.0.0.1";
        config.port_number = static_cast<uint32_t>(port);
        config.interval_sec = 1;
        auto [logger, sink] = visor::test::CaptureSink::logger();
        auto otel = std::make_unique<OpenTelemetry>(config, logger);
        otel->OnInterval(add_metric);
        CHECK(sink->wait_for("succeeded again", std::chrono::seconds(10)));
        otel.reset();
        CHECK(sink->count(fmt::format("OpenTelemetry push to 127.0.0.1:{} failed: status 503", port)) == 1);
        CHECK(sink->count("succeeded again") == 1);
        CHECK(pushes >= 3);
    }
    server.stop();
    listener.join();
}
