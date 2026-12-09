#include "OpenTelemetry.h"
#include "test_pki.h"

#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <thread>

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

using namespace visor;
using visor::test::TestPki;

namespace {

// A collector that takes pushes over TLS on 127.0.0.1 and answers them at once.
class TlsCollector
{
    httplib::SSLServer _server;
    std::thread _listener;
    std::mutex _mutex;
    std::condition_variable _pushed;
    int _pushes{0};
    int _port{0};

public:
    // with a client_ca, the collector takes only pushes from an exporter that presents a certificate it signed
    explicit TlsCollector(const TestPki::Identity &identity, const char *client_ca = nullptr)
        : _server(identity.cert.c_str(), identity.key.c_str(), client_ca)
    {
        REQUIRE(_server.is_valid());
        _server.Post("/v1/metrics", [this](const httplib::Request &, httplib::Response &res) {
            {
                std::lock_guard lock(_mutex);
                ++_pushes;
            }
            _pushed.notify_all();
            res.status = 200;
        });
        _port = _server.bind_to_any_port("127.0.0.1");
        _listener = std::thread([this] { _server.listen_after_bind(); });
    }

    ~TlsCollector()
    {
        _server.stop();
        _listener.join();
    }

    // an exporter set up for TLS that pushes to this collector and verifies it against ca
    OtelConfig config(const std::string &ca) const
    {
        OtelConfig config;
        config.endpoint = "127.0.0.1";
        config.port_number = static_cast<uint32_t>(_port);
        config.interval_sec = 1;
        config.tls = true;
        config.tls_ca = ca;
        return config;
    }

    bool pushed_within(std::chrono::milliseconds timeout)
    {
        std::unique_lock lock(_mutex);
        return _pushed.wait_for(lock, timeout, [this] { return _pushes > 0; });
    }
};

// the exporter sends no request this small without a metric
bool add_metric(metrics::v1::ResourceMetrics &resource)
{
    resource.add_scope_metrics()->add_metrics()->set_name(std::string(100, 'm'));
    return true;
}

// the exporter pushes once a second, so it has tried twice by then
constexpr std::chrono::milliseconds TWO_PUSHES{2500};
constexpr std::chrono::milliseconds FIRST_PUSH{5000};

}

TEST_CASE("An OpenTelemetry exporter set up for TLS pushes over TLS", "[opentelemetry][tls]")
{
    TestPki pki;
    TlsCollector collector(pki.issue("collector", "IP:127.0.0.1"));
    auto otel = std::make_unique<OpenTelemetry>(collector.config(pki.ca()));
    otel->OnInterval(add_metric);
    CHECK(collector.pushed_within(FIRST_PUSH));
}

TEST_CASE("An OpenTelemetry exporter set up for TLS presents its certificate to a collector that asks for one", "[opentelemetry][tls]")
{
    TestPki pki;
    auto ca = pki.ca();
    TlsCollector collector(pki.issue("collector", "IP:127.0.0.1"), ca.c_str());
    auto config = collector.config(ca);
    SECTION("with a certificate")
    {
        auto exporter = pki.issue("exporter", "DNS:exporter.test");
        config.tls_cert = exporter.cert;
        config.tls_key = exporter.key;
        auto otel = std::make_unique<OpenTelemetry>(config);
        otel->OnInterval(add_metric);
        CHECK(collector.pushed_within(FIRST_PUSH));
    }
    SECTION("without one")
    {
        auto otel = std::make_unique<OpenTelemetry>(config);
        otel->OnInterval(add_metric);
        CHECK_FALSE(collector.pushed_within(TWO_PUSHES));
    }
}

TEST_CASE("An OpenTelemetry exporter set up for TLS pushes nothing to a collector it cannot verify", "[opentelemetry][tls]")
{
    TestPki pki;
    SECTION("signed by a CA it does not trust")
    {
        TestPki other;
        TlsCollector collector(pki.issue("collector", "IP:127.0.0.1"));
        auto otel = std::make_unique<OpenTelemetry>(collector.config(other.ca()));
        otel->OnInterval(add_metric);
        CHECK_FALSE(collector.pushed_within(TWO_PUSHES));
    }
    SECTION("signed by a private CA, with no CA given: the system's CAs do not include it")
    {
        TlsCollector collector(pki.issue("collector", "IP:127.0.0.1"));
        auto otel = std::make_unique<OpenTelemetry>(collector.config(""));
        otel->OnInterval(add_metric);
        CHECK_FALSE(collector.pushed_within(TWO_PUSHES));
    }
    SECTION("whose certificate names another host")
    {
        TlsCollector collector(pki.issue("collector", "IP:127.0.0.2"));
        auto otel = std::make_unique<OpenTelemetry>(collector.config(pki.ca()));
        otel->OnInterval(add_metric);
        CHECK_FALSE(collector.pushed_within(TWO_PUSHES));
    }
}

TEST_CASE("An OpenTelemetry exporter set up for TLS refuses files it cannot use", "[opentelemetry][tls]")
{
    using Catch::Matchers::ContainsSubstring;
    TestPki pki;
    OtelConfig config;
    config.endpoint = "127.0.0.1";
    config.interval_sec = 1;
    config.tls = true;
    auto exporter = pki.issue("exporter", "DNS:exporter.test");
    SECTION("a CA file that does not exist")
    {
        config.tls_ca = pki.path("missing-ca.pem");
        CHECK_THROWS_WITH(OpenTelemetry(config), ContainsSubstring("missing-ca.pem"));
    }
    SECTION("a CA file with no certificate in it")
    {
        config.tls_ca = pki.write("not-a-ca.pem", "not a certificate\n");
        CHECK_THROWS_WITH(OpenTelemetry(config), ContainsSubstring("not-a-ca.pem"));
    }
    SECTION("a client certificate that does not exist")
    {
        config.tls_cert = pki.path("missing-cert.pem");
        config.tls_key = exporter.key;
        CHECK_THROWS_WITH(OpenTelemetry(config), ContainsSubstring("missing-cert.pem"));
    }
    SECTION("a client certificate with another certificate's key")
    {
        config.tls_cert = exporter.cert;
        config.tls_key = pki.issue("other", "DNS:other.test").key;
        CHECK_THROWS_WITH(OpenTelemetry(config), ContainsSubstring("other-key.pem"));
    }
    SECTION("a client certificate without its key")
    {
        config.tls_cert = exporter.cert;
        CHECK_THROWS_WITH(OpenTelemetry(config), ContainsSubstring("both"));
    }
    SECTION("a key without its certificate")
    {
        config.tls_key = exporter.key;
        CHECK_THROWS_WITH(OpenTelemetry(config), ContainsSubstring("both"));
    }
}
