#include "OpenTelemetry.h"
#include "capture_sink.h"
#include "test_pki.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <future>
#include <memory>
#include <mutex>
#include <thread>

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

using namespace visor;
using visor::test::CaptureSink;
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

    int pushes()
    {
        std::lock_guard lock(_mutex);
        return _pushes;
    }
};

// A collector whose kernel takes the connection but which never accepts it, so it never answers a TLS handshake.
class UnansweredListener
{
    socket_t _sock{INVALID_SOCKET};
    int _port{0};

public:
    UnansweredListener()
    {
        _sock = ::socket(AF_INET, SOCK_STREAM, 0);
        REQUIRE(_sock != INVALID_SOCKET);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE(::bind(_sock, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == 0);
        REQUIRE(::listen(_sock, 8) == 0);
        socklen_t len = sizeof(addr);
        REQUIRE(::getsockname(_sock, reinterpret_cast<sockaddr *>(&addr), &len) == 0);
        _port = ntohs(addr.sin_port);
    }

    ~UnansweredListener()
    {
        close();
    }

    // Closing the listener resets the connection it never accepted, which ends a handshake still waiting on it.
    void close()
    {
        if (_sock != INVALID_SOCKET) {
#ifdef _WIN32
            closesocket(_sock);
#else
            ::close(_sock);
#endif
            _sock = INVALID_SOCKET;
        }
    }

    int port() const
    {
        return _port;
    }
};

// the exporter sends no request this small without a metric
bool add_metric(metrics::v1::ResourceMetrics &resource)
{
    resource.add_scope_metrics()->add_metrics()->set_name(std::string(100, 'm'));
    return true;
}

// the exporter pushes once a second
constexpr std::chrono::milliseconds FIRST_PUSH{5000};

// Whether the exporter logs that its push to the collector failed, holding reason, and the collector got nothing.
bool refused(TlsCollector &collector, CaptureSink &sink, const std::string &reason)
{
    auto logged = sink.wait_for("failed: " + reason, FIRST_PUSH);
    return logged && collector.pushes() == 0;
}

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
        auto [logger, sink] = CaptureSink::logger();
        auto otel = std::make_unique<OpenTelemetry>(config, logger);
        otel->OnInterval(add_metric);
        // the collector refuses it after the handshake, which fails the push one way or another
        CHECK(refused(collector, *sink, ""));
    }
}

TEST_CASE("An OpenTelemetry exporter set up for TLS pushes nothing to a collector it cannot verify", "[opentelemetry][tls]")
{
    TestPki pki;
    auto [logger, sink] = CaptureSink::logger();
    SECTION("signed by a CA it does not trust")
    {
        TestPki other;
        TlsCollector collector(pki.issue("collector", "IP:127.0.0.1"));
        auto otel = std::make_unique<OpenTelemetry>(collector.config(other.ca()), logger);
        otel->OnInterval(add_metric);
        CHECK(refused(collector, *sink, "SSL server verification failed: unable to get local issuer certificate"));
    }
    SECTION("signed by a private CA, with no CA given: the system's CAs do not include it")
    {
        TlsCollector collector(pki.issue("collector", "IP:127.0.0.1"));
        auto otel = std::make_unique<OpenTelemetry>(collector.config(""), logger);
        otel->OnInterval(add_metric);
        CHECK(refused(collector, *sink, "SSL server verification failed: unable to get local issuer certificate"));
    }
    SECTION("whose certificate names another host")
    {
        TlsCollector collector(pki.issue("collector", "IP:127.0.0.2"));
        auto otel = std::make_unique<OpenTelemetry>(collector.config(pki.ca()), logger);
        otel->OnInterval(add_metric);
        CHECK(refused(collector, *sink, "SSL server hostname verification failed"));
    }
}

// The destructor cannot stop a push that is still connecting, and with TLS the handshake is part of connecting.
TEST_CASE("An OpenTelemetry exporter destroyed during a TLS handshake the collector never answers returns within 8 seconds", "[opentelemetry][tls][threads]")
{
    TestPki pki;
    UnansweredListener listener;
    OtelConfig config;
    config.endpoint = "127.0.0.1";
    config.port_number = static_cast<uint32_t>(listener.port());
    config.interval_sec = 1;
    config.tls = true;
    config.tls_ca = pki.ca();
    auto otel = std::make_unique<OpenTelemetry>(config);
    std::promise<void> collected;
    std::atomic<bool> first{true};
    otel->OnInterval([&first, &collected](metrics::v1::ResourceMetrics &resource) {
        if (first.exchange(false)) {
            collected.set_value();
        }
        return add_metric(resource);
    });
    collected.get_future().wait();
    // time for the push to connect and send its first handshake message
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    auto destroyed = std::make_shared<std::atomic<bool>>(false);
    std::thread destroyer([&otel, destroyed] {
        otel.reset();
        *destroyed = true;
    });
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
    while (!*destroyed && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    CHECK(*destroyed);
    // an exporter that waits for the handshake longer returns once the connection is reset
    listener.close();
    destroyer.join();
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
    SECTION("a CA file with only a revocation list in it")
    {
        config.tls_ca = pki.write_crl("crl.pem");
        CHECK_THROWS_WITH(OpenTelemetry(config), ContainsSubstring("crl.pem"));
    }
    SECTION("a client certificate with a key of another type")
    {
        config.tls_cert = exporter.cert;
        config.tls_key = pki.write_rsa_key("rsa-key.pem");
        CHECK_THROWS_WITH(OpenTelemetry(config), ContainsSubstring("rsa-key.pem"));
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
