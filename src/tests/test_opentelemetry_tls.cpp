#include "CoreRegistry.h"
#include "CoreServer.h"
#include "OpenTelemetry.h"
#include "capture_sink.h"
#include "test_pki.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <csignal>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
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
    // the TLS server name the last push was sent with
    std::string _sni;
    int _port{0};

public:
    // with a client_ca, the collector takes only pushes from an exporter that presents a certificate it signed; with a
    // max_version, such as TLS1_2_VERSION, it speaks no later TLS
    explicit TlsCollector(const TestPki::Identity &identity, const char *client_ca = nullptr, int max_version = 0)
        : _server(identity.cert.c_str(), identity.key.c_str(), client_ca)
    {
        REQUIRE(_server.is_valid());
        if (max_version) {
            REQUIRE(SSL_CTX_set_max_proto_version(static_cast<SSL_CTX *>(_server.tls_context()), max_version) == 1);
        }
        _server.Post("/v1/metrics", [this](const httplib::Request &req, httplib::Response &res) {
            {
                std::lock_guard lock(_mutex);
                ++_pushes;
                _sni = req.sni();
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

    std::string sni()
    {
        std::lock_guard lock(_mutex);
        return _sni;
    }
};

// A socket that listens on 127.0.0.1, on a port of its own. A write to a connection its peer shut down raises SIGPIPE,
// which pktvisord ignores (httplib::Server does), so do so here too.
socket_t listen_on_loopback(int &port)
{
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif
    auto sock = ::socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(sock != INVALID_SOCKET);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE(::bind(sock, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == 0);
    REQUIRE(::listen(sock, 8) == 0);
    socklen_t len = sizeof(addr);
    REQUIRE(::getsockname(sock, reinterpret_cast<sockaddr *>(&addr), &len) == 0);
    port = ntohs(addr.sin_port);
    return sock;
}

void close_socket(socket_t &sock)
{
    if (sock != INVALID_SOCKET) {
#ifdef _WIN32
        closesocket(sock);
#else
        ::close(sock);
#endif
        sock = INVALID_SOCKET;
    }
}

// whether a connection is waiting on the listener within timeout
bool connection_within(socket_t listener, std::chrono::milliseconds timeout)
{
    auto ms = timeout.count();
    return httplib::detail::select_read(listener, ms / 1000, (ms % 1000) * 1000) > 0;
}

// the next connection on the listener, or INVALID_SOCKET if none comes within timeout
socket_t accept_within(socket_t listener, std::chrono::milliseconds timeout)
{
    return connection_within(listener, timeout) ? ::accept(listener, nullptr, nullptr) : INVALID_SOCKET;
}

// whether name resolves; "localhost." takes a resolver that answers for it, as systemd-resolved and macOS's do, where
// glibc's and musl's hosts files alone do not
bool resolves(const char *name)
{
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    addrinfo *result = nullptr;
    if (getaddrinfo(name, nullptr, &hints, &result) != 0) {
        return false;
    }
    freeaddrinfo(result);
    return true;
}

// how long a collector waits for the exporter to connect: a test whose exporter never does fails, and does not hang
constexpr std::chrono::milliseconds CONNECT_WAIT{10000};

// A collector whose kernel takes the connection but which never accepts it, so it never answers a TLS handshake.
class UnansweredListener
{
    socket_t _sock{INVALID_SOCKET};
    int _port{0};

public:
    UnansweredListener()
    {
        _sock = listen_on_loopback(_port);
    }

    ~UnansweredListener()
    {
        close();
    }

    // Closing the listener resets the connection it never accepted, which ends a handshake still waiting on it.
    void close()
    {
        close_socket(_sock);
    }

    // whether the exporter connected within timeout: the kernel queues the connection
    bool connected_within(std::chrono::milliseconds timeout)
    {
        return connection_within(_sock, timeout);
    }

    int port() const
    {
        return _port;
    }
};

// A collector that answers one push over TLS, then keeps the connection open and sends nothing more until released:
// no close_notify, and no close. The exporter closes its connection after each push: it sends its close_notify, and
// does not wait for the collector's.
class LingeringCollector
{
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> _ctx{SSL_CTX_new(TLS_server_method()), SSL_CTX_free};
    socket_t _listener{INVALID_SOCKET};
    int _port{0};
    std::promise<bool> _closing;
    std::promise<void> _release;
    bool _released{false};
    std::thread _thread;

    // reads the request's head and its body, which has a Content-Length and no Expect: 100-continue at this size
    static bool read_request(SSL *ssl)
    {
        std::string request;
        char buf[4096];
        size_t head_end;
        while ((head_end = request.find("\r\n\r\n")) == std::string::npos) {
            auto n = SSL_read(ssl, buf, sizeof(buf));
            if (n <= 0) {
                return false;
            }
            request.append(buf, static_cast<size_t>(n));
        }
        auto length_at = request.find("Content-Length: ");
        size_t length = length_at == std::string::npos ? 0 : std::stoul(request.substr(length_at + 16));
        while (request.size() < head_end + 4 + length) {
            auto n = SSL_read(ssl, buf, sizeof(buf));
            if (n <= 0) {
                return false;
            }
            request.append(buf, static_cast<size_t>(n));
        }
        return true;
    }

public:
    explicit LingeringCollector(const TestPki::Identity &identity)
    {
        REQUIRE(SSL_CTX_use_certificate_chain_file(_ctx.get(), identity.cert.c_str()) == 1);
        REQUIRE(SSL_CTX_use_PrivateKey_file(_ctx.get(), identity.key.c_str(), SSL_FILETYPE_PEM) == 1);
        _listener = listen_on_loopback(_port);
        _thread = std::thread([this, released = _release.get_future()] {
            auto conn = accept_within(_listener, CONNECT_WAIT);
            if (conn == INVALID_SOCKET) {
                _closing.set_value(false);
                return;
            }
            auto ssl = SSL_new(_ctx.get());
            SSL_set_fd(ssl, static_cast<int>(conn));
            if (SSL_accept(ssl) == 1 && read_request(ssl)) {
                const std::string answer = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                SSL_write(ssl, answer.data(), static_cast<int>(answer.size()));
                // the exporter's close_notify
                char byte;
                auto read = SSL_read(ssl, &byte, 1);
                _closing.set_value(read == 0 && SSL_get_error(ssl, read) == SSL_ERROR_ZERO_RETURN);
                released.wait();
            } else {
                _closing.set_value(false);
            }
            SSL_free(ssl);
            close_socket(conn);
        });
    }

    ~LingeringCollector()
    {
        release();
        _thread.join();
        close_socket(_listener);
    }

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

    // whether the exporter took the answer and began to close the connection
    bool wait_for_close()
    {
        auto closing = _closing.get_future();
        return closing.wait_for(CONNECT_WAIT + std::chrono::seconds(5)) == std::future_status::ready && closing.get();
    }

    // closes the connection, which would end a TLS close still waiting for the collector's close_notify
    void release()
    {
        if (!_released) {
            _released = true;
            _release.set_value();
        }
    }
};

// A collector that asks the exporter for a client certificate, takes any, and records whether the first handshake
// brought one. It answers the handshake of every connection, so the pushes after the first end at once.
class CertificateWitness
{
public:
    enum class Seen {
        NoConnection,
        NoCertificate,
        Certificate
    };

private:
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> _ctx{SSL_CTX_new(TLS_server_method()), SSL_CTX_free};
    socket_t _listener{INVALID_SOCKET};
    int _port{0};
    std::atomic<bool> _stop{false};
    std::promise<Seen> _first;
    std::thread _thread;

public:
    explicit CertificateWitness(const TestPki::Identity &identity)
    {
        REQUIRE(SSL_CTX_use_certificate_chain_file(_ctx.get(), identity.cert.c_str()) == 1);
        REQUIRE(SSL_CTX_use_PrivateKey_file(_ctx.get(), identity.key.c_str(), SSL_FILETYPE_PEM) == 1);
        SSL_CTX_set_verify(_ctx.get(), SSL_VERIFY_PEER, [](int, X509_STORE_CTX *) { return 1; });
        _listener = listen_on_loopback(_port);
        _thread = std::thread([this] {
            auto first = true;
            auto deadline = std::chrono::steady_clock::now() + CONNECT_WAIT;
            while (!_stop) {
                auto conn = accept_within(_listener, std::chrono::milliseconds(100));
                if (conn == INVALID_SOCKET) {
                    if (first && std::chrono::steady_clock::now() > deadline) {
                        _first.set_value(Seen::NoConnection);
                        first = false;
                    }
                    continue;
                }
                auto ssl = SSL_new(_ctx.get());
                SSL_set_fd(ssl, static_cast<int>(conn));
                SSL_accept(ssl);
                auto cert = SSL_get1_peer_certificate(ssl);
                if (first) {
                    _first.set_value(cert ? Seen::Certificate : Seen::NoCertificate);
                    first = false;
                }
                X509_free(cert);
                SSL_free(ssl);
                close_socket(conn);
            }
            if (first) {
                _first.set_value(Seen::NoConnection);
            }
        });
    }

    ~CertificateWitness()
    {
        _stop = true;
        _thread.join();
        close_socket(_listener);
    }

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

    // what the first handshake brought; the collector waits for it up to CONNECT_WAIT
    Seen first_handshake()
    {
        return _first.get_future().get();
    }
};

// A collector that does not speak TLS: it answers each connection with a plain HTTP error and closes it.
class PlainCollector
{
    socket_t _listener{INVALID_SOCKET};
    int _port{0};
    std::atomic<bool> _stop{false};
    std::thread _thread;

public:
    PlainCollector()
    {
        _listener = listen_on_loopback(_port);
        _thread = std::thread([this] {
            while (!_stop) {
                auto conn = accept_within(_listener, std::chrono::milliseconds(100));
                if (conn == INVALID_SOCKET) {
                    continue;
                }
                // the exporter's first handshake message
                char buf[4096];
                ::recv(conn, buf, sizeof(buf), 0);
                const std::string answer = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                ::send(conn, answer.data(), answer.size(), 0);
                close_socket(conn);
            }
        });
    }

    ~PlainCollector()
    {
        _stop = true;
        _thread.join();
        close_socket(_listener);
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

// Before TLS 1.3, the collector refuses a missing client certificate during the handshake, so the exporter's TLS
// connection fails, but the collector does speak TLS.
TEST_CASE("An OpenTelemetry exporter set up for TLS says why a TLS 1.2 collector that wants a certificate refuses it", "[opentelemetry][tls]")
{
    TestPki pki;
    auto ca = pki.ca();
    TlsCollector collector(pki.issue("collector", "IP:127.0.0.1"), ca.c_str(), TLS1_2_VERSION);
    auto [logger, sink] = CaptureSink::logger();
    auto otel = std::make_unique<OpenTelemetry>(collector.config(ca), logger);
    otel->OnInterval(add_metric);
    CHECK(refused(collector, *sink, "SSL connection failed: ssl/tls alert handshake failure"));
    CHECK(sink->count("serve TLS") == 0);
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
        CHECK(refused(collector, *sink, "SSL server verification failed: IP address mismatch"));
    }
}

// An endpoint that is not an IP address is checked against the DNS names in the collector's certificate.
TEST_CASE("An OpenTelemetry exporter set up for TLS verifies a collector it reaches by name", "[opentelemetry][tls]")
{
    TestPki pki;
    SECTION("one whose certificate names it gets the push")
    {
        TlsCollector collector(pki.issue("collector", "DNS:localhost"));
        auto config = collector.config(pki.ca());
        config.endpoint = "localhost";
        auto otel = std::make_unique<OpenTelemetry>(config);
        otel->OnInterval(add_metric);
        CHECK(collector.pushed_within(FIRST_PUSH));
    }
    SECTION("one whose certificate names another host does not")
    {
        auto [logger, sink] = CaptureSink::logger();
        TlsCollector collector(pki.issue("collector", "DNS:collector.test"));
        auto config = collector.config(pki.ca());
        config.endpoint = "localhost";
        auto otel = std::make_unique<OpenTelemetry>(config, logger);
        otel->OnInterval(add_metric);
        CHECK(refused(collector, *sink, "SSL server verification failed: hostname mismatch"));
    }
    // A trailing dot makes the name fully qualified. Certificates name hosts without it, and RFC 6066 has the TLS server
    // name without it too: Go's TLS servers, as the OpenTelemetry Collector's, refuse a handshake whose name has one.
    SECTION("one reached by a name with a trailing dot gets the push, with the TLS server name without it")
    {
        if (!resolves("localhost.")) {
            SKIP("\"localhost.\" does not resolve here");
        }
        TlsCollector collector(pki.issue("collector", "DNS:localhost"));
        auto config = collector.config(pki.ca());
        config.endpoint = "localhost.";
        auto otel = std::make_unique<OpenTelemetry>(config);
        otel->OnInterval(add_metric);
        CHECK(collector.pushed_within(FIRST_PUSH));
        CHECK(collector.sni() == "localhost");
    }
    SECTION("one reached by a name with a trailing dot whose certificate names another host does not")
    {
        if (!resolves("localhost.")) {
            SKIP("\"localhost.\" does not resolve here");
        }
        auto [logger, sink] = CaptureSink::logger();
        TlsCollector collector(pki.issue("collector", "DNS:collector.test"));
        auto config = collector.config(pki.ca());
        config.endpoint = "localhost.";
        auto otel = std::make_unique<OpenTelemetry>(config, logger);
        otel->OnInterval(add_metric);
        CHECK(refused(collector, *sink, "SSL server verification failed: hostname mismatch"));
    }
}

// The exporter verifies the collector during the handshake, so it ends the handshake before it sends its certificate
// to a collector it cannot verify.
TEST_CASE("An OpenTelemetry exporter set up for TLS sends its client certificate only to a collector it verified", "[opentelemetry][tls]")
{
    using Seen = CertificateWitness::Seen;
    TestPki pki;
    auto exporter = pki.issue("exporter", "DNS:exporter.test");
    auto first_handshake = [&](CertificateWitness &collector) {
        auto config = collector.config(pki.ca());
        config.tls_cert = exporter.cert;
        config.tls_key = exporter.key;
        auto otel = std::make_unique<OpenTelemetry>(config);
        otel->OnInterval(add_metric);
        return collector.first_handshake();
    };
    SECTION("one it verifies gets it")
    {
        CertificateWitness collector(pki.issue("collector", "IP:127.0.0.1"));
        CHECK(first_handshake(collector) == Seen::Certificate);
    }
    SECTION("one signed by a CA it does not trust does not")
    {
        TestPki other;
        CertificateWitness collector(other.issue("collector", "IP:127.0.0.1"));
        CHECK(first_handshake(collector) == Seen::NoCertificate);
    }
    SECTION("one whose certificate names another host does not")
    {
        CertificateWitness collector(pki.issue("collector", "IP:127.0.0.2"));
        CHECK(first_handshake(collector) == Seen::NoCertificate);
    }
}

TEST_CASE("An OpenTelemetry exporter set up for TLS says why a collector that does not speak TLS fails", "[opentelemetry][tls]")
{
    PlainCollector collector;
    auto [logger, sink] = CaptureSink::logger();
    OtelConfig config;
    config.endpoint = "127.0.0.1";
    config.port_number = static_cast<uint32_t>(collector.port());
    config.interval_sec = 1;
    config.tls = true;
    auto otel = std::make_unique<OpenTelemetry>(config, logger);
    otel->OnInterval(add_metric);
    // OpenSSL's reason for the failed handshake, then the hint
    CHECK(sink->wait_for("failed: SSL connection failed: ", FIRST_PUSH));
    CHECK(sink->count("(does the collector serve TLS on this port?)") == 1);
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
    otel->OnInterval(add_metric);
    REQUIRE(listener.connected_within(FIRST_PUSH));
    // time for the push to send its first handshake message and wait for the answer
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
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

// Closing a TLS connection does not wait for the collector's close_notify, so the destructor does not wait out the
// 10-second read timeout for a collector that never sends one.
TEST_CASE("An OpenTelemetry exporter destroyed after it closes a TLS connection the collector keeps open returns within 8 seconds", "[opentelemetry][tls][threads]")
{
    TestPki pki;
    LingeringCollector collector(pki.issue("collector", "IP:127.0.0.1"));
    auto otel = std::make_unique<OpenTelemetry>(collector.config(pki.ca()));
    otel->OnInterval(add_metric);
    REQUIRE(collector.wait_for_close());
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
    collector.release();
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

// pktvisord builds its exporter in CoreServer, and exits when that throws.
TEST_CASE("A CoreServer whose OpenTelemetry exporter cannot use its TLS files does not start", "[opentelemetry][tls]")
{
    using Catch::Matchers::ContainsSubstring;
    TestPki pki;
    // no plugin is loaded, so none keeps the server the constructor gives the registry
    CoreRegistry registry;
    OtelConfig otel;
    otel.enable = true;
    otel.endpoint = "127.0.0.1";
    otel.tls = true;
    otel.tls_ca = pki.path("missing-ca.pem");
    CHECK_THROWS_WITH(std::make_unique<CoreServer>(&registry, nullptr, HttpConfig{}, otel, PrometheusConfig{}), ContainsSubstring("missing-ca.pem"));
}

#ifdef __linux__
namespace {

// On Linux, the system's CAs are OpenSSL's default ones, which SSL_CERT_FILE names. On macOS httplib reads the
// Keychain, and on Windows the system store, so a test cannot choose them there.
class SystemCa
{
    std::optional<std::string> _previous;

public:
    explicit SystemCa(const std::string &ca)
    {
        if (auto previous = std::getenv("SSL_CERT_FILE")) {
            _previous = previous;
        }
        setenv("SSL_CERT_FILE", ca.c_str(), 1);
    }

    ~SystemCa()
    {
        if (_previous) {
            setenv("SSL_CERT_FILE", _previous->c_str(), 1);
        } else {
            unsetenv("SSL_CERT_FILE");
        }
    }
};

}

TEST_CASE("An OpenTelemetry exporter set up for TLS trusts the system's CAs only when it is given none", "[opentelemetry][tls]")
{
    TestPki pki;
    SystemCa system(pki.ca());
    TlsCollector collector(pki.issue("collector", "IP:127.0.0.1"));
    SECTION("with no CA given, it trusts the system's")
    {
        auto otel = std::make_unique<OpenTelemetry>(collector.config(""));
        otel->OnInterval(add_metric);
        CHECK(collector.pushed_within(FIRST_PUSH));
    }
    SECTION("given a CA, it trusts that one, and not the system's")
    {
        TestPki other;
        auto [logger, sink] = CaptureSink::logger();
        auto otel = std::make_unique<OpenTelemetry>(collector.config(other.ca()), logger);
        otel->OnInterval(add_metric);
        CHECK(refused(collector, *sink, "SSL server verification failed: unable to get local issuer certificate"));
    }
}
#endif
