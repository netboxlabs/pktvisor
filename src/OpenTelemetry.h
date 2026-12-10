/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#pragma once

#include "CallbackGuard.h"
#include "HttpServer.h"
#include <atomic>
#include <functional>
#include <mutex>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdexcept>
#include <string>
#include <timer.hpp>
#ifdef __GNUC__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#pragma GCC diagnostic ignored "-Woverflow"
#pragma GCC diagnostic ignored "-Wzero-as-null-pointer-constant"
#endif
#include "opentelemetry/proto/collector/metrics/v1/metrics_service.pb.h"
#ifdef __GNUC__
#pragma GCC diagnostic pop
#endif

namespace visor {

constexpr char BIN_CONTENT_TYPE[] = "application/x-protobuf";

using namespace opentelemetry::proto;

struct OtelConfig {
    bool enable{false};
    std::string endpoint{"localhost"};
    std::string path{"/v1/metrics"};
    uint32_t port_number{4318};
    uint64_t interval_sec{5};
    // push over TLS, verifying the collector's certificate and that it names endpoint, less a trailing dot
    bool tls{false};
    // the only CA certificates (PEM) the collector's certificate is verified against; empty: the system's trusted CAs
    std::string tls_ca;
    // a client certificate and its private key (PEM) to present to the collector: both or neither
    std::string tls_cert;
    std::string tls_key;
};

class OpenTelemetry
{
    // why the last TLS handshake refused the collector's certificate, X509_V_OK if it did not; the client's verify
    // callback writes it, so it outlives the client
    std::atomic<long> _verify_error{X509_V_OK};
    std::unique_ptr<httplib::ClientImpl> _client;
    collector::metrics::v1::ExportMetricsServiceRequest _request;
    metrics::v1::ResourceMetrics *_resource;
    std::shared_ptr<timer::interval_handle> _timer_handle;
    // the tick uses this exporter, so the destructor waits for one in progress
    CallbackGuard _tick_guard;
    // set once the destructor has begun: a tick still collecting then starts no push
    std::atomic<bool> _stopping{false};
    // OnInterval can set the callback while a tick reads it
    std::mutex _callback_mutex;
    std::function<bool(metrics::v1::ResourceMetrics &resource)> _callback;
    std::shared_ptr<spdlog::logger> _logger;
    // host:port, for the log
    std::string _target;
    // whether the last push failed; only the tick reads and writes it
    bool _failing{false};

    // With TLS, the client verifies the collector's certificate, and that it names config.endpoint, less a trailing
    // dot, against config.tls_ca or the system's trusted CAs, and writes why it refused one to verify_error. It throws
    // on a file it cannot use, so a bad setup stops at start.
    static std::unique_ptr<httplib::ClientImpl> make_client(const OtelConfig &config, std::atomic<long> &verify_error)
    {
        auto port = static_cast<int>(config.port_number);
        if (!config.tls) {
            return std::make_unique<httplib::ClientImpl>(config.endpoint, port);
        }
        if (config.tls_cert.empty() != config.tls_key.empty()) {
            throw std::runtime_error("OpenTelemetry TLS takes both a client certificate and its key, or neither");
        }
        auto client = std::make_unique<httplib::SSLClient>(config.endpoint, port, config.tls_cert, config.tls_key);
        // loading a key checks it against the certificate only when both are of one type, so check it here too
        if (!client->is_valid() || (!config.tls_cert.empty() && SSL_CTX_check_private_key(static_cast<SSL_CTX *>(client->tls_context())) != 1)) {
            ERR_clear_error();
            throw std::runtime_error(fmt::format("OpenTelemetry TLS cannot use the client certificate {} with the key {}", config.tls_cert, config.tls_key));
        }
        if (!config.tls_ca.empty()) {
            auto ctx = static_cast<SSL_CTX *>(client->tls_context());
            // a file holding only revocation lists loads, but trusts nothing
            if (SSL_CTX_load_verify_locations(ctx, config.tls_ca.c_str(), nullptr) != 1 || !has_certificate(SSL_CTX_get_cert_store(ctx))) {
                ERR_clear_error();
                throw std::runtime_error(fmt::format("OpenTelemetry TLS cannot load CA certificates from {}", config.tls_ca));
            }
            client->enable_system_ca(false);
        }
        // httplib verifies the collector once the handshake is done, by which time the client has sent it its
        // certificate. Verifying during the handshake ends it first. httplib still verifies afterwards too, except the
        // name of a host given with a trailing dot (below).
        auto ctx = static_cast<SSL_CTX *>(client->tls_context());
        auto param = SSL_CTX_get0_param(ctx);
        auto name = without_trailing_dot(config.endpoint);
        if (X509_VERIFY_PARAM_set1_ip_asc(param, name.c_str()) != 1) {
            ERR_clear_error();
            X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
            if (X509_VERIFY_PARAM_set1_host(param, name.c_str(), 0) != 1) {
                ERR_clear_error();
                throw std::runtime_error(fmt::format("OpenTelemetry TLS cannot verify a certificate for {}", config.endpoint));
            }
        }
        // A trailing dot makes the name fully qualified, so the lookup keeps it, as does the Host header. Certificates
        // name hosts without it, and the TLS server name must not carry it (RFC 6066): Go's TLS servers, as the
        // OpenTelemetry Collector's, refuse a handshake whose server name does. httplib sends the host as given as the
        // server name, and checks the certificate against it after the handshake. So the server name drops the dot
        // here, and that check is left to the one above, which checks the name without it.
        if (name != config.endpoint) {
            SSL_CTX_set_info_callback(ctx, drop_server_name_dot);
            client->enable_server_hostname_verification(false);
        }
        SSL_CTX_set_app_data(ctx, &verify_error);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, record_verify_error);
        return client;
    }

    // host without one trailing dot
    static std::string without_trailing_dot(const std::string &host)
    {
        return host.size() > 1 && host.back() == '.' ? host.substr(0, host.size() - 1) : host;
    }

    // At the start of a handshake, before the client sends its hello, drops a trailing dot from the server name it sends
    static void drop_server_name_dot(const SSL *ssl, int where, int)
    {
        if (!(where & SSL_CB_HANDSHAKE_START)) {
            return;
        }
        auto sent = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
        if (!sent) {
            return;
        }
        auto name = without_trailing_dot(sent);
        if (name != sent) {
            SSL_set_tlsext_host_name(const_cast<SSL *>(ssl), name.c_str());
        }
    }

    // OpenSSL ends the handshake on the first error, so this keeps the error that refused the certificate
    static int record_verify_error(int ok, X509_STORE_CTX *store)
    {
        if (!ok) {
            auto ssl = static_cast<SSL *>(X509_STORE_CTX_get_ex_data(store, SSL_get_ex_data_X509_STORE_CTX_idx()));
            auto verify_error = static_cast<std::atomic<long> *>(SSL_CTX_get_app_data(SSL_get_SSL_CTX(ssl)));
            *verify_error = X509_STORE_CTX_get_error(store);
        }
        return ok;
    }

    // Logs the first push that fails, and the first that succeeds after it, so a collector that is down or refuses the
    // exporter, such as one whose certificate it cannot verify, shows in the log without a line for every push.
    void report(const httplib::Result &result)
    {
        if (_stopping) {
            // the destructor ends the push in progress
            return;
        }
        std::string failure;
        auto verify_error = _verify_error.exchange(X509_V_OK);
        if (!result && verify_error != X509_V_OK) {
            // the verify callback ends the handshake on any certificate it refuses, which httplib reports as a failed
            // connection. Only on Windows, with no CA file, can httplib's own check after the handshake still refuse
            // one: that comes below as a failed verification, without a reason, as its code is a Windows one.
            failure = fmt::format("{}: {}", httplib::to_string(httplib::Error::SSLServerVerification), X509_verify_cert_error_string(verify_error));
        } else if (!result) {
            failure = httplib::to_string(result.error());
            if (result.error() == httplib::Error::SSLConnection) {
                auto code = static_cast<unsigned long>(result.ssl_backend_error());
                if (auto reason = ERR_reason_error_string(code)) {
                    failure += fmt::format(": {}", reason);
                }
                // the collector answered the handshake with something other than TLS, or did not answer it
                if (code == 0 || (ERR_GET_LIB(code) == ERR_LIB_SSL && ERR_GET_REASON(code) == SSL_R_WRONG_VERSION_NUMBER)) {
                    failure += " (does the collector serve TLS on this port?)";
                }
            }
        } else if (result->status < 200 || result->status > 299) {
            failure = fmt::format("status {}", result->status);
        }
        if (_logger && !failure.empty() && !_failing) {
            _logger->warn("OpenTelemetry push to {} failed: {}. Later pushes that fail are not logged until one succeeds", _target, failure);
        } else if (_logger && failure.empty() && _failing) {
            _logger->info("OpenTelemetry push to {} succeeded again", _target);
        }
        _failing = !failure.empty();
        // a failed push leaves OpenSSL errors on this thread's queue, which later reads of it would take for their own
        ERR_clear_error();
    }

    static bool has_certificate(X509_STORE *store)
    {
        auto certs = X509_STORE_get1_all_certs(store);
        auto count = certs ? sk_X509_num(certs) : 0;
        sk_X509_pop_free(certs, X509_free);
        return count > 0;
    }

public:
    OpenTelemetry(const OtelConfig &config, std::shared_ptr<spdlog::logger> logger = nullptr)
        : _client(make_client(config, _verify_error))
        , _logger(std::move(logger))
        , _target(fmt::format("{}:{}", config.endpoint, config.port_number))
    {
        // The destructor waits for a push it cannot stop. Stopping the client does not end a push that is connecting,
        // and with TLS the handshake is part of that: each wait in it gives up after the connection timeout, which
        // outlasts two lost SYNs or a lost handshake packet. Nor does it end the TLS close after the answer, which
        // waits for the collector's close_notify up to the read timeout. Stopping ends a write or a wait for the answer
        // at once. 10 seconds covers a packet lost twice, and is how long OpenTelemetry SDKs wait for a whole export by
        // default, so collectors answer within it. A push stays well within the minute a closed window waits to be
        // pushed. The DNS lookup has no timeout, and each of these bounds one wait, so a collector that sends a little at
        // a time holds a push longer. httplib's defaults are 300 seconds to connect and to read.
        _client->set_connection_timeout(5);
        _client->set_write_timeout(10);
        _client->set_read_timeout(10);
        _resource = _request.add_resource_metrics();
        static timer timer_thread{std::chrono::seconds(config.interval_sec)};
        auto path = config.path;
        _timer_handle = timer_thread.set_interval(std::chrono::seconds(config.interval_sec), _tick_guard.wrap([path, this] {
            _resource->clear_scope_metrics();
            std::function<bool(metrics::v1::ResourceMetrics &resource)> callback;
            {
                std::lock_guard lock(_callback_mutex);
                callback = _callback;
            }
            if (callback && callback(*_resource) && !_stopping) {
                if (auto body_size = _request.ByteSizeLong(); body_size > sizeof(_request)) {
                    auto body = std::make_unique<char[]>(body_size);
                    _request.SerializeToArray(body.get(), body_size);
                    report(_client->Post(path, body.get(), body_size, BIN_CONTENT_TYPE));
                }
            }
        }));
    }

    ~OpenTelemetry()
    {
        _timer_handle->cancel();
        _stopping = true;
        // A push waits up to 10 seconds for the collector to answer. Stopping the client ends the push in progress,
        // but not one that a tick past the _stopping check starts after it, so stop it until the tick is done. A push
        // that is connecting, or closing its TLS connection, holds the client until that is done or times out (see the
        // constructor), so this waits for it.
        _client->stop();
        while (!_tick_guard.try_cancel_for(std::chrono::milliseconds(50))) {
            _client->stop();
        }
        _resource->clear_resource();
        _resource = nullptr;
    }

    void OnInterval(std::function<bool(metrics::v1::ResourceMetrics &resource)> callback)
    {
        std::lock_guard lock(_callback_mutex);
        _callback = std::move(callback);
    }
};
}