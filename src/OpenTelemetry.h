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
    // push over TLS, verifying the collector's certificate and that it names endpoint
    bool tls{false};
    // the only CA certificates (PEM) the collector's certificate is verified against; empty: the system's trusted CAs
    std::string tls_ca;
    // a client certificate and its private key (PEM) to present to the collector: both or neither
    std::string tls_cert;
    std::string tls_key;
};

class OpenTelemetry
{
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

    // With TLS, the client verifies the collector's certificate, and that it names config.endpoint, against
    // config.tls_ca or the system's trusted CAs. It throws on a file it cannot use, so a bad setup stops at start.
    static std::unique_ptr<httplib::ClientImpl> make_client(const OtelConfig &config)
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
        return client;
    }

    static bool has_certificate(X509_STORE *store)
    {
        auto certs = X509_STORE_get1_all_certs(store);
        auto count = certs ? sk_X509_num(certs) : 0;
        sk_X509_pop_free(certs, X509_free);
        return count > 0;
    }

public:
    OpenTelemetry(const OtelConfig &config)
        : _client(make_client(config))
    {
        // Stopping the client cannot end a push that is still connecting, and with TLS the handshake is part of
        // connecting, so the destructor waits for it: 5 seconds outlasts two lost SYNs or a lost handshake packet.
        // Stopping does end a write or a read at once, so those can wait longer: through a packet lost twice, and for
        // a collector that answers only once its own export, retried once, is done. That keeps a push well within the
        // minute a closed window waits to be pushed. httplib's defaults are 300 seconds to connect and to read.
        _client->set_connection_timeout(5);
        _client->set_write_timeout(10);
        _client->set_read_timeout(30);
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
                    auto result = _client->Post(path, body.get(), body_size, BIN_CONTENT_TYPE);
                }
            }
        }));
    }

    ~OpenTelemetry()
    {
        _timer_handle->cancel();
        _stopping = true;
        // A push waits up to 30 seconds for the collector to answer. Stopping the client ends the push in progress,
        // but not one that a tick past the _stopping check starts after it, so stop it until the tick is done. A push
        // that is still connecting holds the client until its connection is made or times out after 5 seconds, so this
        // waits for it.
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