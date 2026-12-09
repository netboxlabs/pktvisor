/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#pragma once

#include "CallbackGuard.h"
#include "HttpServer.h"
#include <atomic>
#include <functional>
#include <mutex>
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
    std::string tls_cert;
    std::string tls_key;
};

class OpenTelemetry
{
    std::unique_ptr<httplib::Client> _client;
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

public:
    OpenTelemetry(const OtelConfig &config)
    {
        if (!config.tls_cert.empty() && !config.tls_key.empty()) {
            _client = std::make_unique<httplib::Client>(config.endpoint, config.port_number, config.tls_cert, config.tls_key);
        } else {
            _client = std::make_unique<httplib::Client>(config.endpoint, config.port_number);
        }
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
        // A push waits up to 300 seconds for the collector to answer. Stopping the client ends the push in progress,
        // but not one that a tick past the _stopping check starts after it, so stop it until the tick is done. A push
        // that is still connecting holds the client until its connection is made or times out, so this waits for it.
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