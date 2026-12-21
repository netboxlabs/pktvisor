/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#include "CoreServer.h"
#include "HandlerManager.h"
#include "InputStream.h"
#include "Metrics.h"
#include "Policies.h"
#include "PrometheusSerializer.h"
#include "Taps.h"
#include "visor_config.h"
#include <charconv>
#include <chrono>
#include <limits>
#include <optional>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/spdlog.h>
#include <spdlog/stopwatch.h>
#include <vector>

namespace visor {

visor::CoreServer::CoreServer(CoreRegistry *r, std::shared_ptr<spdlog::logger> logger, const HttpConfig &http_config, const OtelConfig &otel_config, const PrometheusConfig &prom_config)
    : _svr(http_config)
    , _registry(r)
    , _logger(logger)
    , _start_time(std::chrono::system_clock::now())
{

    _logger = spdlog::get("visor");
    if (!_logger) {
        _logger = spdlog::stderr_color_mt("visor");
    }

    _registry->start(&_svr);

    if (otel_config.enable) {
        _otel = std::make_unique<OpenTelemetry>(otel_config, _logger);
    }

    _setup_routes(prom_config);

    if (!prom_config.instance_label.empty()) {
        Metric::add_static_label("instance", prom_config.instance_label);
    }
}

void CoreServer::start(const std::string &host, int port)
{
    if (!_svr.bind_to_port(host.c_str(), port)) {
        throw std::runtime_error("unable to bind to " + host + ":" + std::to_string(port));
    }
    _logger->info("web server listening on {}:{}", host, port);
    if (!_svr.listen_after_bind()) {
        throw std::runtime_error("error during listen");
    }
}

void CoreServer::stop()
{
    _svr.stop();
    _registry->stop();
}

CoreServer::~CoreServer()
{
    stop();
}

namespace {

// Routes take a name or a period as a path param, not as a regex group: libstdc++'s std::regex_match recurses on every
// character of the path, which overflows a musl thread's stack on a path a few hundred characters long. A path param
// matches any one segment, even an empty one, and the route also matches the path with a trailing slash, so a request
// whose params are not what the route takes answers 404, as a request no route matches does.
bool routed(const httplib::Request &req, httplib::Response &res, bool params_valid)
{
    if (params_valid && req.path.back() != '/') {
        return true;
    }
    res.status = 404;
    return false;
}

}

void CoreServer::_setup_routes(const PrometheusConfig &prom_config)
{

    _logger->info("Initialize server control plane");

    // Stop the server
    _svr.Delete(
        "/api/v1/server", [&]([[maybe_unused]] const httplib::Request &req, [[maybe_unused]] httplib::Response &res) {
            stop();
        });

    // General metrics retriever
    _svr.Get("/api/v1/metrics/app", [&]([[maybe_unused]] const httplib::Request &req, httplib::Response &res) {
        json j;
        try {
            j["app"]["version"] = VISOR_VERSION_NUM;
            j["app"]["up_time_min"] = float(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now() - _start_time).count()) / 60;
            res.set_content(j.dump(), "text/json");
        } catch (const std::exception &e) {
            res.status = 500;
            j["error"] = e.what();
            res.set_content(j.dump(), "text/json");
        }
    });
    // rates, DEPRECATED
    _svr.Get("/api/v1/metrics/rates", [&]([[maybe_unused]] const httplib::Request &req, httplib::Response &res) {
        json j;
        try {
            // just backwards compatibility
            j["packets"]["in"] = 0;
            j["packets"]["out"] = 0;
            j["warning"] = "deprecated: use 'live' data from /api/v1/metrics/bucket/0 instead";
            res.set_content(j.dump(), "text/json");
        } catch (const std::exception &e) {
            res.status = 500;
            j["error"] = e.what();
            res.set_content(j.dump(), "text/json");
        }
    });
    // 3.0.x compatible: reference "default" policy
    _svr.Get("/api/v1/metrics/bucket/:period", [&](const httplib::Request &req, httplib::Response &res) {
        const auto &period = req.path_params.at("period");
        if (routed(req, res, is_digits(period))) {
            api::get_default_bucket(*_registry->policy_manager(), period, res);
        }
    });
    // 3.0.x compatible: reference "default" policy
    _svr.Get("/api/v1/metrics/window/:period", [&](const httplib::Request &req, httplib::Response &res) {
        const auto &period = req.path_params.at("period");
        if (routed(req, res, is_digits(period))) {
            api::get_default_window(*_registry->policy_manager(), period, res);
        }
    });
    // "default" policy prometheus
    if (!prom_config.default_path.empty()) {
        _logger->info("enabling prometheus metrics for \"default\" policy on: {}", prom_config.default_path);
        _svr.Get(prom_config.default_path.c_str(), [&]([[maybe_unused]] const httplib::Request &req, httplib::Response &res) {
            api::get_default_prometheus(*_registry->policy_manager(), res);
        });
    }
    // Taps
    _svr.Get(R"(/api/v1/taps)", [&]([[maybe_unused]] const httplib::Request &req, httplib::Response &res) {
        json j;
        try {
            auto [tap_modules, hm_lock] = _registry->tap_manager()->module_get_all_locked();
            for (auto &[name, mod] : tap_modules) {
                auto tmod = dynamic_cast<Tap *>(mod.get());
                if (tmod) {
                    tmod->info_json(j[tmod->name()]);
                }
            }
            res.set_content(j.dump(), "text/json");
        } catch (const std::exception &e) {
            res.status = 500;
            j["error"] = e.what();
            res.set_content(j.dump(), "text/json");
        }
    });
    _svr.Get("/api/v1/taps/:name", [&](const httplib::Request &req, httplib::Response &res) {
        const auto &name = req.path_params.at("name");
        if (routed(req, res, AbstractModule::valid_module_id(name))) {
            api::get_tap(*_registry->tap_manager(), name, res);
        }
    });
    _svr.Post(R"(/api/v1/taps)", [&]([[maybe_unused]] const httplib::Request &req, httplib::Response &res) {
        json j = json::object();
        if (!req.has_header("Content-Type")) {
            res.status = 400;
            j["error"] = "must include Content-Type header";
            res.set_content(j.dump(), "text/json");
            return;
        }
        auto content_type = req.get_header_value("Content-Type");
        if (content_type != "application/x-yaml" && content_type != "application/json") {
            res.status = 400;
            j["error"] = "Content-Type not supported";
            res.set_content(j.dump(), "text/json");
            return;
        }
        api::post_taps(*_registry->tap_manager(), req.body, res);
    });
    _svr.Delete("/api/v1/taps/:name", [&](const httplib::Request &req, httplib::Response &res) {
        const auto &name = req.path_params.at("name");
        if (routed(req, res, AbstractModule::valid_module_id(name))) {
            api::delete_tap(*_registry->policy_manager(), name, res);
        }
    });
    // Policies
    _svr.Get(R"(/api/v1/policies)", [&]([[maybe_unused]] const httplib::Request &req, httplib::Response &res) {
        json j = json::object();
        try {
            auto [policy_modules, hm_lock] = _registry->policy_manager()->module_get_all_locked();
            for (auto &[name, mod] : policy_modules) {
                auto tmod = dynamic_cast<Policy *>(mod.get());
                if (tmod) {
                    tmod->info_json(j[tmod->name()]);
                }
            }
            res.set_content(j.dump(), "text/json");
        } catch (const std::exception &e) {
            res.status = 500;
            j["error"] = e.what();
            res.set_content(j.dump(), "text/json");
        }
    });
    _svr.Post(R"(/api/v1/policies)", [&](const httplib::Request &req, httplib::Response &res) {
        json j = json::object();
        if (!req.has_header("Content-Type")) {
            res.status = 400;
            j["error"] = "must include Content-Type header";
            res.set_content(j.dump(), "text/json");
            return;
        }
        auto content_type = req.get_header_value("Content-Type");
        if (content_type != "application/x-yaml" && content_type != "application/json") {
            res.status = 400;
            j["error"] = "Content-Type not supported";
            res.set_content(j.dump(), "text/json");
            return;
        }
        api::post_policies(*_registry->policy_manager(), req.body, res);
    });
    _svr.Get("/api/v1/policies/:name", [&](const httplib::Request &req, httplib::Response &res) {
        const auto &name = req.path_params.at("name");
        if (routed(req, res, AbstractModule::valid_module_id(name))) {
            api::get_policy(*_registry->policy_manager(), name, res);
        }
    });
    _svr.Delete("/api/v1/policies/:name", [&](const httplib::Request &req, httplib::Response &res) {
        const auto &name = req.path_params.at("name");
        if (routed(req, res, AbstractModule::valid_module_id(name))) {
            api::delete_policy(*_registry->policy_manager(), name, res);
        }
    });
    _svr.Get("/api/v1/policies/:name/metrics/:kind/:period", [&](const httplib::Request &req, httplib::Response &res) {
        const auto &name = req.path_params.at("name");
        const auto &kind = req.path_params.at("kind");
        const auto &period = req.path_params.at("period");
        if (!routed(req, res, AbstractModule::valid_module_id(name) && (kind == "window" || kind == "bucket") && is_digits(period))) {
            return;
        }
        // special route to get all policy metrics in one call, for scraping performance reasons
        auto all = (name == "__all");
        auto names = all ? _registry->policy_manager()->module_get_keys() : std::vector<std::string>{name};
        api::get_policies_metrics(*_registry->policy_manager(), names, all, period, kind == "window", res);
    });
    _svr.Get("/api/v1/policies/:name/metrics/prometheus", [&](const httplib::Request &req, httplib::Response &res) {
        const auto &name = req.path_params.at("name");
        if (!routed(req, res, AbstractModule::valid_module_id(name))) {
            return;
        }
        // special route to get all policy metrics in one call, for scraping performance reasons
        auto all = (name == "__all");
        auto names = all ? _registry->policy_manager()->module_get_keys() : std::vector<std::string>{name};
        api::get_policies_prometheus(*_registry->policy_manager(), names, all, res);
    });
    if (_otel) {
        _otel->OnInterval([&](metrics::v1::ResourceMetrics &resource) {
            return _registry->policy_manager()->opentelemetry_metrics(resource);
        });
    }
}

namespace api {

namespace {

// The routes match the period as digits. One too large for 64 bits is past every handler's range, as the largest
// 64-bit number is, so it is read as that number and refused like any other period past the range.
uint64_t parse_period(const std::string &period)
{
    uint64_t value{0};
    auto end = period.data() + period.size();
    auto [ptr, ec] = std::from_chars(period.data(), end, value);
    if (ec == std::errc::result_out_of_range) {
        return std::numeric_limits<uint64_t>::max();
    }
    if (ec != std::errc() || ptr != end) {
        throw PeriodException(fmt::format("invalid metrics period '{}'", period), PeriodException::Reason::OutOfRange);
    }
    return value;
}

void period_error(const PeriodException &e, httplib::Response &res)
{
    res.status = 425; // 425 Too Early
    res.set_content(json{{"error", e.what()}}.dump(), "text/json");
}

// A POST the load refused. The load throws an invalid_argument for a body it refuses, as written or as the policy
// starts, and yaml-cpp throws for a body that is not YAML or holds a value of the wrong shape: these routes read no
// YAML but the body. A name in use is a ModuleExistsException, and an address in use as a policy starts, such as a
// port another policy listens on, an AddressInUseException: both are told by their type, since the message holds names
// the body chose, and both are conflicts that last while the other holds the name or the address. Anything else, such
// as a file or interface the host does not have, is not the request's fault.
void load_error(const std::exception &e, httplib::Response &res)
{
    if (dynamic_cast<const YAML::ParserException *>(&e)) {
        res.status = 400;
    } else if (dynamic_cast<const std::invalid_argument *>(&e) || dynamic_cast<const YAML::Exception *>(&e)) {
        res.status = 422;
    } else if (dynamic_cast<const ModuleExistsException *>(&e) || dynamic_cast<const AddressInUseException *>(&e)) {
        res.status = 409;
    } else {
        res.status = 500;
    }
    res.set_content(json{{"error", e.what()}}.dump(), "text/json");
}

}

void get_tap(TapManager &taps, const std::string &name, httplib::Response &res)
{
    json j = json::object();
    try {
        auto [tap, lock] = taps.module_find_locked(name);
        if (!tap) {
            res.status = 404;
            j["error"] = "tap does not exists";
            res.set_content(j.dump(), "text/json");
            return;
        }
        tap->info_json(j[name]);
        res.set_content(j.dump(), "text/json");
    } catch (const std::exception &e) {
        res.status = 500;
        j["error"] = e.what();
        res.set_content(j.dump(), "text/json");
    }
}

void delete_tap(PolicyManager &policies, const std::string &name, httplib::Response &res)
{
    json j = json::object();
    try {
        policies.remove_tap(name);
        res.status = 200;
        res.set_content(j.dump(), "text/json");
    } catch (const ModuleException &) {
        // no tap has that name, maybe since a concurrent request removed it
        res.status = 404;
        j["error"] = "tap does not exists";
        res.set_content(j.dump(), "text/json");
    } catch (const std::exception &e) {
        res.status = 500;
        j["error"] = e.what();
        res.set_content(j.dump(), "text/json");
    }
}

void get_policy(PolicyManager &policies, const std::string &name, httplib::Response &res)
{
    json j = json::object();
    try {
        auto [policy, lock] = policies.module_find_locked(name);
        if (!policy) {
            res.status = 404;
            j["error"] = "policy does not exists";
            res.set_content(j.dump(), "text/json");
            return;
        }
        policy->info_json(j[name]);
        res.set_content(j.dump(), "text/json");
    } catch (const std::exception &e) {
        res.status = 500;
        j["error"] = e.what();
        res.set_content(j.dump(), "text/json");
    }
}

void delete_policy(PolicyManager &policies, const std::string &name, httplib::Response &res)
{
    json j = json::object();
    try {
        policies.remove_policy(name);
        res.status = 200;
        res.set_content(j.dump(), "text/json");
    } catch (const ModuleException &) {
        // no policy has that name, maybe since a concurrent request removed it
        res.status = 404;
        j["error"] = "policy does not exists";
        res.set_content(j.dump(), "text/json");
    } catch (const std::exception &e) {
        res.status = 500;
        j["error"] = e.what();
        res.set_content(j.dump(), "text/json");
    }
}

void get_default_bucket(PolicyManager &policies, const std::string &period, httplib::Response &res)
{
    json j;
    bool bc_period{false};
    try {
        auto [policy, lock] = policies.module_find_locked("default");
        if (!policy) {
            res.status = 404;
            j["error"] = "no \"default\" policy exists";
            res.set_content(j.dump(), "text/json");
            return;
        }
        auto period_value = parse_period(period);
        auto logger = spdlog::get("visor");
        for (auto &mod : policy->modules()) {
            auto hmod = dynamic_cast<StreamHandler *>(mod);
            if (hmod) {
                spdlog::stopwatch sw;
                hmod->window_json(j["1m"], period_value, false);
                // hoist up the first "period" we see for backwards compatibility with 3.0.x
                if (!bc_period && j["1m"][hmod->schema_key()].contains("period")) {
                    j["1m"]["period"] = j["1m"][hmod->schema_key()]["period"];
                    bc_period = true;
                }
                logger->debug("{} bucket window_json elapsed time: {}", hmod->name(), sw);
            }
        }
        res.set_content(j.dump(), "text/json");
    } catch (const PeriodException &e) {
        period_error(e, res);
    } catch (const std::exception &e) {
        res.status = 500;
        j["error"] = e.what();
        res.set_content(j.dump(), "text/json");
    }
}

void get_default_window(PolicyManager &policies, const std::string &period, httplib::Response &res)
{
    json j;
    try {
        auto [policy, lock] = policies.module_find_locked("default");
        if (!policy) {
            res.status = 404;
            j["error"] = "no \"default\" policy exists";
            res.set_content(j.dump(), "text/json");
            return;
        }
        auto period_value = parse_period(period);
        auto logger = spdlog::get("visor");
        for (auto &mod : policy->modules()) {
            auto hmod = dynamic_cast<StreamHandler *>(mod);
            if (hmod) {
                spdlog::stopwatch sw;
                auto key = fmt::format("{}m", period_value);
                hmod->window_json(j[key], period_value, true);
                logger->debug("{} window_json {} elapsed time: {}", hmod->name(), period_value, sw);
            }
        }
        res.set_content(j.dump(), "text/json");
    } catch (const PeriodException &e) {
        period_error(e, res);
    } catch (const std::exception &e) {
        res.status = 500;
        j["error"] = e.what();
        res.set_content(j.dump(), "text/json");
    }
}

void get_default_prometheus(PolicyManager &policies, httplib::Response &res)
{
    try {
        std::stringstream output;
        PrometheusSerializer ser;
        auto [policy, lock] = policies.module_find_locked("default");
        if (!policy) {
            res.status = 404;
            return;
        }
        auto logger = spdlog::get("visor");
        // the legacy shape: the policy's attributes and policy, no handler label
        auto labels = policy->attributes();
        labels["policy"] = "default";
        for (auto &mod : policy->modules()) {
            auto hmod = dynamic_cast<StreamHandler *>(mod);
            if (hmod) {
                spdlog::stopwatch sw;
                hmod->window_prometheus(ser, labels);
                logger->debug("{} window_prometheus elapsed time: {}", hmod->name(), sw);
            }
        }
        output << ser.finalize();
        res.set_content(output.str(), "text/plain");
    } catch (const std::exception &e) {
        res.status = 500;
        res.set_content(e.what(), "text/plain");
    }
}

void get_policies_metrics(PolicyManager &policies, const std::vector<std::string> &names, bool all, const std::string &period, bool merge, httplib::Response &res)
{
    json j = json::object();
    try {
        // a single policy that does not exist answers 404 whatever the period, so its period is parsed once it is found
        std::optional<uint64_t> period_value;
        if (all) {
            period_value = parse_period(period);
        }
        // __all leaves out a policy that does not hold the period, and refuses the period only if no policy it
        // found keeps it: a period one policy keeps but has not reached yet is still a period to ask for. It then
        // names the widest range any policy keeps, since a client can read the range from the message
        bool kept{false};
        std::optional<PeriodException> out_of_range;
        auto logger = spdlog::get("visor");
        for (const auto &name : names) {
            spdlog::stopwatch psw;
            auto [policy, lock] = policies.module_find_locked(name);
            if (!policy) {
                if (all) {
                    // removed since it was listed
                    continue;
                }
                res.status = 404;
                j["error"] = "policy does not exist";
                res.set_content(j.dump(), "text/json");
                return;
            }
            if (!period_value) {
                period_value = parse_period(period);
            }
            try {
                policy->json_metrics(j, *period_value, merge);
                // a policy without stream handlers writes nothing: it holds no period, and refuses none
                if (j.contains(name)) {
                    kept = true;
                }
            } catch (const PeriodException &e) {
                // if period is bad for a single policy in __all mode, skip it. otherwise fail
                if (!all) {
                    throw;
                }
                j.erase(name);
                if (e.reason() != PeriodException::Reason::OutOfRange) {
                    kept = true;
                } else if (!out_of_range || e.last_period() > out_of_range->last_period()) {
                    out_of_range = e;
                }
                continue;
            }
            logger->debug("{} policy json metrics elapsed time: {}", name, psw);
        }
        if (!kept && out_of_range) {
            throw *out_of_range;
        }
        res.set_content(j.dump(), "text/json");
    } catch (const PeriodException &e) {
        period_error(e, res);
    } catch (const std::exception &e) {
        res.status = 500;
        j["error"] = e.what();
        res.set_content(j.dump(), "text/json");
    }
}

void get_policies_prometheus(PolicyManager &policies, const std::vector<std::string> &names, bool all, httplib::Response &res)
{
    std::stringstream output;
    PrometheusSerializer ser;
    try {
        for (const auto &name : names) {
            auto [policy, lock] = policies.module_find_locked(name);
            if (!policy) {
                if (all) {
                    // removed since it was listed
                    continue;
                }
                res.status = 404;
                res.set_content("policy does not exists", "text/plain");
                return;
            }
            policy->prometheus_metrics(ser);
        }
    } catch (const std::exception &e) {
        res.status = 500;
        res.set_content(e.what(), "text/plain");
        return;
    }
    output << ser.finalize();
    res.set_content(output.str(), "text/plain");
}

// both answer with what the load rendered: a concurrent DELETE can free what it returns as soon as it returns
void post_taps(TapManager &taps, const std::string &body, httplib::Response &res)
{
    try {
        json loaded = json::object();
        taps.load_from_str(body, &loaded);
        res.status = 201;
        res.set_content(loaded.dump(), "text/json");
    } catch (const std::exception &e) {
        load_error(e, res);
    }
}

void post_policies(PolicyManager &policies, const std::string &body, httplib::Response &res)
{
    try {
        json loaded = json::object();
        policies.load_from_str(body, &loaded);
        res.status = 201;
        res.set_content(loaded.dump(), "text/json");
    } catch (const std::exception &e) {
        load_error(e, res);
    }
}

}
}
