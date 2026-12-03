/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#pragma once

#include "AbstractManager.h"
#include "AbstractModule.h"
#include "Configurable.h"
#include "HandlerModulePlugin.h"
#include "InputModulePlugin.h"
#include "OpenTelemetry.h"
#include "PolicyAttributes.h"
#include "Taps.h"
#include <chrono>
#include <ctime>
#include <functional>
#include <map>
#include <optional>
#include <vector>
#include <yaml-cpp/yaml.h>

namespace visor {

class CoreRegistry;
class AbstractMetricsBucket;
class PrometheusSerializer;

// The start of the window each handler merges next, or none until every handler
// has one. A handler's next window is its oldest closed one after last_starts,
// the windows it last merged; empty means none merged yet. Handlers usually
// close their windows on the same input event but can close them on different
// ones, so taking the next window rather than the newest keeps a handler that
// closed one more from being merged with the others' previous window.
std::optional<std::vector<timespec>> next_merged_windows(const std::vector<StreamHandler *> &handlers,
    const std::vector<timespec> &last_starts);

// a policy that pktvisord refuses as written: an invalid_argument, which the admin API answers 422
class PolicyException : public std::invalid_argument
{
public:
    explicit PolicyException(const std::string &msg)
        : std::invalid_argument(msg)
    {
    }
};

class Policy : public AbstractRunnableModule
{
protected:
    typedef std::map<std::unique_ptr<AbstractMetricsBucket>, StreamHandler *> BucketMap;

private:
    static constexpr size_t HANDLERS_SEQUENCE_SIZE = 1;

    std::vector<Tap *> _taps;
    std::vector<InputStream *> _input_streams;
    bool _modules_sequence{false};
    bool _merge_like_handlers{false};
    std::vector<AbstractRunnableModule *> _modules;
    // how many of _modules each input feeds, by the input's name
    std::map<std::string, size_t> _input_modules;
    // What the merged OpenTelemetry export last pushed: each handler's closed
    // window, or when a window that never closes was last pushed.
    std::vector<timespec> _otel_last_merged;
    std::optional<std::chrono::steady_clock::time_point> _otel_last_merged_live;

    BucketMap _get_merged_buckets(bool prometheus = true, uint64_t period = 0, bool merged = false);
    BucketMap _get_merged_buckets(const std::function<std::unique_ptr<AbstractMetricsBucket>(StreamHandler *, AbstractMetricsBucket *)> &merge);
    void _merged_opentelemetry(metrics::v1::ScopeMetrics &scope);

    // set on every series the policy's handlers produce, under the labels pktvisor sets itself
    LabelMap _attributes;

public:
    Policy(const std::string &name)
        : AbstractRunnableModule(name)
    {
    }

    std::string schema_key() const override
    {
        return "policy";
    }

    void set_attributes(LabelMap attrs)
    {
        _attributes = std::move(attrs);
    }

    const LabelMap &attributes() const
    {
        return _attributes;
    }

    // The labels of every series of this policy's handler: the policy's attributes, then
    // `policy` and `handler` on top.
    LabelMap series_labels(const std::string &handler_label) const
    {
        auto labels = _attributes;
        labels["policy"] = name();
        labels["handler"] = handler_label;
        return labels;
    }

    void set_modules_sequence(bool sequence)
    {
        _modules_sequence = sequence;
    }

    void add_tap(Tap *tap)
    {
        _taps.push_back(tap);
    }

    void remove_tap(const Tap *tap)
    {
        _taps.erase(std::remove(_taps.begin(), _taps.end(), tap), _taps.end());
    }

    const std::vector<Tap *> &taps() const
    {
        return _taps;
    }

    void add_input_stream(InputStream *input_stream)
    {
        _input_streams.push_back(input_stream);
    }

    const std::vector<InputStream *> &input_stream() const
    {
        return _input_streams;
    }

    // m is a handler on the input named input_name: one that reads its events, or, in a sequence, one that follows
    // the handler that does
    void add_module(AbstractRunnableModule *m, const std::string &input_name)
    {
        _modules.push_back(m);
        ++_input_modules[input_name];
    }

    const std::vector<AbstractRunnableModule *> &modules()
    {
        return _modules;
    }

    // The policy's handlers on the input named input_name: all of them there, or, in a sequence, the first, which
    // passes the input's events on to the rest. A policy with several taps has handlers of its own on each tap's
    // input, so an input counts only its own, the same number when the policy is attached to it and when it is
    // detached, whatever order the policy reached its inputs in.
    size_t get_handlers_list_size(const std::string &input_name) const
    {
        auto found = _input_modules.find(input_name);
        if (found == _input_modules.end()) {
            return 0;
        }
        return _modules_sequence ? HANDLERS_SEQUENCE_SIZE : found->second;
    }

    // life cycle
    void start() override;
    void stop() override;

    void info_json(json &j) const override;

    void json_metrics(json &j, uint64_t period, bool merge);
    void prometheus_metrics(std::stringstream &out);
    void prometheus_metrics(PrometheusSerializer &ser);
    void opentelemetry_metrics(metrics::v1::ScopeMetrics &scope);
};

class PolicyManager : public AbstractManager<Policy>
{
    mutable std::mutex _load_mutex;
    CoreRegistry *_registry;

    std::string _get_policy_name(YAML::const_iterator it);
    // once leaving_policy is off input: removes the input's resources policy if it is the only one left, then
    // the input if none is. the caller holds _map_mutex, which keeps any other removal from freeing the input
    void _remove_input_if_unused(const std::string &input_name, InputStream *input, const std::string &leaving_policy);

public:
    PolicyManager(CoreRegistry *registry)
        : _registry(registry)
    {
    }

    virtual ~PolicyManager()
    {
    }

    // info, if given, gets the info_json of each policy loaded, rendered during the load: once it ends, a removal can
    // free the policies returned
    std::vector<Policy *> load_from_str(const std::string &str, json *info = nullptr);
    std::vector<Policy *> load(const YAML::Node &tap_yaml, bool single = false, json *info = nullptr);
    std::pair<std::unique_ptr<Policy>, std::string> create_resources_policy(InputStream *input, const Config &window_config);
    // removes the policy, and its inputs if no other policy uses them, after any policy load in progress. Throws
    // ModuleException, having changed nothing, when no policy has that name; a policy already missing is reported
    // without waiting for a load. Any later failure, such as removing its handlers or inputs, throws another type
    void remove_policy(const std::string &name);
    // detaches the tap from every policy and removes it, after any policy load in progress. Throws
    // ModuleException, having changed nothing, when no tap has that name; a tap already missing is reported without
    // waiting for a load
    void remove_tap(const std::string &name);
    // Adds one scope per policy with a window to push, and returns whether any
    // policy had one, so the exporter sends nothing when none has.
    bool opentelemetry_metrics(metrics::v1::ResourceMetrics &resource);
};

}