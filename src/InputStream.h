/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#pragma once

#include "AbstractModule.h"
#include "InputEventProxy.h"
#include "StreamHandler.h"
#include "WriterFirstSharedMutex.h"
#include <fmt/ranges.h>

namespace visor {

// The address an input listens on, such as a UDP or TCP port or a unix socket, is already in use: by another policy
// of this pktvisord or by another process. The conflict lasts while the other listener holds the address, so the
// admin API answers 409 for it, not 500.
class AddressInUseException : public std::runtime_error
{
public:
    explicit AddressInUseException(const std::string &msg)
        : std::runtime_error(msg)
    {
    }
};

class InputStream : public AbstractRunnableModule
{

    std::vector<const Policy *> _policies;

protected:
    typedef std::vector<std::string> ConfigsDefType;
    static constexpr uint8_t HEARTBEAT_INTERVAL = 30; // in seconds
    // held shared while an event is delivered to _event_proxies, and through them to handlers: see
    // wait_for_events_in_progress. Writer-first, so a busy input cannot keep a policy change out; a thread that
    // holds it shared must not take it again, such as from inside a delivery.
    mutable WriterFirstSharedMutex _input_mutex;
    std::vector<std::unique_ptr<InputEventProxy>> _event_proxies;

    void validate_configs(const ConfigsDefType &config_defs)
    {
        auto all_configs = get_all_keys();
        for (const auto &config : all_configs) {
            if (std::any_of(config_defs.begin(), config_defs.end(), [config](const auto &def) { return config == def; })) {
                continue;
            }
            throw ConfigException(fmt::format("{} is an invalid/unsupported config or filter. The valid configs/filters are: {}", config, fmt::join(config_defs, ", ")));
        }
    }

public:
    InputStream(const std::string &name)
        : AbstractRunnableModule(name)
    {
    }

    virtual ~InputStream(){};

    void add_policy(const Policy *policy)
    {
        std::unique_lock lock(_input_mutex);
        _policies.push_back(policy);
        for (auto const &proxy : _event_proxies) {
            proxy->policy_cb(policy, Action::AddPolicy);
        }
    }

    // a no-op for a policy that is not attached, so detaching twice, as a failed load's rollback may after
    // stop(), never signals a removal for a policy the input no longer counts
    void remove_policy(const Policy *policy)
    {
        std::unique_lock lock(_input_mutex);
        auto removed = std::remove(_policies.begin(), _policies.end(), policy);
        if (removed == _policies.end()) {
            return;
        }
        _policies.erase(removed, _policies.end());
        for (auto const &proxy : _event_proxies) {
            proxy->policy_cb(policy, Action::RemovePolicy);
        }
    }

    // Returns once every event that was being delivered when it was called has been delivered. A handler that
    // disconnected before the call is not called after it returns, and can be freed: a disconnect alone does not wait
    // for a callback in progress. Every input delivers each event holding _input_mutex shared, so this takes it once
    // exclusively.
    void wait_for_events_in_progress() const
    {
        std::unique_lock lock(_input_mutex);
    }

    size_t policies_count() const
    {
        std::shared_lock lock(_input_mutex);
        return _policies.size();
    }

    size_t consumer_count() const
    {
        std::shared_lock lock(_input_mutex);
        size_t count = 0;
        // one proxy per filter, each with its own consumers
        for (auto const &proxy : _event_proxies) {
            count += proxy->consumer_count();
        }
        return count;
    }

    bool has_event_proxy(const Configurable &filter) const
    {
        std::shared_lock lock(_input_mutex);
        auto hash = filter.config_hash();
        return std::any_of(_event_proxies.begin(), _event_proxies.end(), [&hash](const auto &proxy) { return proxy->hash() == hash; });
    }

    InputEventProxy *add_event_proxy(const Configurable &filter)
    {
        std::unique_lock lock(_input_mutex);
        auto hash = filter.config_hash();
        for (auto const &proxy : _event_proxies) {
            if (proxy->hash() == hash) {
                return proxy.get();
            }
        }
        try {
            _event_proxies.push_back(create_event_proxy(filter));
        } catch (ConfigException &e) {
            throw ConfigException(fmt::format("unable to create event proxy due to invalid input filter config: {}", e.what()));
        }
        return _event_proxies.back().get();
    }

    // for a policy load that failed: the proxy it added for a filter new to this input, which only that load's
    // handlers, gone by now, were given
    void remove_event_proxy(const InputEventProxy *proxy)
    {
        std::unique_lock lock(_input_mutex);
        _event_proxies.erase(std::remove_if(_event_proxies.begin(), _event_proxies.end(), [proxy](const auto &p) { return p.get() == proxy; }), _event_proxies.end());
    }

    virtual std::unique_ptr<InputEventProxy> create_event_proxy(const Configurable &filter) = 0;

    void common_info_json(json &j) const
    {
        AbstractModule::common_info_json(j);
        j["input"]["running"] = running();
        j["input"]["consumers"] = consumer_count();
    }
};

}
