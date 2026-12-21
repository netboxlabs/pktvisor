/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#pragma once

#include "OpenTelemetry.h"
#include <fmt/format.h>
#include <optional>
#include <spdlog/spdlog.h>
#include <string>
#include <utility>
#include <yaml-cpp/yaml.h>

namespace visor {

// pktvisord's --otel-tls settings, from its command line or its config file
struct OtelTlsSettings {
    bool enable{false};
    // the files given; nullopt for one not given
    std::optional<std::string> ca;
    std::optional<std::string> cert;
    std::optional<std::string> key;
};

// A file setting: flag, from pktvisord's command line, when given, even empty; else key in its config file, nullopt
// when absent. A key with no value, such as a template's unset variable, is null, and reads as an empty name rather than
// the file "null".
inline std::optional<std::string> otel_tls_file(const std::optional<std::string> &flag, const YAML::Node &config, const char *key)
{
    if (flag) {
        return flag;
    }
    auto setting = config[key];
    if (!setting) {
        return std::nullopt;
    }
    return setting.IsNull() ? std::string() : setting.as<std::string>();
}

// Sets config's TLS fields from settings and logs what the exporter then trusts and presents, or warns that the files
// given do nothing without TLS. For an empty file, and for a certificate without its key or a key without its
// certificate, it logs an error naming the setting, leaves config as it was, and returns false.
[[nodiscard]] inline bool configure_otel_tls(OtelConfig &config, const OtelTlsSettings &settings, spdlog::logger &logger)
{
    if (!settings.enable) {
        if (settings.ca || settings.cert || settings.key) {
            logger.warn("--otel-tls-ca, --otel-tls-cert and --otel-tls-key (otel_tls_ca, otel_tls_cert and otel_tls_key) do nothing without --otel-tls (otel_tls): pushing without TLS");
        }
        return true;
    }
    // an empty name, such as a template's unset variable, would otherwise mean the system's CAs or no client certificate
    for (const auto &[setting, file] : {std::pair{"--otel-tls-ca (otel_tls_ca)", &settings.ca},
             std::pair{"--otel-tls-cert (otel_tls_cert)", &settings.cert},
             std::pair{"--otel-tls-key (otel_tls_key)", &settings.key}}) {
        if (file->has_value() && file->value().empty()) {
            logger.error("{} is empty: give a file, or leave it out", setting);
            return false;
        }
    }
    if (settings.cert.has_value() != settings.key.has_value()) {
        logger.error("--otel-tls-cert and --otel-tls-key (otel_tls_cert and otel_tls_key) go together: give both or neither");
        return false;
    }
    config.tls = true;
    config.tls_ca = settings.ca.value_or("");
    config.tls_cert = settings.cert.value_or("");
    config.tls_key = settings.key.value_or("");
    logger.info("Enabling OTEL TLS, trusting {}{}", config.tls_ca.empty() ? "the system's CAs" : config.tls_ca,
        config.tls_cert.empty() ? "" : fmt::format(", with client cert {} and key {}", config.tls_cert, config.tls_key));
    return true;
}

}
