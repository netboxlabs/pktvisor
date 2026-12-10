#include "OtelTlsSettings.h"
#include "capture_sink.h"

#include <catch2/catch_test_macros.hpp>

using namespace visor;
using visor::test::CaptureSink;

TEST_CASE("pktvisord reads an OTEL TLS file from its config file, and one with no value as empty", "[opentelemetry][tls]")
{
    auto config = YAML::Load(R"(
otel_tls_ca: /etc/pktvisor/ca.pem
otel_tls_cert:
otel_tls_key: ""
)");
    CHECK(otel_tls_file(std::nullopt, config, "otel_tls_ca") == "/etc/pktvisor/ca.pem");
    // a key with no value, such as a template's unset variable, is null: it reads as an empty name, not the file "null"
    CHECK(otel_tls_file(std::nullopt, config, "otel_tls_cert") == "");
    CHECK(otel_tls_file(std::nullopt, config, "otel_tls_key") == "");
    CHECK(otel_tls_file(std::nullopt, config, "otel_tls_other") == std::nullopt);
    // pktvisord started without a config file
    CHECK(otel_tls_file(std::nullopt, YAML::Node(), "otel_tls_ca") == std::nullopt);
}

TEST_CASE("pktvisord takes an OTEL TLS file from its command line over its config file", "[opentelemetry][tls]")
{
    auto config = YAML::Load("otel_tls_ca: /etc/pktvisor/ca.pem\notel_tls_cert:\n");
    CHECK(otel_tls_file("flag-ca.pem", config, "otel_tls_ca") == "flag-ca.pem");
    CHECK(otel_tls_file("flag-cert.pem", config, "otel_tls_cert") == "flag-cert.pem");
    CHECK(otel_tls_file("flag-key.pem", config, "otel_tls_key") == "flag-key.pem");
    // --otel-tls-ca= gives an empty name, which TLS then refuses, rather than falling back to the config file
    CHECK(otel_tls_file("", config, "otel_tls_ca") == "");
}

TEST_CASE("pktvisord sets up the OTEL exporter's TLS from its settings, and logs what it trusts", "[opentelemetry][tls]")
{
    auto [logger, sink] = CaptureSink::logger();
    OtelConfig config;
    OtelTlsSettings settings;
    settings.enable = true;

    SECTION("with no files, the exporter trusts the system's CAs and presents no certificate")
    {
        CHECK(configure_otel_tls(config, settings, *logger));
        CHECK(sink->count(spdlog::level::info, "Enabling OTEL TLS, trusting the system's CAs") == 1);
        CHECK(config.tls);
        CHECK(config.tls_ca.empty());
        CHECK(config.tls_cert.empty());
        CHECK(config.tls_key.empty());
    }
    SECTION("with a CA, a certificate and its key, the exporter trusts that CA and presents the certificate")
    {
        settings.ca = "ca.pem";
        settings.cert = "cert.pem";
        settings.key = "key.pem";
        CHECK(configure_otel_tls(config, settings, *logger));
        CHECK(sink->count(spdlog::level::info, "Enabling OTEL TLS, trusting ca.pem, with client cert cert.pem and key key.pem") == 1);
        CHECK(config.tls);
        CHECK(config.tls_ca == "ca.pem");
        CHECK(config.tls_cert == "cert.pem");
        CHECK(config.tls_key == "key.pem");
    }
    CHECK(sink->count("") == 1);
}

TEST_CASE("pktvisord refuses OTEL TLS settings that cannot work, and names the setting", "[opentelemetry][tls]")
{
    auto [logger, sink] = CaptureSink::logger();
    OtelConfig config;
    OtelTlsSettings settings;
    settings.enable = true;
    std::string error;

    // an empty name, such as a template's unset variable, would otherwise mean the system's CAs or no client certificate
    SECTION("an empty CA file")
    {
        settings.ca = "";
        error = "--otel-tls-ca (otel_tls_ca) is empty: give a file, or leave it out";
    }
    SECTION("an empty certificate file")
    {
        settings.cert = "";
        settings.key = "key.pem";
        error = "--otel-tls-cert (otel_tls_cert) is empty: give a file, or leave it out";
    }
    SECTION("an empty key file")
    {
        settings.cert = "cert.pem";
        settings.key = "";
        error = "--otel-tls-key (otel_tls_key) is empty: give a file, or leave it out";
    }
    SECTION("a certificate without its key")
    {
        settings.cert = "cert.pem";
        error = "--otel-tls-cert and --otel-tls-key (otel_tls_cert and otel_tls_key) go together: give both or neither";
    }
    SECTION("a key without its certificate")
    {
        settings.key = "key.pem";
        error = "--otel-tls-cert and --otel-tls-key (otel_tls_cert and otel_tls_key) go together: give both or neither";
    }
    CHECK_FALSE(configure_otel_tls(config, settings, *logger));
    CHECK(sink->count(spdlog::level::err, error) == 1);
    CHECK(sink->count("") == 1);
    CHECK_FALSE(config.tls);
}

TEST_CASE("pktvisord warns that OTEL TLS files do nothing without --otel-tls", "[opentelemetry][tls]")
{
    auto [logger, sink] = CaptureSink::logger();
    OtelConfig config;
    OtelTlsSettings settings;
    size_t warnings = 1;

    SECTION("given a CA")
    {
        settings.ca = "ca.pem";
    }
    SECTION("given a certificate and its key")
    {
        settings.cert = "cert.pem";
        settings.key = "key.pem";
    }
    SECTION("given an empty file, which TLS would refuse")
    {
        settings.key = "";
    }
    SECTION("given none, it says nothing")
    {
        warnings = 0;
    }
    CHECK(configure_otel_tls(config, settings, *logger));
    CHECK(sink->count(spdlog::level::warn, "--otel-tls-ca, --otel-tls-cert and --otel-tls-key (otel_tls_ca, otel_tls_cert and otel_tls_key) do nothing without --otel-tls (otel_tls): pushing without TLS") == warnings);
    CHECK(sink->count("") == warnings);
    CHECK_FALSE(config.tls);
    CHECK(config.tls_ca.empty());
    CHECK(config.tls_cert.empty());
    CHECK(config.tls_key.empty());
}
