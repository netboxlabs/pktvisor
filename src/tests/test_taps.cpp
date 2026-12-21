#include "BuiltinPlugins.h"
#include "CoreRegistry.h"
#include "Taps.h"

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers.hpp>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/spdlog.h>
#include <yaml-cpp/yaml.h>

using namespace visor;

auto tap_config = R"(
version: "1.0"

visor:
  config:
    verbose: true
  taps:
    wired:
      input_type: pcap
      config:
        iface: en7
        number: 123
        boolean: true
      tags:
        number: 123
        boolean: true
        string: "value"
    wireless:
      input_type: pcap
      config:
        iface: en0
      tags:
        string: "value"
)";

auto tap_config_bad = R"(
visor:
  config:
    verbose: true
  taps:
    wired:
      input_type: nonexistent
      config:
        iface: en7
)";

auto tap_config_bad_version = R"(
version: "2.0"

visor:
  taps:
    wired:
      input_type: nonexistent
      config:
        iface: en7
)";

auto tap_config_bad_no_tap = R"(
version: "1.0"

visor:
  policies:
    default:
      input_type: nonexistent
)";

TEST_CASE("Taps", "[taps]")
{

    SECTION("Good Config")
    {
        CoreRegistry registry;
        visor::load_builtin_plugins(registry);
        registry.start(nullptr);
        YAML::Node config_file = YAML::Load(tap_config);

        CHECK(config_file["visor"]["taps"]);
        CHECK(config_file["visor"]["taps"].IsMap());
        CHECK_NOTHROW(registry.tap_manager()->load(config_file["visor"]["taps"], true));

        auto [tap, lock] = registry.tap_manager()->module_get_locked("wired");
        CHECK(tap->name() == "wired");
        CHECK(tap->config_get<std::string>("iface") == "en7");
        CHECK(tap->config_get<uint64_t>("number") == 123);
        CHECK(tap->config_get<bool>("boolean") == true);
    }

    SECTION("Good config, test remove tap and add again")
    {
        CoreRegistry registry;
        visor::load_builtin_plugins(registry);
        registry.start(nullptr);
        YAML::Node config_file = YAML::Load(tap_config);

        CHECK(config_file["visor"]["taps"]);
        CHECK(config_file["visor"]["taps"].IsMap());
        CHECK_NOTHROW(registry.tap_manager()->load(config_file["visor"]["taps"], true));

        auto [tap, lock] = registry.tap_manager()->module_get_locked("wired");
        CHECK(tap->name() == "wired");
        CHECK(tap->config_get<std::string>("iface") == "en7");
        CHECK(tap->config_get<uint64_t>("number") == 123);
        CHECK(tap->config_get<bool>("boolean") == true);
        lock.unlock();

        REQUIRE_NOTHROW(registry.tap_manager()->module_remove("wired"));
        REQUIRE_NOTHROW(registry.tap_manager()->module_remove("wireless"));

        CHECK_NOTHROW(registry.tap_manager()->load(config_file["visor"]["taps"], true));
        auto [new_tap, new_lock] = registry.tap_manager()->module_get_locked("wired");
        CHECK(new_tap->name() == "wired");
        CHECK(new_tap->config_get<std::string>("iface") == "en7");
        CHECK(new_tap->config_get<uint64_t>("number") == 123);
        CHECK(new_tap->config_get<bool>("boolean") == true);
    }

    SECTION("Duplicate")
    {
        CoreRegistry registry;
        visor::load_builtin_plugins(registry);
        registry.start(nullptr);
        YAML::Node config_file = YAML::Load(tap_config);

        CHECK_NOTHROW(registry.tap_manager()->load(config_file["visor"]["taps"], true));
        CHECK_THROWS(registry.tap_manager()->load(config_file["visor"]["taps"], true));
    }

    SECTION("Bad Config")
    {
        CoreRegistry registry;
        visor::load_builtin_plugins(registry);
        registry.start(nullptr);
        YAML::Node config_file = YAML::Load(tap_config_bad);

        CHECK(config_file["visor"]["taps"]);
        CHECK(config_file["visor"]["taps"].IsMap());
        CHECK_THROWS(registry.tap_manager()->load(config_file["visor"]["taps"], true));
    }

    SECTION("Bad Config: empty data")
    {
        CoreRegistry registry;
        visor::load_builtin_plugins(registry);
        registry.start(nullptr);
        REQUIRE_THROWS_WITH(registry.tap_manager()->load_from_str(""), "empty data");
    }

    SECTION("Bad Config: invalid schema")
    {
        CoreRegistry registry;
        visor::load_builtin_plugins(registry);
        registry.start(nullptr);
        REQUIRE_THROWS_WITH(registry.tap_manager()->load_from_str("invalid: schema"), "invalid schema");
    }

    SECTION("Bad Config: invalid version")
    {
        CoreRegistry registry;
        visor::load_builtin_plugins(registry);
        registry.start(nullptr);
        REQUIRE_THROWS_WITH(registry.tap_manager()->load_from_str(tap_config_bad_version), "unsupported version");
    }

    SECTION("Bad Config: no taps")
    {
        CoreRegistry registry;
        visor::load_builtin_plugins(registry);
        registry.start(nullptr);
        REQUIRE_THROWS_WITH(registry.tap_manager()->load_from_str(tap_config_bad_no_tap), "no taps found in schema");
    }

    SECTION("Json validation")
    {
        CoreRegistry registry;
        visor::load_builtin_plugins(registry);
        registry.start(nullptr);
        YAML::Node config_file = YAML::Load(tap_config);

        CHECK(config_file["visor"]["taps"]);
        CHECK(config_file["visor"]["taps"].IsMap());
        CHECK_NOTHROW(registry.tap_manager()->load(config_file["visor"]["taps"], true));
        auto [tap, lock] = registry.tap_manager()->module_get_locked("wired");
        CHECK(tap->name() == "wired");

        json j;
        tap->info_json(j);

        CHECK(j["input_type"] == "pcap");
        CHECK(j["config"]["boolean"] == true);
        CHECK(j["config"]["number"] == 123);
        CHECK(j["config"]["iface"] == "en7");
        CHECK(j["tags"]["boolean"] == true);
        CHECK(j["tags"]["number"] == 123);
        CHECK(j["tags"]["string"] == "value");
    }
}

// The checks below take inputs of a million characters: libstdc++'s std::regex_match recurses on every character,
// which overflows even glibc's 8 MiB stack at that length.
TEST_CASE("Module names are checked against MODULE_ID_REGEX at any length", "[taps]")
{
    for (const std::string valid : {"a", "_", "Z", "a-b_9", "_9-"}) {
        CAPTURE(valid);
        CHECK(AbstractModule::valid_module_id(valid));
    }
    for (const std::string invalid : {"", "1a", "-a", "a b", "a.b", "a/b", "caf\xc3\xa9"}) {
        CAPTURE(invalid);
        CHECK_FALSE(AbstractModule::valid_module_id(invalid));
    }
    const std::string longest(1000000, 'n');
    CHECK(AbstractModule::valid_module_id(longest));
    CHECK_FALSE(AbstractModule::valid_module_id(longest + "."));
}

TEST_CASE("Config values of digits are read as numbers at any length", "[taps]")
{
    for (const std::string digits : {"0", "42", "18446744073709551615"}) {
        CAPTURE(digits);
        CHECK(is_digits(digits));
    }
    for (const std::string other : {"", "-1", "4.2", "42a", " 42", "\xef\xbc\x91"}) {
        CAPTURE(other);
        CHECK_FALSE(is_digits(other));
    }
    const std::string many(1000000, '7');
    CHECK(is_digits(many));

    Configurable config;
    config.config_set_yaml(YAML::Load("small: 42\nword: forty-two"));
    CHECK(config.config_get<uint64_t>("small") == 42);
    CHECK(config.config_get<std::string>("word") == "forty-two");
    // too large for uint64_t: yaml-cpp refuses it
    CHECK_THROWS_AS(config.config_set_yaml(YAML::Load("big: " + many)), YAML::BadConversion);
}

TEST_CASE("A tap of a million-character name loads, and its selector reads a million-digit value", "[taps]")
{
    CoreRegistry registry;
    visor::load_builtin_plugins(registry);
    registry.start(nullptr);
    // the tap logs its name
    auto logger = spdlog::get("visor");
    auto level = logger->level();
    logger->set_level(spdlog::level::warn);

    const std::string name(1000000, 'n');
    YAML::Node taps;
    taps[name]["input_type"] = "mock";
    taps[name]["tags"]["site"] = 5;
    CHECK_NOTHROW(registry.tap_manager()->load(taps, true));
    {
        auto [tap, lock] = registry.tap_manager()->module_get_locked(name);
        REQUIRE(tap);
        YAML::Node site;
        site["site"] = std::string(1000000, '7');
        YAML::Node selector;
        selector.push_back(site);
        // read as a number, which is too large for uint64_t: yaml-cpp refuses it
        CHECK_THROWS_AS(tap->tags_match_selector_yaml(selector, true), YAML::BadConversion);
    }
    logger->set_level(level);
}
