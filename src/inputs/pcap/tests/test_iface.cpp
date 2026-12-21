#include "PcapInputStream.h"
#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_exception.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>
#ifdef __linux__
#include "afpacket.h"
#include <arpa/inet.h>
#include <chrono>
#include <cstdlib>
#include <linux/if_ether.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#endif

using namespace visor::input::pcap;
using Catch::Matchers::StartsWith;

TEST_CASE("pcap refuses its config as a ConfigException, and a file this host lacks as a PcapException", "[pcap]")
{
    // the admin API answers 422 for a ConfigException a policy's input throws as it starts, and 500 for anything else
    using Catch::Matchers::Message;
    PcapInputStream stream{"pcap-test"};
    SECTION("an unknown pcap_source")
    {
        stream.config_set("pcap_source", "nope");
        CHECK_THROWS_MATCHES(stream.start(), visor::ConfigException, Message("unknown pcap source"));
    }
    SECTION("live capture without an iface")
    {
        stream.config_set("pcap_source", "libpcap");
        CHECK_THROWS_MATCHES(stream.start(), visor::ConfigException, Message("no iface was specified for live capture"));
    }
    SECTION("a host_spec entry that is not a CIDR")
    {
        stream.config_set("pcap_source", "mock");
        stream.config_set("host_spec", "192.168.0.0/24/12ac");
        CHECK_THROWS_MATCHES(stream.start(), visor::ConfigException, Message("invalid CIDR: 192.168.0.0/24/12ac"));
    }
    SECTION("a bpf filter no capture compiles")
    {
        stream.config_set("pcap_file", "tests/fixtures/dns_ipv4_udp.pcap");
        stream.config_set("bpf", "not a ((( filter");
        CHECK_THROWS_MATCHES(stream.start(), visor::ConfigException, Message("bpf \"not a ((( filter\" is not a valid filter"));
    }
    SECTION("a pcap_file this host does not have")
    {
        stream.config_set("pcap_file", "does/not/exist.pcap");
        CHECK_THROWS_MATCHES(stream.start(), PcapException, Message("Cannot open pcap/pcapng file"));
    }
}

// iface may be an interface name or an address, and only an address may be parsed as one. The addresses
// are reserved for documentation (RFC 5737, RFC 3849), so the lookup fails before any capture opens.
TEST_CASE("iface accepts a name, an IPv4 address or an IPv6 address", "[pcap][iface]")
{
    SECTION("name")
    {
        PcapInputStream stream{"pcap-test"};
        stream.config_set("iface", "pktvisor-test0");
        CHECK_THROWS_WITH(stream.start(), StartsWith("Couldn't find interface by provided name: \"pktvisor-test0\""));
    }

    SECTION("IPv4 address")
    {
        PcapInputStream stream{"pcap-test"};
        stream.config_set("iface", "192.0.2.1");
        CHECK_THROWS_WITH(stream.start(), "Couldn't find interface by provided IP: 192.0.2.1");
    }

    SECTION("IPv6 address")
    {
        PcapInputStream stream{"pcap-test"};
        stream.config_set("iface", "2001:db8::1");
        CHECK_THROWS_WITH(stream.start(), "Couldn't find interface by provided IP: 2001:db8::1");
    }

    SECTION("the zero address is looked up as a name")
    {
        PcapInputStream stream{"pcap-test"};
        stream.config_set("iface", "0.0.0.0");
        CHECK_THROWS_WITH(stream.start(), StartsWith("Couldn't find interface by provided name: \"0.0.0.0\""));
    }
}

#ifdef __linux__
// af_packet reads every frame as Ethernet, so it compiles a filter for Ethernet on any interface, and a filter that
// does not compile is the config's, as for a libpcap capture
TEST_CASE("af_packet compiles a bpf filter for the Ethernet frames it reads", "[pcap][af_packet]")
{
    using Catch::Matchers::Message;
    struct sock_fprog bpf {
    };
    SECTION("a filter that compiles")
    {
        REQUIRE_NOTHROW(filter_try_compile("udp", &bpf));
        CHECK(bpf.len > 0);
        free(bpf.filter);
    }
    SECTION("one that does not")
    {
        CHECK_THROWS_MATCHES(filter_try_compile("not a ((( filter", &bpf), visor::ConfigException, Message("bpf \"not a ((( filter\" is not a valid filter"));
    }
}

TEST_CASE("an af_packet capture refuses a bpf filter as its config, and takes a valid one on loopback, which it stops with no packet seen", "[pcap][af_packet]")
{
    using Catch::Matchers::Message;
    // an af_packet capture opens a raw socket, which takes CAP_NET_RAW
    auto fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd == -1) {
        SKIP("requires raw-socket privileges");
    }
    close(fd);

    PcapInputStream stream{"pcap-test"};
    stream.config_set("pcap_source", "af_packet");
    stream.config_set("iface", "lo");
    SECTION("a filter that does not compile")
    {
        stream.config_set("bpf", "not a ((( filter");
        CHECK_THROWS_MATCHES(stream.start(), visor::ConfigException, Message("bpf \"not a ((( filter\" is not a valid filter"));
    }
    SECTION("a valid filter on loopback, whose interface type is not Ethernet's")
    {
        // one that matches nothing here, so the capture sees no packet: stopping it must not wait for one
        stream.config_set("bpf", "udp port 9");
        try {
            stream.start();
            // long enough for the capture to be waiting for a packet when it is stopped
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            stream.stop();
        } catch (const PcapException &e) {
            // the host may refuse the capture itself, such as the memory for its ring, but never the filter
            CHECK_THAT(e.what(), !Catch::Matchers::ContainsSubstring("bpf filter"));
            WARN(e.what());
        }
    }
}
#endif
