#include "FlowException.h"
#include "FlowInputStream.h"

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers.hpp>
#include <catch2/matchers/catch_matchers_exception.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>
#include <catch2/catch_test_visor.hpp>

#ifdef __GNUC__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#endif
#include <uvw/loop.h>
#include <uvw/udp.h>
#ifdef __GNUC__
#pragma GCC diagnostic pop
#endif
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <limits>
#include <memory>
#include <mutex>
#include <pcapplusplus/IPv4Layer.h>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/PcapFileDevice.h>
#include <pcapplusplus/UdpLayer.h>
#include <utility>
#include <vector>
#ifndef _WIN32
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

using namespace visor::input::flow;

namespace {
// the UDP payload of a capture's first packet, a datagram the listener can parse. Read it before the listener starts:
// a REQUIRE failing while the listener runs would destroy the stream with its thread still joinable
std::vector<char> first_udp_payload(const std::string &pcap)
{
    auto reader = std::unique_ptr<pcpp::IFileReaderDevice>(pcpp::IFileReaderDevice::getReader(pcap));
    REQUIRE(reader->open());
    pcpp::RawPacket raw;
    REQUIRE(reader->getNextPacket(raw));
    pcpp::Packet packet(&raw);
    auto udp = packet.getLayerOfType<pcpp::UdpLayer>();
    REQUIRE(udp);
    auto payload = reinterpret_cast<const char *>(udp->getLayerPayload());
    return {payload, payload + udp->getLayerPayloadSize()};
}

void send_datagram(std::vector<char> &datagram, const sockaddr &to)
{
    auto client = uvw::loop::get_default()->resource<uvw::udp_handle>();
    auto len = static_cast<unsigned int>(datagram.size());
    CHECK(client->try_send(to, datagram.data(), len) == static_cast<int>(len));
    client->close();
}

// the listener delivers samples on its own thread, so give it up to 2 s
template <typename T>
bool wait_for_sample(std::mutex &mutex, std::condition_variable &arrived, const std::vector<T> &samples)
{
    std::unique_lock lock(mutex);
    return arrived.wait_for(lock, std::chrono::seconds(2), [&samples] { return !samples.empty(); });
}

// why a socket bound to :: would not receive from IPv4 peers here, or nullptr if it would. On POSIX, libuv keeps the
// system default, so ask a socket of our own rather than the listener under test. Windows is not checked
const char *not_dual_stack()
{
#ifdef _WIN32
    return "dual-stack sockets are not checked on Windows";
#else
    int fd = ::socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) {
        return "no IPv6 sockets here";
    }
    int v6only{1};
    socklen_t len = sizeof(v6only);
    bool dual = ::getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, &len) == 0 && v6only == 0;
    ::close(fd);
    return dual ? nullptr : "a socket bound to :: receives only from IPv6 peers here";
#endif
}

constexpr uint16_t OCTET_DELTA_COUNT = 1;
constexpr uint16_t PACKET_DELTA_COUNT = 2;
constexpr uint16_t PROTOCOL_IDENTIFIER = 4;
constexpr uint16_t SOURCE_TRANSPORT_PORT = 7;
constexpr uint16_t SOURCE_IPV4_ADDRESS = 8;
constexpr uint16_t SAMPLING_INTERVAL = 34;
constexpr uint16_t SAMPLER_RANDOM_INTERVAL = 50;
constexpr uint16_t IP_VERSION = 60;
constexpr uint16_t SAMPLING_PACKET_INTERVAL = 305;
constexpr uint16_t SAMPLING_PACKET_SPACE = 306;
constexpr uint16_t SAMPLING_PROBABILITY = 311;
constexpr uint16_t DATA_LINK_FRAME_SECTION = 315;
constexpr uint16_t VARIABLE_LENGTH = 0xffff;

// Appends value in network byte order, in its last size bytes
void append_be(std::vector<uint8_t> &bytes, uint64_t value, size_t size)
{
    for (size_t i = size; i > 0; --i) {
        bytes.push_back(static_cast<uint8_t>(value >> (8 * (i - 1))));
    }
}

void append_16(std::vector<uint8_t> &bytes, size_t value)
{
    append_be(bytes, value, 2);
}

void append_32(std::vector<uint8_t> &bytes, uint64_t value)
{
    append_be(bytes, value, 4);
}

void append_64(std::vector<uint8_t> &bytes, uint64_t value)
{
    append_be(bytes, value, 8);
}

// IEEE 754 in network byte order, as IPFIX sends float64 and float32 elements
void append_double(std::vector<uint8_t> &bytes, double value)
{
    uint64_t bits;
    std::memcpy(&bits, &value, sizeof(bits));
    append_64(bytes, bits);
}

void append_float(std::vector<uint8_t> &bytes, float value)
{
    uint32_t bits;
    std::memcpy(&bits, &value, sizeof(bits));
    append_32(bytes, bits);
}

// Copies bytes to the end of memory that is followed by a page no one may read, so that reading past the end of them
// crashes. Elsewhere such a read could land on anything and go unnoticed. Windows gets a plain copy
class GuardedBytes
{
public:
    explicit GuardedBytes(const std::vector<uint8_t> &bytes)
    {
#ifdef _WIN32
        _copy = bytes;
        _data = _copy.data();
#else
        auto page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
        _size = ((bytes.size() + page - 1) / page + 1) * page;
        auto mapped = mmap(nullptr, _size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        REQUIRE(mapped != MAP_FAILED);
        _mapped = static_cast<uint8_t *>(mapped);
        REQUIRE(mprotect(_mapped + _size - page, page, PROT_NONE) == 0);
        _data = _mapped + _size - page - bytes.size();
        std::memcpy(_data, bytes.data(), bytes.size());
#endif
    }
    GuardedBytes(const GuardedBytes &) = delete;
    GuardedBytes &operator=(const GuardedBytes &) = delete;
    ~GuardedBytes()
    {
#ifndef _WIN32
        if (_mapped) {
            munmap(_mapped, _size);
        }
#endif
    }
    uint8_t *data()
    {
        return _data;
    }

private:
    uint8_t *_data{nullptr};
#ifdef _WIN32
    std::vector<uint8_t> _copy;
#else
    uint8_t *_mapped{nullptr};
    size_t _size{0};
#endif
};

using Fields = std::vector<std::pair<uint16_t, uint16_t>>;
using Bytes = std::vector<uint8_t>;

// A template record, the same in NetFlow v9 and IPFIX: its id, then its (field type, length) pairs
Bytes template_record(uint16_t id, const Fields &fields)
{
    Bytes record;
    append_16(record, id);
    append_16(record, fields.size());
    for (auto [type, length] : fields) {
        append_16(record, type);
        append_16(record, length);
    }
    return record;
}

// A NetFlow v9 flowset or an IPFIX set: its id, its length, then the body
Bytes flow_set(uint16_t id, const Bytes &body)
{
    Bytes bytes;
    append_16(bytes, id);
    append_16(bytes, 4 + body.size());
    bytes.insert(bytes.end(), body.begin(), body.end());
    return bytes;
}

Bytes concatenate(std::initializer_list<Bytes> parts)
{
    Bytes bytes;
    for (const auto &part : parts) {
        bytes.insert(bytes.end(), part.begin(), part.end());
    }
    return bytes;
}

// An IPFIX message from observation domain 1, then the given bytes
Bytes ipfix_message(const Bytes &sets)
{
    Bytes message{0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    message.insert(message.end(), sets.begin(), sets.end());
    message[2] = static_cast<uint8_t>(message.size() >> 8);
    message[3] = static_cast<uint8_t>(message.size());
    return message;
}

// A NetFlow v9 datagram from source 1 that declares the given number of records, then the given bytes
Bytes netflow_v9_message(uint16_t records, const Bytes &flowsets)
{
    Bytes message{0, 9};
    append_16(message, records);
    message.insert(message.end(), {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    message.insert(message.end(), flowsets.begin(), flowsets.end());
    return message;
}

// A NetFlow v5 datagram with the given sampling field in its header, then the given number of flows, each of 3 packets
// and 100 bytes from 192.0.2.1
Bytes netflow_v5_message(uint16_t sampling, size_t flows)
{
    Bytes message{0, 5};
    append_16(message, flows);
    // uptime, seconds, nanoseconds, flow sequence, engine type and engine id
    message.resize(22, 0);
    append_16(message, sampling);
    for (size_t i = 0; i < flows; ++i) {
        Bytes flow{192, 0, 2, 1};
        // destination, next hop, input and output interfaces
        flow.resize(16, 0);
        append_32(flow, 3);
        append_32(flow, 100);
        // first and last switched, ports, padding, TCP flags, protocol, ToS, ASes, masks and padding
        flow.resize(48, 0);
        message.insert(message.end(), flow.begin(), flow.end());
    }
    return message;
}

// Decodes a datagram that ends just before memory that can't be read. listener keeps its templates apart from other
// tests' templates
bool decode_datagram(const Bytes &datagram, const std::string &listener, NFSample &sample)
{
    GuardedBytes guarded(datagram);
    sample.raw_sample = guarded.data();
    sample.raw_sample_len = static_cast<uint32_t>(datagram.size());
    sample.listener_id = listener;
    auto decoded = process_netflow_packet(&sample);
    sample.raw_sample = nullptr;
    return decoded;
}

// Decodes an IPFIX message that carries template 256 of the given (information element, length) fields, then one data
// set of that template with the given body. The message ends where the data set ends
bool decode_ipfix(const Fields &fields, const Bytes &data_set_body, const std::string &listener, NFSample &sample)
{
    return decode_datagram(ipfix_message(concatenate({flow_set(2, template_record(256, fields)), flow_set(256, data_set_body)})), listener, sample);
}

// The number of UDP datagrams in a capture
size_t udp_datagrams(const std::string &pcap)
{
    auto reader = std::unique_ptr<pcpp::IFileReaderDevice>(pcpp::IFileReaderDevice::getReader(pcap));
    REQUIRE(reader->open());
    size_t count = 0;
    pcpp::RawPacket raw;
    while (reader->getNextPacket(raw)) {
        pcpp::Packet packet(&raw);
        if (packet.isPacketOfType(pcpp::UDP)) {
            ++count;
        }
    }
    return count;
}
}

TEST_CASE("sflow pcap file", "[flow][sflow][file]")
{

    FlowInputStream stream{"sflow-test"};
    stream.config_set("pcap_file", "tests/fixtures/ecmp.pcap");

    CHECK_NOTHROW(stream.start());
    CHECK_NOTHROW(stream.stop());

    CHECK(stream.schema_key() == "flow");
    CHECK(stream.consumer_count() == 0);

    nlohmann::json j;
    stream.info_json(j);
    CHECK(j["flow"]["packet_errors"] == 0);
    CHECK(j["module"]["config"]["pcap_file"] == "tests/fixtures/ecmp.pcap");
}

TEST_CASE("netflow pcap file", "[flow][netflow][file]")
{

    FlowInputStream stream{"netflow-test"};
    stream.config_set("pcap_file", "tests/fixtures/nf9.pcap");
    stream.config_set("flow_type", "netflow");

    CHECK_NOTHROW(stream.start());
    CHECK_NOTHROW(stream.stop());

    CHECK(stream.schema_key() == "flow");
    CHECK(stream.consumer_count() == 0);

    nlohmann::json j;
    stream.info_json(j);
    CHECK(j["flow"]["packet_errors"] == 0);
    CHECK(j["module"]["config"]["pcap_file"] == "tests/fixtures/nf9.pcap");
}

TEST_CASE("flow pcap file that can't be opened fails to start", "[flow][file]")
{
    FlowInputStream stream{"flow-missing-file-test"};
    stream.config_set("pcap_file", "tests/fixtures/does-not-exist.pcap");
    stream.config_set("flow_type", "netflow");

    CHECK_THROWS_MATCHES(stream.start(), FlowException, Catch::Matchers::Message("cannot open pcap file \"tests/fixtures/does-not-exist.pcap\""));
    CHECK_FALSE(stream.running());
}

TEST_CASE("sflow udp socket", "[sflow][udp]")
{

    std::string bind = "127.0.0.1";
    uint64_t port = 6343;

    FlowInputStream stream{"sflow-test"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("bind", bind);
    stream.config_set("port", port);

    CHECK_NOTHROW(stream.start());

    auto loop = uvw::loop::get_default();
    auto client = loop->resource<uvw::udp_handle>();
    client->on<uvw::send_event>([](const uvw::send_event &, uvw::udp_handle &handle) {
        handle.close();
    });
    auto dataSend = std::unique_ptr<char[]>(new char[2]{'b', 'c'});
    client->send(uvw::socket_address{bind, static_cast<unsigned int>(port)}, dataSend.get(), 2);
    client->send(bind, port, nullptr, 0);

    uv_sleep(100);

    CHECK_NOTHROW(stream.stop());

    nlohmann::json j;
    stream.info_json(j);
    CHECK(j["flow"]["packet_errors"] == 1);
}

TEST_CASE("netflow udp socket", "[netflow][udp]")
{

    std::string bind = "127.0.0.1";
    uint64_t port = 6344;

    FlowInputStream stream{"netflow-test"};
    stream.config_set("flow_type", "netflow");
    stream.config_set("bind", bind);
    stream.config_set("port", port);

    CHECK_NOTHROW(stream.start());

    auto loop = uvw::loop::get_default();
    auto client = loop->resource<uvw::udp_handle>();
    client->on<uvw::send_event>([](const uvw::send_event &, uvw::udp_handle &handle) {
        handle.close();
    });
    auto dataSend = std::unique_ptr<char[]>(new char[2]{'b', 'c'});
    client->send(uvw::socket_address{bind, static_cast<unsigned int>(port)}, dataSend.get(), 2);
    client->send(bind, port, nullptr, 0);

    uv_sleep(100);

    CHECK_NOTHROW(stream.stop());

    nlohmann::json j;
    stream.info_json(j);
    CHECK(j["flow"]["packet_errors"] == 1);
}

TEST_CASE("sflow udp socket without bind", "[flow][sflow][udp]")
{
    FlowInputStream stream{"sflow-test"};
    stream.config_set("flow_type", "sflow");

    // a ConfigException: the policy's config, so the admin API answers 422
    CHECK_THROWS_MATCHES(stream.start(), visor::ConfigException, Catch::Matchers::Message("flow config must specify port and bind"));
}

TEST_CASE("flow refuses an unknown flow_type", "[flow]")
{
    FlowInputStream stream{"flow-type-test"};
    stream.config_set("flow_type", "nope");
    stream.config_set("bind", "127.0.0.1");
    stream.config_set("port", static_cast<uint64_t>(6349));

    CHECK_THROWS_MATCHES(stream.start(), visor::ConfigException, Catch::Matchers::Message("invalid flow_type \"nope\". Supported types: \"sflow\", \"netflow\" and \"ipfix\""));
    CHECK_FALSE(stream.running());
}

TEST_CASE("flow udp socket on a port in use fails to start", "[flow][udp]")
{
    std::string bind = "127.0.0.1";
    uint64_t port = 6345;

    FlowInputStream first{"flow-first"};
    first.config_set("flow_type", "sflow");
    first.config_set("bind", bind);
    first.config_set("port", port);
    REQUIRE_NOTHROW(first.start());

    // the second listener must fail rather than run on a socket that never gets the port's datagrams
    FlowInputStream second{"flow-second"};
    second.config_set("flow_type", "netflow");
    second.config_set("bind", bind);
    second.config_set("port", port);
    // not a ConfigException, nor the input's own FlowException: a conflict with the other listener, which the admin
    // API answers with 409 while that listener holds the port
    CHECK_THROWS_MATCHES(second.start(), visor::AddressInUseException,
        Catch::Matchers::MessageMatches(Catch::Matchers::StartsWith("unable to bind flow UDP server on 127.0.0.1:6345: ") && Catch::Matchers::ContainsSubstring("address already in use")));
    CHECK_FALSE(second.running());
    CHECK_NOTHROW(second.stop());

    CHECK(first.running());
    CHECK_NOTHROW(first.stop());
}

TEST_CASE("flow udp socket on an IPv6 address", "[flow][udp][ipv6]")
{
    uint64_t port = 6347;

    FlowInputStream stream{"flow-ipv6"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("bind", "::1");
    stream.config_set("port", port);

    std::mutex samples_mutex;
    std::condition_variable arrived;
    std::vector<SFLAddress> sources;
    auto proxy = static_cast<FlowInputEventProxy *>(stream.add_event_proxy(visor::Configurable()));
    proxy->sflow_signal.connect([&](const SFSample &sample, std::size_t) {
        {
            std::lock_guard lock(samples_mutex);
            sources.push_back(sample.sourceIP);
        }
        arrived.notify_all();
    });

    // a valid sFlow datagram, from ::1 to [::1]:6347: the listener only gets it if it is bound there
    auto datagram = first_udp_payload("tests/fixtures/sflow_keyed.pcap");
    sockaddr_in6 to{};
    REQUIRE(uv_ip6_addr("::1", static_cast<int>(port), &to) == 0);
    REQUIRE_NOTHROW(stream.start());
    send_datagram(datagram, reinterpret_cast<const sockaddr &>(to));

    CHECK(wait_for_sample(samples_mutex, arrived, sources));
    CHECK_NOTHROW(stream.stop());

    nlohmann::json j;
    stream.info_json(j);
    CHECK(j["flow"]["packet_errors"] == 0);

    // the sample carries the IPv6 sender
    std::lock_guard lock(samples_mutex);
    REQUIRE(sources.size() == 1);
    CHECK(sources[0].type == SFLADDRESSTYPE_IP_V6);
    in6_addr loopback{};
    REQUIRE(uv_inet_pton(AF_INET6, "::1", &loopback) == 0);
    CHECK(std::memcmp(&sources[0].address.ip_v6.addr, &loopback, 16) == 0);
}

TEST_CASE("netflow udp socket on :: names an IPv4 exporter by its IPv4 address", "[flow][netflow][udp][ipv6]")
{
    if (auto reason = not_dual_stack()) {
        SKIP(reason);
    }
    uint64_t port = 6349;

    FlowInputStream stream{"netflow-dual-stack"};
    stream.config_set("flow_type", "netflow");
    stream.config_set("bind", "::");
    stream.config_set("port", port);

    std::mutex samples_mutex;
    std::condition_variable arrived;
    std::vector<std::string> senders;
    std::vector<std::string> exporters;
    auto proxy = static_cast<FlowInputEventProxy *>(stream.add_event_proxy(visor::Configurable()));
    proxy->netflow_signal.connect([&](const std::string &sender, const NFSample &sample, std::size_t) {
        {
            std::lock_guard lock(samples_mutex);
            senders.push_back(sender);
            exporters.push_back(sample.exporter_ip);
        }
        arrived.notify_all();
    });

    // a valid NetFlow v5 datagram from 127.0.0.1, which a dual-stack socket receives from ::ffff:127.0.0.1
    auto datagram = first_udp_payload("tests/fixtures/nf5.pcap");
    sockaddr_in to{};
    REQUIRE(uv_ip4_addr("127.0.0.1", static_cast<int>(port), &to) == 0);
    REQUIRE_NOTHROW(stream.start());
    send_datagram(datagram, reinterpret_cast<const sockaddr &>(to));

    CHECK(wait_for_sample(samples_mutex, arrived, senders));
    CHECK_NOTHROW(stream.stop());

    nlohmann::json j;
    stream.info_json(j);
    CHECK(j["flow"]["packet_errors"] == 0);

    // device_map and only_device_interfaces name IPv4 exporters by their IPv4 address
    std::lock_guard lock(samples_mutex);
    REQUIRE(senders.size() == 1);
    CHECK(senders[0] == "127.0.0.1");
    CHECK(exporters[0] == "127.0.0.1");
}

TEST_CASE("sflow udp socket on :: keeps an IPv4 sender as IPv4", "[flow][sflow][udp][ipv6]")
{
    if (auto reason = not_dual_stack()) {
        SKIP(reason);
    }
    uint64_t port = 6350;

    FlowInputStream stream{"sflow-dual-stack"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("bind", "::");
    stream.config_set("port", port);

    std::mutex samples_mutex;
    std::condition_variable arrived;
    std::vector<SFLAddress> sources;
    auto proxy = static_cast<FlowInputEventProxy *>(stream.add_event_proxy(visor::Configurable()));
    proxy->sflow_signal.connect([&](const SFSample &sample, std::size_t) {
        {
            std::lock_guard lock(samples_mutex);
            sources.push_back(sample.sourceIP);
        }
        arrived.notify_all();
    });

    auto datagram = first_udp_payload("tests/fixtures/sflow_keyed.pcap");
    sockaddr_in to{};
    REQUIRE(uv_ip4_addr("127.0.0.1", static_cast<int>(port), &to) == 0);
    REQUIRE_NOTHROW(stream.start());
    send_datagram(datagram, reinterpret_cast<const sockaddr &>(to));

    CHECK(wait_for_sample(samples_mutex, arrived, sources));
    CHECK_NOTHROW(stream.stop());

    nlohmann::json j;
    stream.info_json(j);
    CHECK(j["flow"]["packet_errors"] == 0);

    std::lock_guard lock(samples_mutex);
    REQUIRE(sources.size() == 1);
    CHECK(sources[0].type == SFLADDRESSTYPE_IP_V4);
    in_addr loopback{};
    REQUIRE(uv_inet_pton(AF_INET, "127.0.0.1", &loopback) == 0);
    CHECK(std::memcmp(&sources[0].address.ip_v4.addr, &loopback, 4) == 0);
}

TEST_CASE("flow udp socket bind must be an address", "[flow][udp]")
{
    FlowInputStream stream{"flow-hostname"};
    stream.config_set("flow_type", "sflow");
    stream.config_set("bind", "localhost");
    stream.config_set("port", static_cast<uint64_t>(6348));

    CHECK_THROWS_MATCHES(stream.start(), visor::ConfigException, Catch::Matchers::Message("flow bind \"localhost\" is not an IPv4 or IPv6 address"));
    CHECK_FALSE(stream.running());
}

TEST_CASE("flow udp socket port must be 1-65535", "[flow][udp]")
{
    for (uint64_t port : {uint64_t{0}, uint64_t{70000}}) {
        FlowInputStream stream{"flow-port"};
        stream.config_set("flow_type", "sflow");
        stream.config_set("bind", "127.0.0.1");
        stream.config_set("port", port);

        CHECK_THROWS_MATCHES(stream.start(), visor::ConfigException, Catch::Matchers::Message(fmt::format("flow port {} is out of range 1-65535", port)));
        CHECK_FALSE(stream.running());
    }
}

TEST_CASE("netflow v9 with options flowset does not cause packet errors", "[flow][netflow][options-flowset]")
{
    // Fixture carries two datagrams: one with a real data flowset alongside
    // an options flowset (options template id 256) that pktvisor now
    // parses and recognizes, and one that is a pure template refresh with
    // zero data flowsets. Neither should be counted as a parse error.
    FlowInputStream stream{"netflow-options-test"};
    stream.config_set("pcap_file", "tests/fixtures/nf9_options.pcap");
    stream.config_set("flow_type", "netflow");

    CHECK_NOTHROW(stream.start());
    CHECK_NOTHROW(stream.stop());

    nlohmann::json j;
    stream.info_json(j);
    CHECK(j["flow"]["packet_errors"] == 0);
}

TEST_CASE("ipfix with options set does not cause packet errors", "[flow][netflow][options-flowset]")
{
    FlowInputStream stream{"ipfix-options-test"};
    stream.config_set("pcap_file", "tests/fixtures/ipfix_options.pcap");
    stream.config_set("flow_type", "netflow");

    CHECK_NOTHROW(stream.start());
    CHECK_NOTHROW(stream.stop());

    nlohmann::json j;
    stream.info_json(j);
    CHECK(j["flow"]["packet_errors"] == 0);
}

TEST_CASE("IPFIX records with a variable-length field decode every record and the fields after it", "[flow][netflow][ipfix]")
{
    // ipfix_variable_length.pcap carries each packet of dns_udp_mixed_rcode.pcap as one record: its addresses, the
    // whole frame as a variable-length dataLinkFrameSection, then its ports, protocol and IP length. The 353-byte
    // frame is sent with the 3-byte length form
    struct Packet {
        std::string src, dst;
        uint16_t src_port, dst_port;
        uint32_t octets;
    };
    std::vector<Packet> packets;
    {
        auto reader = std::unique_ptr<pcpp::IFileReaderDevice>(pcpp::IFileReaderDevice::getReader("tests/fixtures/dns_udp_mixed_rcode.pcap"));
        REQUIRE(reader->open());
        pcpp::RawPacket raw;
        while (reader->getNextPacket(raw)) {
            pcpp::Packet packet(&raw);
            auto ip = packet.getLayerOfType<pcpp::IPv4Layer>();
            auto udp = packet.getLayerOfType<pcpp::UdpLayer>();
            REQUIRE(ip);
            REQUIRE(udp);
            packets.push_back({ip->getSrcIPv4Address().toString(), ip->getDstIPv4Address().toString(), udp->getSrcPort(), udp->getDstPort(), be16toh(ip->getIPv4Header()->totalLength)});
        }
    }
    REQUIRE(packets.size() == 24);

    FlowInputStream stream{"ipfix-variable-length"};
    stream.config_set("pcap_file", "tests/fixtures/ipfix_variable_length.pcap");
    stream.config_set("flow_type", "ipfix");
    std::vector<NFSample::Flows> flows;
    auto proxy = static_cast<FlowInputEventProxy *>(stream.add_event_proxy(visor::Configurable()));
    // a pcap_file stream delivers its samples on this thread, before start() returns
    proxy->netflow_signal.connect([&flows](const std::string &, const NFSample &sample, std::size_t) {
        flows.insert(flows.end(), sample.flows.begin(), sample.flows.end());
    });
    CHECK_NOTHROW(stream.start());
    CHECK_NOTHROW(stream.stop());

    nlohmann::json j;
    stream.info_json(j);
    CHECK(j["flow"]["packet_errors"] == 0);
    REQUIRE(flows.size() == packets.size());
    for (size_t i = 0; i < packets.size(); ++i) {
        INFO("record " << i);
        CHECK_FALSE(flows[i].is_ipv6);
        CHECK(pcpp::IPv4Address(flows[i].src_ip.data()).toString() == packets[i].src);
        CHECK(pcpp::IPv4Address(flows[i].dst_ip.data()).toString() == packets[i].dst);
        CHECK(flows[i].src_port == packets[i].src_port);
        CHECK(flows[i].dst_port == packets[i].dst_port);
        CHECK(flows[i].protocol == 17);
        CHECK(flows[i].flow_octets == packets[i].octets);
        CHECK(flows[i].flow_packets == 1);
        CHECK(flows[i].if_index_in == 1);
        CHECK(flows[i].if_index_out == 2);
    }
}

TEST_CASE("an IPFIX set that ends in padding after a record with a variable-length field holds one record", "[flow][netflow][ipfix]")
{
    // RFC 7011 section 3.3.1: a set may end in padding shorter than the shortest record its template allows
    std::vector<uint8_t> body{192, 0, 2, 1, 10, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 0, 0};
    NFSample sample;
    REQUIRE(decode_ipfix({{SOURCE_IPV4_ADDRESS, 4}, {DATA_LINK_FRAME_SECTION, VARIABLE_LENGTH}}, body, "ipfix-padding", sample));
    REQUIRE(sample.flows.size() == 1);
    CHECK(pcpp::IPv4Address(sample.flows[0].src_ip.data()).toString() == "192.0.2.1");
}

TEST_CASE("an IPFIX datagram whose variable-length field runs past the end of its set is refused", "[flow][netflow][ipfix]")
{
    NFSample sample;
    SECTION("a 1-byte length")
    {
        // the field says 200 bytes, and 10 follow
        std::vector<uint8_t> body{192, 0, 2, 1, 200, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
        CHECK_FALSE(decode_ipfix({{SOURCE_IPV4_ADDRESS, 4}, {DATA_LINK_FRAME_SECTION, VARIABLE_LENGTH}}, body, "ipfix-overrun-1", sample));
    }
    SECTION("a 3-byte length")
    {
        // the field says 300 bytes, and 10 follow
        std::vector<uint8_t> body{192, 0, 2, 1, 255, 1, 44, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
        CHECK_FALSE(decode_ipfix({{SOURCE_IPV4_ADDRESS, 4}, {DATA_LINK_FRAME_SECTION, VARIABLE_LENGTH}}, body, "ipfix-overrun-3", sample));
    }
    SECTION("a 3-byte length cut off by the end of the set")
    {
        std::vector<uint8_t> body{192, 0, 2, 1, 255, 1};
        CHECK_FALSE(decode_ipfix({{SOURCE_IPV4_ADDRESS, 4}, {DATA_LINK_FRAME_SECTION, VARIABLE_LENGTH}}, body, "ipfix-overrun-cut", sample));
    }
    SECTION("a length byte cut off by the end of the set")
    {
        // the first field takes the rest of the set, so the second field's length is missing
        std::vector<uint8_t> body{5, 1, 2, 3, 4, 5};
        CHECK_FALSE(decode_ipfix({{DATA_LINK_FRAME_SECTION, VARIABLE_LENGTH}, {DATA_LINK_FRAME_SECTION, VARIABLE_LENGTH}}, body, "ipfix-overrun-length", sample));
    }
}

TEST_CASE("an IPFIX data set whose template has only zero-length fields is refused", "[flow][netflow][ipfix]")
{
    // its records take no bytes and carry nothing. Without the check, the decoder divides by zero: x86 traps, and arm64
    // gives 0 records, so only x86 catches a regression
    NFSample sample;
    CHECK_FALSE(decode_ipfix({{SOURCE_IPV4_ADDRESS, 0}}, {192, 0, 2, 1}, "ipfix-zero-length", sample));
}

TEST_CASE("an IPFIX set of a template with only variable-length fields ends with its shortest record", "[flow][netflow][ipfix]")
{
    // the second record is only its length byte, 0: the shortest record this template allows, not padding
    std::vector<uint8_t> body{3, 1, 2, 3, 0};
    NFSample sample;
    REQUIRE(decode_ipfix({{DATA_LINK_FRAME_SECTION, VARIABLE_LENGTH}}, body, "ipfix-shortest-record", sample));
    CHECK(sample.flows.size() == 2);
}

TEST_CASE("an IPFIX record decodes a known element sent with a variable length", "[flow][netflow][ipfix]")
{
    std::vector<std::pair<uint16_t, uint16_t>> fields{{SOURCE_IPV4_ADDRESS, VARIABLE_LENGTH}, {SOURCE_TRANSPORT_PORT, VARIABLE_LENGTH}, {OCTET_DELTA_COUNT, VARIABLE_LENGTH}};
    std::vector<uint8_t> body;
    std::string listener;
    SECTION("with 1-byte lengths")
    {
        body = {4, 192, 0, 2, 1, 2, 0x12, 0x34, 8, 0, 0, 0, 0, 0, 0, 1, 0};
        listener = "ipfix-known-variable-1";
    }
    SECTION("with a short length in the 3-byte form, which RFC 7011 section 7 allows")
    {
        body = {255, 0, 4, 192, 0, 2, 1, 2, 0x12, 0x34, 8, 0, 0, 0, 0, 0, 0, 1, 0};
        listener = "ipfix-known-variable-3";
    }
    NFSample sample;
    REQUIRE(decode_ipfix(fields, body, listener, sample));
    REQUIRE(sample.flows.size() == 1);
    CHECK(pcpp::IPv4Address(sample.flows[0].src_ip.data()).toString() == "192.0.2.1");
    CHECK(sample.flows[0].src_port == 0x1234);
    CHECK(sample.flows[0].flow_octets == 256);
}

TEST_CASE("an IPFIX record does not read a zero-length ipVersion field", "[flow][netflow][ipfix]")
{
    // the empty field ends the set, so its first byte would be the one after the set
    NFSample sample;
    REQUIRE(decode_ipfix({{PROTOCOL_IDENTIFIER, 1}, {IP_VERSION, 0}}, {17}, "ipfix-empty-ip-version", sample));
    REQUIRE(sample.flows.size() == 1);
    CHECK(sample.flows[0].protocol == 17);
    CHECK_FALSE(sample.flows[0].is_ipv6);
}

TEST_CASE("a NetFlow v9 record does not read a zero-length ipVersion field", "[flow][netflow]")
{
    // the empty field ends the datagram, so its first byte would be the one after it
    auto template_set = flow_set(0, template_record(256, {{PROTOCOL_IDENTIFIER, 1}, {IP_VERSION, 0}}));
    NFSample sample;
    REQUIRE(decode_datagram(netflow_v9_message(2, concatenate({template_set, flow_set(256, {17})})), "netflow-v9-empty-ip-version", sample));
    REQUIRE(sample.flows.size() == 1);
    CHECK(sample.flows[0].protocol == 17);
    CHECK_FALSE(sample.flows[0].is_ipv6);
}

TEST_CASE("a datagram too short for a NetFlow header is refused", "[flow][netflow][ipfix]")
{
    for (size_t size = 0; size < 4; ++size) {
        INFO(size << " bytes");
        Bytes datagram{0, 10, 0, 0};
        datagram.resize(size);
        NFSample sample;
        CHECK_FALSE(decode_datagram(datagram, "netflow-short-" + std::to_string(size), sample));
    }
}

TEST_CASE("a NetFlow v9 or IPFIX datagram with 1 to 3 bytes after its last set is refused", "[flow][netflow][ipfix]")
{
    // too few bytes for another set's header: the datagram is cut off
    for (size_t extra = 1; extra < 4; ++extra) {
        INFO(extra << " bytes");
        Bytes trailer(extra, 0);
        NFSample sample;
        CHECK_FALSE(decode_datagram(concatenate({ipfix_message(flow_set(2, template_record(256, {{SOURCE_IPV4_ADDRESS, 4}}))), trailer}), "ipfix-trailer-" + std::to_string(extra), sample));
        CHECK_FALSE(decode_datagram(concatenate({netflow_v9_message(1, flow_set(0, template_record(256, {{SOURCE_IPV4_ADDRESS, 4}}))), trailer}), "netflow-v9-trailer-" + std::to_string(extra), sample));
    }
}

TEST_CASE("a NetFlow v9 or IPFIX template set that ends in zero padding is read", "[flow][netflow][ipfix]")
{
    // RFC 7011 section 3.3.1: padding is zero bytes, shorter than any record the set could hold
    auto template_set = [](uint16_t id) { return flow_set(id, concatenate({template_record(256, {{SOURCE_IPV4_ADDRESS, 4}}), Bytes{0, 0}})); };
    Bytes data_set = flow_set(256, {192, 0, 2, 1});
    NFSample sample;
    SECTION("IPFIX, with a data set after it")
    {
        REQUIRE(decode_datagram(ipfix_message(concatenate({template_set(2), data_set})), "ipfix-template-padding", sample));
    }
    SECTION("IPFIX, at the end of the message")
    {
        REQUIRE(decode_datagram(ipfix_message(template_set(2)), "ipfix-template-padding-end", sample));
        REQUIRE(decode_datagram(ipfix_message(data_set), "ipfix-template-padding-end", sample));
    }
    SECTION("NetFlow v9, with a data flowset after it")
    {
        REQUIRE(decode_datagram(netflow_v9_message(2, concatenate({template_set(0), data_set})), "netflow-v9-template-padding", sample));
    }
    SECTION("NetFlow v9, at the end of the datagram")
    {
        REQUIRE(decode_datagram(netflow_v9_message(1, template_set(0)), "netflow-v9-template-padding-end", sample));
        REQUIRE(decode_datagram(netflow_v9_message(1, data_set), "netflow-v9-template-padding-end", sample));
    }
    REQUIRE(sample.flows.size() == 1);
    CHECK(pcpp::IPv4Address(sample.flows[0].src_ip.data()).toString() == "192.0.2.1");
}

TEST_CASE("a NetFlow v9 or IPFIX template set that ends in bytes other than zero padding is refused", "[flow][netflow][ipfix]")
{
    auto template_set = [](uint16_t id) { return flow_set(id, concatenate({template_record(256, {{SOURCE_IPV4_ADDRESS, 4}}), Bytes{0, 1}})); };
    NFSample sample;
    CHECK_FALSE(decode_datagram(ipfix_message(template_set(2)), "ipfix-template-not-padding", sample));
    CHECK_FALSE(decode_datagram(netflow_v9_message(1, template_set(0)), "netflow-v9-template-not-padding", sample));
}

TEST_CASE("a NetFlow v9 or IPFIX template whose field list is cut off by the end of its set is refused", "[flow][netflow][ipfix]")
{
    // the template says two fields, and the set ends 2 bytes into the second
    auto record = template_record(256, {{SOURCE_IPV4_ADDRESS, 4}, {SOURCE_TRANSPORT_PORT, 2}});
    record.resize(record.size() - 2);
    NFSample sample;
    CHECK_FALSE(decode_datagram(ipfix_message(flow_set(2, record)), "ipfix-template-cut", sample));
    CHECK_FALSE(decode_datagram(netflow_v9_message(1, flow_set(0, record)), "netflow-v9-template-cut", sample));
}

TEST_CASE("a NetFlow v9 data flowset whose template has only zero-length fields is refused", "[flow][netflow]")
{
    // its records take no bytes and carry nothing. Without the check, the decoder divides by zero: x86 traps, and arm64
    // gives 0 records, so only x86 catches a regression
    NFSample sample;
    CHECK_FALSE(decode_datagram(netflow_v9_message(2,concatenate({flow_set(0, template_record(256, {{SOURCE_IPV4_ADDRESS, 0}})), flow_set(256, {192, 0, 2, 1})})), "netflow-v9-zero-length", sample));
}

TEST_CASE("a flow input replaying a capture counts each datagram it refuses in packet_errors", "[flow][netflow][sflow][file]")
{
    // each capture is read as the other kind of flow, so every datagram in it is refused
    std::string capture, flow_type;
    SECTION("sFlow read as NetFlow")
    {
        capture = "tests/fixtures/sflow_keyed.pcap";
        flow_type = "netflow";
    }
    SECTION("NetFlow read as sFlow")
    {
        capture = "tests/fixtures/nf5.pcap";
        flow_type = "sflow";
    }
    auto datagrams = udp_datagrams(capture);
    REQUIRE(datagrams > 0);

    FlowInputStream stream{"flow-refused-" + flow_type};
    stream.config_set("pcap_file", capture);
    stream.config_set("flow_type", flow_type);
    CHECK_NOTHROW(stream.start());
    CHECK_NOTHROW(stream.stop());

    nlohmann::json j;
    stream.info_json(j);
    CHECK(j["flow"]["packet_errors"] == datagrams);
}

TEST_CASE("a NetFlow v5 datagram's sampling interval is the sampling rate of each of its flows", "[flow][netflow][sampling]")
{
    // the field's top 2 bits are the sampling mode, and the other 14 the interval
    uint16_t field{0};
    uint32_t rate{0};
    SECTION("1 in 1000, deterministic")
    {
        field = 0x4000 | 1000;
        rate = 1000;
    }
    SECTION("1 in 16383, random, the largest interval the field holds")
    {
        field = 0x8000 | 0x3fff;
        rate = 16383;
    }
    SECTION("an interval sent without a mode")
    {
        field = 100;
        rate = 100;
    }
    SECTION("no interval: the rate is unknown")
    {
        field = 0x4000;
        rate = 0;
    }
    NFSample sample;
    REQUIRE(decode_datagram(netflow_v5_message(field, 2), "netflow-v5-sampling", sample));
    REQUIRE(sample.flows.size() == 2);
    for (const auto &flow : sample.flows) {
        CHECK(flow.sampling_rate == rate);
        CHECK(flow.flow_packets == 3);
        CHECK(flow.flow_octets == 100);
    }
}

TEST_CASE("a NetFlow v9 record's sampling interval is its sampling rate", "[flow][netflow][sampling]")
{
    uint16_t field{0};
    SECTION("SAMPLING_INTERVAL")
    {
        field = SAMPLING_INTERVAL;
    }
    SECTION("FLOW_SAMPLER_RANDOM_INTERVAL")
    {
        field = SAMPLER_RANDOM_INTERVAL;
    }
    auto template_set = flow_set(0, template_record(256, {{SOURCE_IPV4_ADDRESS, 4}, {field, 4}}));
    Bytes record{192, 0, 2, 1};
    append_32(record, 1000);
    NFSample sample;
    REQUIRE(decode_datagram(netflow_v9_message(2, concatenate({template_set, flow_set(256, record)})), "netflow-v9-sampling-" + std::to_string(field), sample));
    REQUIRE(sample.flows.size() == 1);
    CHECK(sample.flows[0].sampling_rate == 1000);
}

TEST_CASE("an IPFIX record's sampling fields give its sampling rate", "[flow][netflow][ipfix][sampling]")
{
    Fields fields{{SOURCE_IPV4_ADDRESS, 4}};
    Bytes record{192, 0, 2, 1};
    uint32_t rate{0};
    std::string listener;
    SECTION("samplingInterval")
    {
        fields.emplace_back(SAMPLING_INTERVAL, 4);
        append_32(record, 1000);
        rate = 1000;
        listener = "ipfix-sampling-interval";
    }
    SECTION("samplingInterval in 2 bytes, which RFC 7011 section 6.2 allows")
    {
        fields.emplace_back(SAMPLING_INTERVAL, 2);
        append_16(record, 1000);
        rate = 1000;
        listener = "ipfix-sampling-interval-2";
    }
    SECTION("samplerRandomInterval")
    {
        fields.emplace_back(SAMPLER_RANDOM_INTERVAL, 4);
        append_32(record, 1000);
        rate = 1000;
        listener = "ipfix-sampler-random-interval";
    }
    SECTION("samplingPacketInterval and samplingPacketSpace: 1 packet taken, then 999 skipped")
    {
        fields.emplace_back(SAMPLING_PACKET_INTERVAL, 4);
        fields.emplace_back(SAMPLING_PACKET_SPACE, 4);
        append_32(record, 1);
        append_32(record, 999);
        rate = 1000;
        listener = "ipfix-sampling-packet-interval";
    }
    SECTION("samplingPacketInterval and samplingPacketSpace: 2 packets taken, then 198 skipped")
    {
        fields.emplace_back(SAMPLING_PACKET_INTERVAL, 4);
        fields.emplace_back(SAMPLING_PACKET_SPACE, 4);
        append_32(record, 2);
        append_32(record, 198);
        rate = 100;
        listener = "ipfix-sampling-packet-interval-2";
    }
    SECTION("samplingPacketInterval and samplingPacketSpace that do not divide: 1 in 500.5 rounds to 1 in 501")
    {
        fields.emplace_back(SAMPLING_PACKET_INTERVAL, 4);
        fields.emplace_back(SAMPLING_PACKET_SPACE, 4);
        append_32(record, 2);
        append_32(record, 999);
        rate = 501;
        listener = "ipfix-sampling-packet-interval-rounded";
    }
    SECTION("samplingProbability")
    {
        fields.emplace_back(SAMPLING_PROBABILITY, 8);
        append_double(record, 0.001);
        rate = 1000;
        listener = "ipfix-sampling-probability";
    }
    SECTION("samplingProbability in 4 bytes, which RFC 7011 section 6.2 allows")
    {
        fields.emplace_back(SAMPLING_PROBABILITY, 4);
        append_float(record, 0.01f);
        rate = 100;
        listener = "ipfix-sampling-probability-4";
    }
    SECTION("samplingProbability of 1 in 3 in 4 bytes, whose inverse is just under 3")
    {
        fields.emplace_back(SAMPLING_PROBABILITY, 4);
        append_float(record, 1.0f / 3);
        rate = 3;
        listener = "ipfix-sampling-probability-third";
    }
    SECTION("samplingInterval with samplingPacketInterval and samplingPacketSpace: samplingInterval wins")
    {
        fields.emplace_back(SAMPLING_PACKET_INTERVAL, 4);
        fields.emplace_back(SAMPLING_PACKET_SPACE, 4);
        fields.emplace_back(SAMPLING_INTERVAL, 4);
        append_32(record, 1);
        append_32(record, 99);
        append_32(record, 1000);
        rate = 1000;
        listener = "ipfix-sampling-interval-first";
    }
    SECTION("samplingPacketInterval without samplingPacketSpace: the rate is unknown")
    {
        fields.emplace_back(SAMPLING_PACKET_INTERVAL, 4);
        append_32(record, 1000);
        listener = "ipfix-sampling-packet-interval-alone";
    }
    SECTION("samplingInterval then samplerRandomInterval 0: the 0 is ignored")
    {
        fields.emplace_back(SAMPLING_INTERVAL, 4);
        fields.emplace_back(SAMPLER_RANDOM_INTERVAL, 4);
        append_32(record, 1000);
        append_32(record, 0);
        rate = 1000;
        listener = "ipfix-sampling-interval-then-0";
    }
    SECTION("samplingInterval then a shorter samplerRandomInterval: the second wins")
    {
        fields.emplace_back(SAMPLING_INTERVAL, 4);
        fields.emplace_back(SAMPLER_RANDOM_INTERVAL, 2);
        append_32(record, 1000);
        append_16(record, 7);
        rate = 7;
        listener = "ipfix-sampling-interval-then-shorter";
    }
    SECTION("samplingInterval in 8 bytes, too large for a 32-bit rate: the rate is unknown")
    {
        fields.emplace_back(SAMPLING_INTERVAL, 8);
        append_64(record, 0x1000003e8);
        listener = "ipfix-sampling-interval-over-32-bits";
    }
    SECTION("samplingPacketSpace in 8 bytes, too large for 32 bits: the space is ignored, so the rate is unknown")
    {
        fields.emplace_back(SAMPLING_PACKET_INTERVAL, 4);
        fields.emplace_back(SAMPLING_PACKET_SPACE, 8);
        append_32(record, 1);
        append_64(record, 0x1000003e7);
        listener = "ipfix-sampling-packet-space-over-32-bits";
    }
    SECTION("samplingPacketSpace 0: every packet is sampled")
    {
        fields.emplace_back(SAMPLING_PACKET_INTERVAL, 4);
        fields.emplace_back(SAMPLING_PACKET_SPACE, 4);
        append_32(record, 5);
        append_32(record, 0);
        rate = 1;
        listener = "ipfix-sampling-packet-space-0";
    }
    SECTION("samplingInterval longer than 8 bytes: the rate is unknown")
    {
        fields.emplace_back(SAMPLING_INTERVAL, 16);
        append_64(record, 0);
        append_64(record, 1000);
        listener = "ipfix-sampling-interval-16";
    }
    SECTION("no sampling field: the rate is unknown")
    {
        listener = "ipfix-sampling-none";
    }
    SECTION("samplingInterval 0: the rate is unknown")
    {
        fields.emplace_back(SAMPLING_INTERVAL, 4);
        append_32(record, 0);
        listener = "ipfix-sampling-interval-0";
    }
    SECTION("samplingPacketInterval 0: the rate is unknown")
    {
        fields.emplace_back(SAMPLING_PACKET_INTERVAL, 4);
        fields.emplace_back(SAMPLING_PACKET_SPACE, 4);
        append_32(record, 0);
        append_32(record, 999);
        listener = "ipfix-sampling-packet-interval-0";
    }
    SECTION("samplingProbability 0: the rate is unknown")
    {
        fields.emplace_back(SAMPLING_PROBABILITY, 8);
        append_double(record, 0);
        listener = "ipfix-sampling-probability-0";
    }
    SECTION("samplingProbability above 1: the rate is unknown")
    {
        fields.emplace_back(SAMPLING_PROBABILITY, 8);
        append_double(record, 2);
        listener = "ipfix-sampling-probability-2";
    }
    SECTION("samplingProbability not a number: the rate is unknown")
    {
        fields.emplace_back(SAMPLING_PROBABILITY, 8);
        append_double(record, std::numeric_limits<double>::quiet_NaN());
        listener = "ipfix-sampling-probability-nan";
    }
    SECTION("samplingPacketSpace too large for a 32-bit rate: the rate is unknown")
    {
        fields.emplace_back(SAMPLING_PACKET_INTERVAL, 4);
        fields.emplace_back(SAMPLING_PACKET_SPACE, 4);
        append_32(record, 1);
        append_32(record, 0xffffffff);
        listener = "ipfix-sampling-packet-space-max";
    }
    SECTION("samplingProbability then samplingProbability 0: the 0 is ignored")
    {
        fields.emplace_back(SAMPLING_PROBABILITY, 8);
        fields.emplace_back(SAMPLING_PROBABILITY, 8);
        append_double(record, 0.001);
        append_double(record, 0);
        rate = 1000;
        listener = "ipfix-sampling-probability-then-0";
    }
    SECTION("samplingProbability then samplingProbability in 2 bytes: the second is ignored")
    {
        fields.emplace_back(SAMPLING_PROBABILITY, 8);
        fields.emplace_back(SAMPLING_PROBABILITY, 2);
        append_double(record, 0.001);
        append_16(record, 0x3c00);
        rate = 1000;
        listener = "ipfix-sampling-probability-then-2-bytes";
    }
    SECTION("samplingProbability then a negative samplingProbability: the second is ignored")
    {
        fields.emplace_back(SAMPLING_PROBABILITY, 8);
        fields.emplace_back(SAMPLING_PROBABILITY, 8);
        append_double(record, 0.001);
        append_double(record, -0.5);
        rate = 1000;
        listener = "ipfix-sampling-probability-then-negative";
    }
    SECTION("samplingProbability then one too small for a 32-bit rate: the second is ignored")
    {
        fields.emplace_back(SAMPLING_PROBABILITY, 8);
        fields.emplace_back(SAMPLING_PROBABILITY, 8);
        append_double(record, 0.001);
        append_double(record, 1e-12);
        rate = 1000;
        listener = "ipfix-sampling-probability-then-tiny";
    }
    SECTION("samplingPacketInterval and samplingPacketSpace too large for a 32-bit rate: samplingProbability gives the rate")
    {
        fields.emplace_back(SAMPLING_PACKET_INTERVAL, 4);
        fields.emplace_back(SAMPLING_PACKET_SPACE, 4);
        fields.emplace_back(SAMPLING_PROBABILITY, 8);
        append_32(record, 1);
        append_32(record, 0xffffffff);
        append_double(record, 0.001);
        rate = 1000;
        listener = "ipfix-sampling-packet-space-max-then-probability";
    }
    SECTION("samplingProbability too small for a 32-bit rate: the rate is unknown")
    {
        fields.emplace_back(SAMPLING_PROBABILITY, 8);
        append_double(record, 1e-12);
        listener = "ipfix-sampling-probability-tiny";
    }
    NFSample sample;
    REQUIRE(decode_ipfix(fields, record, listener, sample));
    REQUIRE(sample.flows.size() == 1);
    CHECK(sample.flows[0].sampling_rate == rate);
}

TEST_CASE("a NetFlow v9 record's sampling interval 0 after another is ignored", "[flow][netflow][sampling]")
{
    auto template_set = flow_set(0, template_record(256, {{SAMPLING_INTERVAL, 4}, {SAMPLER_RANDOM_INTERVAL, 4}}));
    Bytes record;
    append_32(record, 1000);
    append_32(record, 0);
    NFSample sample;
    REQUIRE(decode_datagram(netflow_v9_message(2, concatenate({template_set, flow_set(256, record)})), "netflow-v9-sampling-then-0", sample));
    REQUIRE(sample.flows.size() == 1);
    CHECK(sample.flows[0].sampling_rate == 1000);
}

TEST_CASE("a NetFlow v9 or IPFIX count sent twice takes its last value", "[flow][netflow][ipfix]")
{
    // the second, shorter, field must not leave bytes of the first behind
    Fields fields{{OCTET_DELTA_COUNT, 4}, {OCTET_DELTA_COUNT, 1}};
    Bytes record;
    append_32(record, 0x1234);
    record.push_back(0x56);
    NFSample sample;
    SECTION("IPFIX")
    {
        REQUIRE(decode_ipfix(fields, record, "ipfix-count-twice", sample));
    }
    SECTION("NetFlow v9")
    {
        auto template_set = flow_set(0, template_record(256, fields));
        REQUIRE(decode_datagram(netflow_v9_message(2, concatenate({template_set, flow_set(256, record)})), "netflow-v9-count-twice", sample));
    }
    REQUIRE(sample.flows.size() == 1);
    CHECK(sample.flows[0].flow_octets == 0x56);
}

TEST_CASE("NetFlow v9 and IPFIX byte and packet counts keep all 8 bytes", "[flow][netflow][ipfix]")
{
    // more than 32 bits can hold
    constexpr uint64_t octets = 0x100000001ULL * 1000;
    constexpr uint64_t packets = 0x100000002ULL;
    Fields fields{{OCTET_DELTA_COUNT, 8}, {PACKET_DELTA_COUNT, 8}};
    Bytes record;
    append_64(record, octets);
    append_64(record, packets);
    NFSample sample;
    SECTION("IPFIX")
    {
        REQUIRE(decode_ipfix(fields, record, "ipfix-64-bit-counts", sample));
    }
    SECTION("NetFlow v9")
    {
        auto template_set = flow_set(0, template_record(256, fields));
        REQUIRE(decode_datagram(netflow_v9_message(2, concatenate({template_set, flow_set(256, record)})), "netflow-v9-64-bit-counts", sample));
    }
    REQUIRE(sample.flows.size() == 1);
    CHECK(sample.flows[0].flow_octets == octets);
    CHECK(sample.flows[0].flow_packets == packets);
}

TEST_CASE("a NetFlow or IPFIX datagram that is refused says why", "[flow][netflow][ipfix][datagrams]")
{
    Bytes datagram;
    auto expected = DecodeFailure::Malformed;
    auto v5 = netflow_v5_message(0, 2);
    SECTION("no datagram at all")
    {
        expected = DecodeFailure::Truncated;
    }
    SECTION("sFlow v5, whose version is read as 0")
    {
        datagram = {0, 0, 0, 5, 0, 0, 0, 1};
        expected = DecodeFailure::UnsupportedVersion;
    }
    SECTION("NetFlow v5 shorter than its header")
    {
        datagram = Bytes(v5.begin(), v5.begin() + 20);
        expected = DecodeFailure::Truncated;
    }
    SECTION("NetFlow v5 shorter than its flows")
    {
        datagram = Bytes(v5.begin(), v5.end() - 1);
        expected = DecodeFailure::Truncated;
    }
    SECTION("NetFlow v5 longer than its flows")
    {
        datagram = v5;
        datagram.push_back(0);
    }
    SECTION("NetFlow v5 with more flows than a datagram holds")
    {
        datagram = v5;
        datagram[2] = 0xff;
    }
    SECTION("NetFlow v9 that ends after its header, with a record declared")
    {
        datagram = netflow_v9_message(1, {});
        expected = DecodeFailure::Truncated;
    }
    SECTION("NetFlow v9 with a flowset longer than what is left")
    {
        datagram = netflow_v9_message(1, {1, 0, 0, 8, 0, 0});
        expected = DecodeFailure::Truncated;
    }
    SECTION("NetFlow v9 with a flowset header cut off")
    {
        datagram = netflow_v9_message(1, {1, 0, 0});
        expected = DecodeFailure::Truncated;
    }
    SECTION("NetFlow v9 with a flowset shorter than its header")
    {
        datagram = netflow_v9_message(1, {1, 0, 0, 0});
    }
    SECTION("IPFIX shorter than its header")
    {
        datagram = {0, 10, 0, 0};
        expected = DecodeFailure::Truncated;
    }
    SECTION("IPFIX with a set longer than what is left")
    {
        datagram = ipfix_message({1, 0, 0, 8, 0, 0});
        expected = DecodeFailure::Truncated;
    }
    SECTION("IPFIX with a set shorter than its header")
    {
        datagram = ipfix_message({1, 0, 0, 0});
    }
    SECTION("IPFIX with a data set that does not follow its template")
    {
        datagram = ipfix_message(concatenate({flow_set(2, template_record(256, {{DATA_LINK_FRAME_SECTION, VARIABLE_LENGTH}})), flow_set(256, {9, 1})}));
    }
    NFSample sample;
    REQUIRE_FALSE(decode_datagram(datagram, "netflow-refused", sample));
    CHECK(sample.failure == expected);
}

TEST_CASE("a NetFlow v9 or IPFIX data set is counted as skipped until its template arrives", "[flow][netflow][ipfix][datagrams]")
{
    Bytes template_datagram, data_datagram;
    auto template_body = template_record(256, {{SOURCE_IPV4_ADDRESS, 4}});
    auto data_set = flow_set(256, {192, 0, 2, 1});
    std::string listener;
    SECTION("NetFlow v9")
    {
        listener = "netflow-v9-late-template";
        template_datagram = netflow_v9_message(1, flow_set(0, template_body));
        data_datagram = netflow_v9_message(2, concatenate({data_set, data_set}));
    }
    SECTION("IPFIX")
    {
        listener = "ipfix-late-template";
        template_datagram = ipfix_message(flow_set(2, template_body));
        data_datagram = ipfix_message(concatenate({data_set, data_set}));
    }
    NFSample before, with_template, after;
    // skipped, and not a failure
    CHECK(decode_datagram(data_datagram, listener, before));
    CHECK(before.sets_without_template == 2);
    CHECK(before.flows.empty());
    CHECK(decode_datagram(template_datagram, listener, with_template));
    CHECK(with_template.sets_without_template == 0);
    CHECK(decode_datagram(data_datagram, listener, after));
    CHECK(after.sets_without_template == 0);
    CHECK(after.flows.size() == 2);
}

TEST_CASE("a flow input reports each datagram it refuses, with its exporter and why", "[flow][sflow][netflow][udp][datagrams]")
{
    std::string flow_type;
    uint64_t port{0};
    std::vector<Bytes> datagrams;
    std::vector<std::pair<std::string, DecodeFailure>> expected;
    // sFlow v5 from the agent 192.0.2.7 (sub-agent 0), up to its sequence number
    const Bytes agent{0, 0, 0, 5, 0, 0, 0, 1, 192, 0, 2, 7, 0, 0, 0, 0};
    SECTION("sFlow")
    {
        flow_type = "sflow";
        port = 6352;
        datagrams = {
            // NetFlow v5
            netflow_v5_message(0, 1),
            // cut off in the agent address
            Bytes(agent.begin(), agent.begin() + 8),
            // cut off after it
            agent,
            // a flow sample whose data is not as long as it says
            concatenate({agent, {0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 4}, Bytes(32, 0)}),
        };
        expected = {
            {"127.0.0.1", DecodeFailure::UnsupportedVersion},
            {"127.0.0.1", DecodeFailure::Truncated},
            {"192.0.2.7", DecodeFailure::Truncated},
            {"192.0.2.7", DecodeFailure::Malformed},
        };
    }
    SECTION("NetFlow")
    {
        flow_type = "netflow";
        port = 6353;
        datagrams = {
            // sFlow
            agent,
            // a set skipped for want of a template, then a set that is cut off
            netflow_v9_message(2, concatenate({flow_set(300, {1, 2, 3, 4}), {1, 0, 0, 8}})),
        };
        expected = {
            {"127.0.0.1", DecodeFailure::UnsupportedVersion},
            {"127.0.0.1", DecodeFailure::Truncated},
        };
    }

    FlowInputStream stream{"flow-refused-udp-" + flow_type};
    stream.config_set("flow_type", flow_type);
    stream.config_set("bind", "127.0.0.1");
    stream.config_set("port", port);
    std::mutex failed_mutex;
    std::condition_variable arrived;
    std::vector<FailedDatagram> failed;
    auto proxy = static_cast<FlowInputEventProxy *>(stream.add_event_proxy(visor::Configurable()));
    CHECK(proxy->consumer_count() == 0);
    proxy->failed_datagram_signal.connect([&](const FailedDatagram &datagram) {
        {
            std::lock_guard lock(failed_mutex);
            failed.push_back(datagram);
        }
        arrived.notify_all();
    });
    CHECK(proxy->consumer_count() == 1);

    sockaddr_in to{};
    REQUIRE(uv_ip4_addr("127.0.0.1", static_cast<int>(port), &to) == 0);
    REQUIRE_NOTHROW(stream.start());
    for (const auto &datagram : datagrams) {
        std::vector<char> bytes(datagram.begin(), datagram.end());
        send_datagram(bytes, reinterpret_cast<const sockaddr &>(to));
    }
    {
        std::unique_lock lock(failed_mutex);
        CHECK(arrived.wait_for(lock, std::chrono::seconds(2), [&] { return failed.size() == expected.size(); }));
    }
    CHECK_NOTHROW(stream.stop());

    nlohmann::json j;
    stream.info_json(j);
    CHECK(j["flow"]["packet_errors"] == expected.size());

    std::lock_guard lock(failed_mutex);
    REQUIRE(failed.size() == expected.size());
    for (size_t i = 0; i < expected.size(); ++i) {
        INFO("datagram " << i);
        CHECK(failed[i].exporter == expected[i].first);
        CHECK(failed[i].failure == expected[i].second);
    }
    CHECK(failed.back().sets_without_template == (flow_type == "netflow" ? 1 : 0));
}
