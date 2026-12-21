#ifdef __GNUC__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma clang diagnostic ignored "-Wc99-extensions"
#pragma clang diagnostic ignored "-Wrange-loop-analysis"
#endif
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/PcapFileDevice.h>
#include <pcapplusplus/ProtocolType.h>
#include <pcapplusplus/UdpLayer.h>
#include <catch2/catch_test_macros.hpp>
#include <frequent_items_sketch.hpp>
#ifdef __GNUC__
#pragma GCC diagnostic pop
#pragma GCC diagnostic ignored "-Wold-style-cast"
#endif

#ifdef _WIN32
#include <winsock2.h>
#else
#include <netinet/in.h>
#endif

#include "PcapInputStream.h"


TEST_CASE("Top K Src Ports", "[pcap][ipv4][topk][dns][udp]")
{

    pcpp::IFileReaderDevice *reader = pcpp::IFileReaderDevice::getReader("tests/fixtures/dns_ipv4_udp.pcap");

    CHECK(reader->open());

    pcpp::RawPacket rawPacket;

    datasketches::frequent_items_sketch<uint16_t> sketch(3);

    while (reader->getNextPacket(rawPacket)) {
        pcpp::Packet dnsRequest(&rawPacket);
        if (dnsRequest.isPacketOfType(pcpp::UDP)) {
            pcpp::UdpLayer *udpLayer = dnsRequest.getLayerOfType<pcpp::UdpLayer>();
            sketch.update(htons(udpLayer->getUdpHeader()->portSrc));
        }
    }

    reader->close();
    delete reader;

    auto items = sketch.get_frequent_items(datasketches::frequent_items_error_type::NO_FALSE_NEGATIVES);
    CHECK(items.size() == 5);
    CHECK(53000 == items[0].get_item());
    CHECK(70 == (int) items[0].get_estimate());

}

TEST_CASE("A TCP connection's latest packet time", "[pcap][tcp]")
{
    pcpp::ConnectionData connection;
    connection.startTime = {1567706433, 255671};

    SECTION("on the packet that opened the connection, which leaves endTime unset")
    {
        auto latest = visor::input::pcap::tcp_latest_packet_time(connection);
        CHECK(latest.tv_sec == 1567706433);
        CHECK(latest.tv_usec == 255671);
    }

    SECTION("from the next packet on")
    {
        connection.endTime = {1567706433, 255866};
        auto latest = visor::input::pcap::tcp_latest_packet_time(connection);
        CHECK(latest.tv_sec == 1567706433);
        CHECK(latest.tv_usec == 255866);
    }

    SECTION("from a next packet in a later second")
    {
        connection.endTime = {1567706434, 100};
        auto latest = visor::input::pcap::tcp_latest_packet_time(connection);
        CHECK(latest.tv_sec == 1567706434);
        CHECK(latest.tv_usec == 100);
    }

    SECTION("when the next packet's time is earlier than the first's")
    {
        connection.endTime = {1567706432, 999999};
        auto latest = visor::input::pcap::tcp_latest_packet_time(connection);
        CHECK(latest.tv_sec == 1567706433);
        CHECK(latest.tv_usec == 255671);
    }
}

TEST_CASE("TCP data comes with the direction of the side that sent it", "[pcap][tcp]")
{
    using visor::input::pcap::PacketDirection;
    // the host answers a query, and the tail of its reply, out of order, comes out with the client's next query
    visor::input::pcap::PcapInputStream stream{"pcap-test"};
    stream.config_set("pcap_file", "tests/fixtures/dns_ipv4_tcp_reordered_reply.pcap");
    stream.config_set("bpf", "");
    stream.config_set("host_spec", "127.0.0.2/32");
    stream.parse_host_spec();

    visor::Config filter;
    auto proxy = static_cast<visor::input::pcap::PcapInputEventProxy *>(stream.add_event_proxy(filter));
    std::vector<std::pair<int8_t, PacketDirection>> deliveries;
    proxy->tcp_message_ready_signal.connect([&deliveries](int8_t side, const pcpp::TcpStreamData &, PacketDirection dir) {
        deliveries.emplace_back(side, dir);
    });

    stream.start();
    stream.stop();

    // side 0 is the client, which opened the connection
    REQUIRE(deliveries.size() == 6);
    for (const auto &[side, dir] : deliveries) {
        CHECK(dir == (side == 0 ? PacketDirection::toHost : PacketDirection::fromHost));
    }
}
