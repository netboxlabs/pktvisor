#ifdef __GNUC__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma clang diagnostic ignored "-Wc99-extensions"
#endif
#include <pcapplusplus/EthLayer.h>
#include <pcapplusplus/IPv4Layer.h>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/PayloadLayer.h>
#include <pcapplusplus/PcapFileDevice.h>
#include <pcapplusplus/TcpLayer.h>
#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_test_visor.hpp>
#ifdef __GNUC__
#pragma GCC diagnostic pop
#endif

#include "PcapInputStream.h"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <functional>
#include <future>
#include <memory>
#include <random>
#include <system_error>
#include <thread>

#ifdef _WIN32
#include <winsock2.h>
#else
#include <arpa/inet.h>
#endif

using namespace visor::input::pcap;
using namespace std::chrono_literals;

namespace {

// A capture of three TCP connections from 10.0.0.1 to 10.0.0.2:53, each a SYN and then a data packet: at 0 s, 1 s
// and 40 s. The third connection's SYN closes the first two, which have been idle longer than the input's TCP
// timeout, and the third connection is still open when the file ends.
std::string write_tcp_capture()
{
    auto name = "pktvisor-replay-locks-" + std::to_string(std::random_device{}()) + ".pcap";
    auto path = (std::filesystem::temp_directory_path() / name).string();
    pcpp::PcapFileWriterDevice writer(path, pcpp::LINKTYPE_ETHERNET);
    REQUIRE(writer.open());
    const uint8_t data[] = {0, 1, 2, 3};
    auto write = [&](uint16_t port, timespec stamp, bool syn) {
        pcpp::Packet packet(100);
        packet.addLayer(new pcpp::EthLayer(pcpp::MacAddress("00:00:00:00:00:01"), pcpp::MacAddress("00:00:00:00:00:02"), PCPP_ETHERTYPE_IP), true);
        auto ip = new pcpp::IPv4Layer(pcpp::IPv4Address("10.0.0.1"), pcpp::IPv4Address("10.0.0.2"));
        ip->getIPv4Header()->timeToLive = 64;
        packet.addLayer(ip, true);
        auto tcp = new pcpp::TcpLayer(port, 53);
        tcp->getTcpHeader()->sequenceNumber = htonl(syn ? 1000 : 1001);
        if (syn) {
            tcp->getTcpHeader()->synFlag = 1;
        } else {
            tcp->getTcpHeader()->ackFlag = 1;
            tcp->getTcpHeader()->pshFlag = 1;
        }
        packet.addLayer(tcp, true);
        if (!syn) {
            packet.addLayer(new pcpp::PayloadLayer(data, sizeof(data)), true);
        }
        packet.computeCalculateFields();
        packet.getRawPacket()->setPacketTimeStamp(stamp);
        REQUIRE(writer.writePacket(*packet.getRawPacket()));
    };
    for (auto [port, sec] : {std::pair<uint16_t, time_t>{40000, 0}, {40001, 1}, {40002, 40}}) {
        write(port, timespec{sec, 0}, true);
        write(port, timespec{sec, 1000}, false);
    }
    writer.close();
    return path;
}

// The input, with a view of its lock
class TestStream : public PcapInputStream
{
public:
    using PcapInputStream::PcapInputStream;
    int writers_waiting() const
    {
        return _input_mutex.writers_waiting();
    }
};

// Replays the capture on another thread. The first time an event the connect function hooks is delivered, a writer
// starts waiting for the input's lock, as a policy change does, and the callback returns once it waits. Says whether
// the replay hung: a replay that holds the lock shared and takes it again hangs behind a waiting writer.
bool replay_hangs_behind_writer(std::function<void(PcapInputEventProxy &, std::function<void()>)> connect)
{
    struct State {
        TestStream stream{"pcap-test"};
        std::atomic<bool> writer_started{false};
        std::atomic<bool> writer_waited{false};
        std::thread writer;
    };
    auto state = std::make_shared<State>();
    auto capture = write_tcp_capture();
    state->stream.config_set("pcap_file", capture);
    state->stream.config_set("bpf", "");
    state->stream.config_set("host_spec", "10.0.0.0/24");
    state->stream.parse_host_spec();

    visor::Config filter;
    auto proxy = static_cast<PcapInputEventProxy *>(state->stream.add_event_proxy(filter));
    // the stream holds the proxy, which holds this callback, so it must not hold the state itself
    connect(*proxy, [s = state.get()] {
        if (!s->writer_started.exchange(true)) {
            s->writer = std::thread([s] { s->stream.wait_for_events_in_progress(); });
            // the delivery holds the lock shared, so the writer waits until this returns
            auto deadline = std::chrono::steady_clock::now() + 5s;
            while (s->stream.writers_waiting() == 0 && std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(1ms);
            }
            s->writer_waited = s->stream.writers_waiting() > 0;
        }
    });

    std::promise<void> promise;
    auto replayed = promise.get_future();
    std::thread replay([state, promise = std::move(promise)]() mutable {
        try {
            state->stream.start();
            state->stream.stop();
            promise.set_value();
        } catch (...) {
            promise.set_exception(std::current_exception());
        }
    });
    std::error_code ignored;
    if (replayed.wait_for(10s) == std::future_status::timeout) {
        // Its threads stay blocked, using the state, so it is never destroyed: destroying a thread that has not been
        // joined would end the test run.
        static_cast<void>(new std::shared_ptr<State>(state));
        replay.detach();
        std::filesystem::remove(capture, ignored);
        return true;
    }
    replay.join();
    std::filesystem::remove(capture, ignored);
    if (state->writer.joinable()) {
        state->writer.join();
    }
    replayed.get();
    REQUIRE(state->writer_started.load());
    REQUIRE(state->writer_waited.load());
    return false;
}

}

TEST_CASE("A pcap file replay does not hang behind a policy change at its first packet", "[pcap][lock]")
{
    CHECK_FALSE(replay_hangs_behind_writer([](PcapInputEventProxy &proxy, std::function<void()> hook) {
        proxy.start_tstamp_signal.connect([hook](timespec) { hook(); });
    }));
}

TEST_CASE("A pcap file replay does not hang behind a policy change while it closes idle TCP connections", "[pcap][lock]")
{
    CHECK_FALSE(replay_hangs_behind_writer([](PcapInputEventProxy &proxy, std::function<void()> hook) {
        proxy.tcp_connection_end_signal.connect([hook](const pcpp::ConnectionData &, pcpp::TcpReassembly::ConnectionEndReason) { hook(); });
    }));
}

TEST_CASE("A pcap file replay does not hang behind a policy change at its end", "[pcap][lock]")
{
    CHECK_FALSE(replay_hangs_behind_writer([](PcapInputEventProxy &proxy, std::function<void()> hook) {
        proxy.end_tstamp_signal.connect([hook](timespec) { hook(); });
    }));
}
