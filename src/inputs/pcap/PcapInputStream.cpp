/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#include "PcapInputStream.h"
#include "NetworkInterfaceScan.h"
#include "ThreadName.h"
#include "VisorTcpLayer.h"
#include <pcap.h>
#include <timer.hpp>
#ifdef __GNUC__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#pragma GCC diagnostic ignored "-Wold-style-cast"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wzero-as-null-pointer-constant"
#pragma clang diagnostic ignored "-Wc99-extensions"
#endif
#include <pcapplusplus/DnsLayer.h> // used only for mock generator
#include <pcapplusplus/EthLayer.h>
#include <pcapplusplus/IPv4Layer.h>
#include <pcapplusplus/IPv6Layer.h>
#include <pcapplusplus/Logger.h>
#include <pcapplusplus/PacketUtils.h>
#include <pcapplusplus/PcapFileDevice.h>
#include <pcapplusplus/PcapFilter.h>
#include <pcapplusplus/SystemUtils.h>
#ifdef __GNUC__
#pragma GCC diagnostic pop
#endif
#include <assert.h>
#include <cstdint>
#include <pcapplusplus/IpUtils.h>
#include <sstream>
#include <utility>
#include <vector>

using namespace std::chrono;

namespace visor::input::pcap {

void add_tcp_side_layers(pcpp::Packet &packet, const pcpp::ConnectionData &connection, int8_t side)
{
    bool first_side = (side == 0);
    const auto &src = first_side ? connection.srcIP : connection.dstIP;
    const auto &dst = first_side ? connection.dstIP : connection.srcIP;
    if (src.isIPv4()) {
        packet.addLayer(new pcpp::IPv4Layer(src.getIPv4(), dst.getIPv4()), true);
    } else {
        packet.addLayer(new pcpp::IPv6Layer(src.getIPv6(), dst.getIPv6()), true);
    }
    packet.addLayer(new pcpp::TcpLayer(first_side ? connection.srcPort : connection.dstPort, first_side ? connection.dstPort : connection.srcPort), true);
}

// a BPF filter the capture refused: one that compiles for no capture is the config's, which the admin API answers
// 422; one that fails only for this capture, such as for its link type, is the host's
[[noreturn]] static void refuse_bpf(const std::string &filter, const char *msg)
{
    if (!pcpp::BPFStringFilter(filter).verifyFilter()) {
        throw ConfigException(fmt::format("bpf \"{}\" is not a valid filter", filter));
    }
    throw PcapException(msg);
}

// static callbacks for PcapPlusPlus
static void _tcp_message_ready_cb(int8_t side, const pcpp::TcpStreamData &tcpData, void *cookie)
{
    auto stream = static_cast<PcapInputStream *>(cookie);
    stream->tcp_message_ready(side, tcpData);
}

static void _tcp_connection_start_cb(const pcpp::ConnectionData &connectionData, void *cookie)
{
    auto stream = static_cast<PcapInputStream *>(cookie);
    stream->tcp_connection_start(connectionData);
}

static void _tcp_connection_end_cb(const pcpp::ConnectionData &connectionData, pcpp::TcpReassembly::ConnectionEndReason reason, void *cookie)
{
    auto stream = static_cast<PcapInputStream *>(cookie);
    stream->tcp_connection_end(connectionData, reason);
}

static void _packet_arrives_cb(pcpp::RawPacket *rawPacket, [[maybe_unused]] pcpp::PcapLiveDevice *dev, void *cookie)
{
    auto stream = static_cast<PcapInputStream *>(cookie);
    stream->process_raw_packet(rawPacket);
}

static void _pcap_stats_update(pcpp::IPcapDevice::PcapStats &stats, void *cookie)
{
    // NOTE this is called from a different thread than the packet and tcp callbacks!
    // We could avoid this by retrieving the stats manually ourselves in the same thread
    auto stream = static_cast<PcapInputStream *>(cookie);
    stream->process_pcap_stats(stats);
}

PcapInputStream::PcapInputStream(const std::string &name)
    : visor::InputStream(name)
    , _lru_list(std::make_unique<LRUList<uint32_t, timeval>>(DEFAULT_LRULIST_SIZE))
    , _pcapDevice(nullptr)
    , _tcp_reassembly(_tcp_message_ready_cb,
          this,
          _tcp_connection_start_cb,
          _tcp_connection_end_cb,
          pcpp::TcpReassemblyConfiguration(true, 1, 1000, 50))
{
    pcpp::Logger::getInstance().suppressLogs();
}

PcapInputStream::~PcapInputStream()
{
}

void PcapInputStream::start()
{

    if (_running) {
        return;
    }

    validate_configs(_config_defs);

    if (config_exists("tcp_packet_reassembly_cache_limit")) {
        auto limit = config_get<uint64_t>("tcp_packet_reassembly_cache_limit");
        _lru_list = std::make_unique<LRUList<uint32_t, timeval>>(limit);
    }
    if (config_exists("pcap_file")) {
        // read from pcap file. this is a special case from a command line utility
        if (!config_exists("bpf")) {
            config_set("bpf", "");
        }
        _pcapFile = true;
        // note, parse_host_spec should be called manually by now (in CLI)
        _running = true;
        _open_pcap(config_get<std::string>("pcap_file"), config_get<std::string>("bpf"));
        return;
    }

    if (config_exists("debug") && config_get<bool>("debug")) {
        pcpp::Logger::getInstance().setAllModulesToLogLevel(pcpp::LogLevel::Debug);
    }

    _cur_pcap_source = PcapInputStream::DefaultPcapSource;

    if (config_exists("pcap_source")) {
        auto req_source = config_get<std::string>("pcap_source");
        if (req_source == "libpcap") {
            _cur_pcap_source = PcapSource::libpcap;
        } else if (req_source == "af_packet") {
#ifndef __linux__
            throw PcapException("af_packet is only available on linux");
#else
            _cur_pcap_source = PcapSource::af_packet;
#endif
        } else if (req_source == "mock") {
            _cur_pcap_source = PcapSource::mock;
        } else {
            throw ConfigException("unknown pcap source");
        }
    }

    try {
        parse_host_spec();
    } catch (const lib::utils::UtilsException &e) {
        // a host_spec entry that is not an address or a CIDR: the config's, which the admin API answers 422
        throw ConfigException(e.what());
    }

    std::string TARGET;
    pcpp::IPv4Address interfaceIP4;
    pcpp::IPv6Address interfaceIP6;
    if (_cur_pcap_source == PcapSource::libpcap || _cur_pcap_source == PcapSource::af_packet) {
        if (!config_exists("iface")) {
            throw ConfigException("no iface was specified for live capture");
        }
        if (!config_exists("bpf")) {
            config_set("bpf", "");
        }
        TARGET = config_get<std::string>("iface");
        if (TARGET == "auto") {
            TARGET = most_used_interface();
            if (TARGET.empty()) {
                throw PcapException("iface was set to 'auto' but no interface was found");
            }
            config_set("iface", TARGET);
        }
        // iface is an interface name or an address; parsing a name as an address throws
        if (pcpp::IPv4Address::isValidIPv4Address(TARGET)) {
            interfaceIP4 = pcpp::IPv4Address(TARGET);
        } else if (pcpp::IPv6Address::isValidIPv6Address(TARGET)) {
            interfaceIP6 = pcpp::IPv6Address(TARGET);
        }
    }
    std::string ifNameList = _get_interface_list();

    if (_cur_pcap_source == PcapSource::libpcap) {
        pcpp::PcapLiveDevice *pcapDevice;
        // extract pcap live device by interface name or IP address
        if (interfaceIP4 != pcpp::IPv4Address::Zero || interfaceIP6 != pcpp::IPv6Address::Zero) {
            if (interfaceIP4 != pcpp::IPv4Address::Zero) {
                pcapDevice = pcpp::PcapLiveDeviceList::getInstance().getDeviceByIp(interfaceIP4);
            } else {
                pcapDevice = pcpp::PcapLiveDeviceList::getInstance().getDeviceByIp(interfaceIP6);
            }
            if (pcapDevice == nullptr) {
                throw PcapException("Couldn't find interface by provided IP: " + TARGET);
            }
        } else {
            pcapDevice = pcpp::PcapLiveDeviceList::getInstance().getDeviceByName(TARGET);
            if (pcapDevice == nullptr) {
                throw PcapException(fmt::format("Couldn't find interface by provided name: \"{}\". Available interfaces: {}", TARGET, ifNameList));
            }
        }

        _pcapDevice = std::unique_ptr<pcpp::PcapLiveDevice>(pcapDevice->clone());

        _get_hosts_from_libpcap_iface();
        _open_libpcap_iface(config_get<std::string>("bpf"));
    } else if (_cur_pcap_source == PcapSource::af_packet) {
#ifndef __linux__
        assert(true);
#else
        _open_af_packet_iface(TARGET, config_get<std::string>("bpf"));
#endif
    } else if (_cur_pcap_source == PcapSource::mock) {
        _mock_generator_thread = std::make_unique<std::thread>([this] {
            while (_running) {
                _generate_mock_traffic();
                // 10 qps. could be configurable in future.
                std::this_thread::sleep_for(100ms);
            }
        });
    } else {
        assert(true);
    }

    _running = true;
}

std::string PcapInputStream::_get_interface_list() const
{
    // gather list of valid interfaces
    std::vector<std::string> ifNameListV;
    auto l = pcpp::PcapLiveDeviceList::getInstance().getPcapLiveDevicesList();
    for (const auto &ifd : l) {
#ifdef _WIN32
        ifNameListV.push_back(ifd->getName() + "(" + ifd->getDesc() + ")");
#else
        ifNameListV.push_back(ifd->getName());
#endif
    }
    std::string ifNameList = std::accumulate(std::begin(ifNameListV), std::end(ifNameListV), std::string(),
        [](std::string &ss, std::string &s) {
            return ss.empty() ? s : ss + "," + s;
        });
    return ifNameList;
}

void PcapInputStream::stop()
{
    if (!_running) {
        return;
    }

    if (!_pcapFile && _pcapDevice) {
        // stop capturing and close the live device
        _pcapDevice->clearFilter();
        _pcapDevice->stopCapture();
        _pcapDevice->close();
    }

#ifdef __linux__
    if (_af_device) {
        _af_device->stop_capture();
    }
#endif

    // close all connections which are still opened
    _tcp_reassembly.closeAllConnections();

    _running = false;

    if (_mock_generator_thread) {
        _mock_generator_thread->join();
        _mock_generator_thread.reset(nullptr);
    }
}

PacketDirection PcapInputStream::_get_direction(const pcpp::IPAddress &src, const pcpp::IPAddress &dst)
{
    if (src.isIPv4()) {
        if (lib::utils::match_subnet(_hostIPv4, dst.getIPv4().toInt()).has_value()) {
            return PacketDirection::toHost;
        } else if (lib::utils::match_subnet(_hostIPv4, src.getIPv4().toInt()).has_value()) {
            return PacketDirection::fromHost;
        }
    } else {
        if (lib::utils::match_subnet(_hostIPv6, dst.getIPv6().toBytes()).has_value()) {
            return PacketDirection::toHost;
        } else if (lib::utils::match_subnet(_hostIPv6, src.getIPv6().toBytes()).has_value()) {
            return PacketDirection::fromHost;
        }
    }
    return PacketDirection::unknown;
}

// The direction of data one side of a connection sent. PcapPlusPlus can deliver a side's buffered data while it
// processes another packet, or none, so the direction of the packet being processed fits only data from that packet.
// Other data takes the direction of the side's addresses, which PcapPlusPlus reads from the outer IP header.
PacketDirection PcapInputStream::_tcp_data_direction(int8_t side, const pcpp::ConnectionData &connection)
{
    bool first_side = (side == 0);
    const auto &src = first_side ? connection.srcIP : connection.dstIP;
    const auto &dst = first_side ? connection.dstIP : connection.srcIP;
    if (_tcp_packet) {
        auto ip_layer = _tcp_packet->getLayerOfType<pcpp::IPLayer>();
        auto tcp_layer = _tcp_packet->getLayerOfType<pcpp::TcpLayer>(true);
        if (ip_layer && tcp_layer && ip_layer->getSrcIPAddress() == src && ip_layer->getDstIPAddress() == dst
            && tcp_layer->getSrcPort() == (first_side ? connection.srcPort : connection.dstPort)) {
            return _packet_dir_cache;
        }
    }
    return _get_direction(src, dst);
}

void PcapInputStream::tcp_message_ready(int8_t side, const pcpp::TcpStreamData &tcpData)
{
    auto dir = _tcp_data_direction(side, tcpData.getConnectionData());
    std::shared_lock lock(_input_mutex);
    for (auto &proxy : _event_proxies) {
        dynamic_cast<PcapInputEventProxy *>(proxy.get())->tcp_message_ready_cb(side, tcpData, dir);
    }
    if (_lru_list->put(tcpData.getConnectionData().flowKey, tcp_latest_packet_time(tcpData.getConnectionData()), &_deleted_data)) {
        _lru_overflow.push_back(_deleted_data.first);
    }
}

void PcapInputStream::tcp_connection_start(const pcpp::ConnectionData &connectionData)
{
    std::shared_lock lock(_input_mutex);
    for (auto &proxy : _event_proxies) {
        dynamic_cast<PcapInputEventProxy *>(proxy.get())->tcp_connection_start_cb(connectionData, _packet_dir_cache);
    }
    if (_lru_list->put(connectionData.flowKey, connectionData.startTime, &_deleted_data)) {
        _lru_overflow.push_back(_deleted_data.first);
    }
}

void PcapInputStream::tcp_connection_end(const pcpp::ConnectionData &connectionData, pcpp::TcpReassembly::ConnectionEndReason reason)
{
    std::shared_lock lock(_input_mutex);
    for (auto &proxy : _event_proxies) {
        static_cast<PcapInputEventProxy *>(proxy.get())->tcp_connection_end_cb(connectionData, reason);
    }
    _lru_list->eraseElement(connectionData.flowKey);
}

void PcapInputStream::process_pcap_stats(const pcpp::IPcapDevice::PcapStats &stats)
{
    std::shared_lock lock(_input_mutex);
    for (auto &proxy : _event_proxies) {
        static_cast<PcapInputEventProxy *>(proxy.get())->process_pcap_stats(stats);
    }
    if (!repeat_counter) {
        // use now()
        timespec stamp;
        std::timespec_get(&stamp, TIME_UTC);
        for (auto &proxy : _event_proxies) {
            static_cast<PcapInputEventProxy *>(proxy.get())->heartbeat_cb(stamp);
        }
        repeat_counter++;
    } else if (repeat_counter < HEARTBEAT_INTERVAL) {
        repeat_counter++;
    } else {
        repeat_counter = 0;
    }
}

void PcapInputStream::_generate_mock_traffic()
{

    PacketDirection dir = (std::rand() % 2 == 0) ? PacketDirection::toHost : PacketDirection::fromHost;

    pcpp::MacAddress host_mac("00:50:43:11:22:33");
    pcpp::IPv4Address host_ip("192.168.0.1");

    pcpp::MacAddress other_mac(fmt::format("aa:bb:cc:dd:{:02x}:{:02x}", std::rand() % 256, std::rand() % 256));
    pcpp::IPv4Address other_ip("10.0.0." + std::to_string(std::rand() % 255));

    // create a new Ethernet layer
    pcpp::EthLayer *newEthernetLayer{nullptr};
    if (dir == PacketDirection::toHost) {
        newEthernetLayer = new pcpp::EthLayer(other_mac, host_mac);
    } else {
        newEthernetLayer = new pcpp::EthLayer(host_mac, other_mac);
    }

    // create a new IPv4 layer
    pcpp::IPv4Layer *newIPLayer;
    if (dir == PacketDirection::toHost) {
        newIPLayer = new pcpp::IPv4Layer(other_ip, host_ip);
    } else {
        newIPLayer = new pcpp::IPv4Layer(host_ip, other_ip);
    }
    newIPLayer->getIPv4Header()->ipId = pcpp::hostToNet16(2000);
    newIPLayer->getIPv4Header()->timeToLive = 64;

    // create a new UDP layer
    pcpp::UdpLayer *newUdpLayer;
    if (dir == PacketDirection::toHost) {
        newUdpLayer = new pcpp::UdpLayer(std::rand() % 65536, 53);
    } else {
        newUdpLayer = new pcpp::UdpLayer(53, std::rand() % 65536);
    }

    // create a new DNS layer
    std::random_device rd;
    std::mt19937 g(rd());
    pcpp::DnsLayer *newDnsLayer = new pcpp::DnsLayer();
    std::vector<pcpp::DnsType> types{pcpp::DNS_TYPE_A, pcpp::DNS_TYPE_AAAA, pcpp::DNS_TYPE_PTR, pcpp::DNS_TYPE_MX, pcpp::DNS_TYPE_TXT};
    std::shuffle(types.begin(), types.end(), g);
    newDnsLayer->addQuery(std::to_string(std::rand() % 20) + ".pktvisor-mock.dev", types[0], pcpp::DNS_CLASS_IN);
    newDnsLayer->getDnsHeader()->transactionID = std::rand() % 65536; // note this does not work with our transaction tracking
    if (dir == PacketDirection::fromHost) {
        // mocking a server
        newDnsLayer->getDnsHeader()->queryOrResponse = 1;
        newDnsLayer->getDnsHeader()->responseCode = std::rand() % 6;
    }

    // create a packet with initial capacity of 100 bytes (will grow automatically if needed)
    pcpp::Packet newPacket(100);

    // add all the layers we created. newPacket takes ownership and frees them.
    newPacket.addLayer(newEthernetLayer, true);
    newPacket.addLayer(newIPLayer, true);
    newPacket.addLayer(newUdpLayer, true);
    newPacket.addLayer(newDnsLayer, true);
    newPacket.computeCalculateFields();

    pcpp::Packet packet(newPacket.getRawPacket());
    pcpp::ProtocolType l3 = pcpp::IPv4;
    pcpp::ProtocolType l4 = pcpp::UDP;
    timespec ts;
    timespec_get(&ts, TIME_UTC);
    std::shared_lock lock(_input_mutex);
    for (auto &proxy : _event_proxies) {
        auto pcap_proxy = static_cast<PcapInputEventProxy *>(proxy.get());
        pcap_proxy->process_packet_cb(packet, dir, l3, l4, ts);
        pcap_proxy->process_udp_packet_cb(packet, dir, l3, pcpp::hash5Tuple(&packet), ts);
    }
}

void PcapInputStream::process_raw_packet(pcpp::RawPacket *rawPacket)
{
    [[maybe_unused]] static thread_local bool name_thread = [this]() {
        thread::change_self_name(schema_key(), name());
        return true;
    }();
    pcpp::ProtocolType l3(pcpp::UnknownProtocol), l4(pcpp::UnknownProtocol);
    pcpp::Packet packet(rawPacket, pcpp::OsiModelTransportLayer);
    if (packet.isPacketOfType(pcpp::IPv4)) {
        l3 = pcpp::IPv4;
    } else if (packet.isPacketOfType(pcpp::IPv6)) {
        l3 = pcpp::IPv6;
    }
    if (packet.isPacketOfType(pcpp::UDP)) {
        l4 = pcpp::UDP;
    } else if (packet.isPacketOfType(pcpp::TCP)) {
        l4 = pcpp::TCP;
    }
    // determine packet direction by matching source/dest ips
    // and cache it to be used on TCP Reassemble
    // note the direction may be indeterminate!
    _packet_dir_cache = PacketDirection::unknown;
    auto IP4layer = packet.getLayerOfType<pcpp::IPv4Layer>();
    auto IP6layer = packet.getLayerOfType<pcpp::IPv6Layer>();
    if (IP4layer) {
        _packet_dir_cache = _get_direction(IP4layer->getSrcIPAddress(), IP4layer->getDstIPAddress());
    } else if (IP6layer) {
        _packet_dir_cache = _get_direction(IP6layer->getSrcIPAddress(), IP6layer->getDstIPAddress());
    }

    auto timestamp = rawPacket->getPacketTimeStamp();
    // interface to handlers
    std::shared_lock lock(_input_mutex);
    for (auto &proxy : _event_proxies) {
        static_cast<PcapInputEventProxy *>(proxy.get())->process_packet_cb(packet, _packet_dir_cache, l3, l4, timestamp);
    }

    if (l4 == pcpp::UDP) {
        for (auto &proxy : _event_proxies) {
            static_cast<PcapInputEventProxy *>(proxy.get())->process_udp_packet_cb(packet, _packet_dir_cache, l3, pcpp::hash5Tuple(&packet), timestamp);
        }
    } else if (l4 == pcpp::TCP) {
        // The rest runs without the lock: reassembling the packet and closing idle connections below deliver the TCP
        // events, and each delivery takes it itself. The lock was only ever taken shared here, so it never kept another
        // thread off the reassembly state or the LRU list.
        lock.unlock();
        _tcp_packet = &packet;
        auto result = _tcp_reassembly.reassemblePacket(packet);
        _tcp_packet = nullptr;
        switch (result) {
        case pcpp::TcpReassembly::Error_PacketDoesNotMatchFlow:
        case pcpp::TcpReassembly::NonTcpPacket:
        case pcpp::TcpReassembly::NonIpPacket: {
            std::shared_lock error_lock(_input_mutex);
            for (auto &proxy : _event_proxies) {
                static_cast<PcapInputEventProxy *>(proxy.get())->process_pcap_tcp_reassembly_error(packet, _packet_dir_cache, l3, timestamp);
            }
            break;
        }
        case pcpp::TcpReassembly::TcpMessageHandled:
        case pcpp::TcpReassembly::OutOfOrderTcpMessageBuffered:
        case pcpp::TcpReassembly::FIN_RSTWithNoData:
        case pcpp::TcpReassembly::Ignore_PacketWithNoData:
        case pcpp::TcpReassembly::Ignore_PacketOfClosedFlow:
        case pcpp::TcpReassembly::Ignore_Retransimission:
            break;
        }

        for (uint8_t counter = 0; counter < MAX_TCP_CLEANUPS; counter++) {
            if (_lru_list->getSize() == 0) {
                break;
            }
            auto connection = _lru_list->getLRUElement();
            if (timestamp.tv_sec < connection.second.tv_sec + TCP_TIMEOUT) {
                break;
            }
            _tcp_reassembly.closeConnection(connection.first);
            _lru_list->eraseElement(connection.first);
        }
        if (_lru_overflow.size() > 0) {
            for (const auto &fKey : _lru_overflow) {
                _tcp_reassembly.closeConnection(fKey);
            }
            _lru_overflow.clear();
        }
    } else {
        // unsupported layer3 protocol
    }
}

void PcapInputStream::_open_pcap(const std::string &fileName, const std::string &bpfFilter)
{
    assert(_pcapFile);

    // open input file (pcap or pcapng file)
    // NOTE, we are the owner and must free this
    auto reader = pcpp::IFileReaderDevice::getReader(fileName.c_str());

    // try to open the file device
    if (!reader->open()) {
        throw PcapException("Cannot open pcap/pcapng file");
    }

    // set BPF filter if set by the user
    if (bpfFilter != "") {
        if (!reader->setFilter(bpfFilter))
            refuse_bpf(bpfFilter, "Cannot set BPF filter to pcap file");
    }

    pcpp::RawPacket rawPacket;
    timespec end_tstamp;

    // setup initial timestamp from first packet to initiate bucketing
    if (reader->getNextPacket(rawPacket)) {
        {
            std::shared_lock lock(_input_mutex);
            for (auto &proxy : _event_proxies) {
                static_cast<PcapInputEventProxy *>(proxy.get())->start_tstamp_cb(rawPacket.getPacketTimeStamp());
            }
        }
        // it takes the lock itself
        process_raw_packet(&rawPacket);
    }

    int packetCount = 1, lastCount = 0;
    timer t(100ms);
    auto t0 = t.set_interval(1s, [&packetCount, &lastCount]() {
        std::cerr << "processed " << packetCount << " packets (" << lastCount << "/s)\n";
        lastCount = 0;
    });
    while (_running && reader->getNextPacket(rawPacket)) {
        process_raw_packet(&rawPacket);
        packetCount++;
        lastCount++;
        end_tstamp = rawPacket.getPacketTimeStamp();
    }
    {
        std::shared_lock lock(_input_mutex);
        for (auto &proxy : _event_proxies) {
            static_cast<PcapInputEventProxy *>(proxy.get())->end_tstamp_cb(end_tstamp);
        }
    }
    t0->cancel();
    std::cerr << "processed " << packetCount << " packets\n";

    // after all packets have been read - close the connections which are still opened. Without the lock: each close
    // delivers tcp_connection_end, which takes it.
    _tcp_reassembly.closeAllConnections();

    // close the reader and free its memory
    reader->close();
    delete reader;
}

#ifdef __linux__
void PcapInputStream::_open_af_packet_iface(const std::string &iface, const std::string &bpfFilter)
{

    _af_device = std::make_unique<AFPacket>(this, _packet_arrives_cb, bpfFilter, iface);
    _af_device->start_capture();
}
#endif

void PcapInputStream::_open_libpcap_iface(const std::string &bpfFilter)
{

    pcpp::PcapLiveDevice::DeviceConfiguration config;
    /*
     * https://www.tcpdump.org/manpages/pcap.3pcap.html
       packet buffer timeout
        If, when capturing, packets are delivered as soon as they arrive, the application capturing the packets will be woken up for each packet as it arrives, and might have to make one or more calls to the operating system to fetch each packet.
        If, instead, packets are not delivered as soon as they arrive, but are delivered after a short delay (called a "packet buffer timeout"), more than one packet can be accumulated before the packets are delivered, so that a single wakeup would be done for multiple packets, and each set of calls made to the operating system would supply multiple packets, rather than a single packet. This reduces the per-packet CPU overhead if packets are arriving at a high rate, increasing the number of packets per second that can be captured.
        The packet buffer timeout is required so that an application won't wait for the operating system's capture buffer to fill up before packets are delivered; if packets are arriving slowly, that wait could take an arbitrarily long period of time.
        Not all platforms support a packet buffer timeout; on platforms that don't, the packet buffer timeout is ignored. A zero value for the timeout, on platforms that support a packet buffer timeout, will cause a read to wait forever to allow enough packets to arrive, with no timeout. A negative value is invalid; the result of setting the timeout to a negative value is unpredictable.
        NOTE: the packet buffer timeout cannot be used to cause calls that read packets to return within a limited period of time, because, on some platforms, the packet buffer timeout isn't supported, and, on other platforms, the timer doesn't start until at least one packet arrives. This means that the packet buffer timeout should NOT be used, for example, in an interactive application to allow the packet capture loop to ``poll'' for user input periodically, as there's no guarantee that a call reading packets will return after the timeout expires even if no packets have arrived.
        The packet buffer timeout is set with pcap_set_timeout().
     */
    config.packetBufferTimeoutMs = 10;
    /*
     * @param[in] snapshotLength Snapshot length for capturing packets. Default value is 0 which means use the default value.
     * A snapshot length of 262144 should be big enough for maximum-size Linux loopback packets (65549) and some USB packets
     * captured with USBPcap (> 131072, < 262144). A snapshot length of 65535 should be sufficient, on most if not all networks,
     * to capture all the data available from the packet.
     */
    config.snapshotLength = 1000;

    // try to open device
    if (!_pcapDevice->open(config)) {
        throw PcapException("Cannot open interface for packet capture");
    }

    // set BPF filter if set by the user
    if (bpfFilter != "" && !_pcapDevice->setFilter(bpfFilter)) {
        refuse_bpf(bpfFilter, "Cannot set BPF filter to interface");
    }

    // start capturing packets with stats info
    if (!_pcapDevice->startCapture(_packet_arrives_cb, this, 1, _pcap_stats_update, this)) {
        throw PcapException("Packet capture failed to start");
    }
}

void PcapInputStream::_get_hosts_from_libpcap_iface()
{
#ifndef _WIN32
    // An explicit host_spec is authoritative; skip interface auto-detection
    // entirely (don't even call getifaddrs) when parse_host_spec() — run earlier
    // in start() — already populated the host set. We gate on the parsed lists,
    // NOT config_exists("host_spec"): the CLI default tap always sets host_spec
    // (empty string when -H is omitted), so config_exists would be true for a
    // plain `pktvisord <iface>` and wrongly skip auto-detection.
    if (!_hostIPv4.empty() || !_hostIPv6.empty()) {
        return;
    }
    ifaddrs *ifap = nullptr;
    if (getifaddrs(&ifap) != 0 || ifap == nullptr) {
        return;
    }
    const std::string devName = _pcapDevice->getName();
    std::vector<std::pair<in_addr, uint8_t>> v4_addrs;
    std::vector<std::pair<in6_addr, uint8_t>> v6_addrs;
    for (ifaddrs *i = ifap; i != nullptr; i = i->ifa_next) {
        if (i->ifa_addr == nullptr || i->ifa_name == nullptr || devName != i->ifa_name) {
            continue;
        }
        if (i->ifa_addr->sa_family == AF_INET) {
            auto ip4 = reinterpret_cast<sockaddr_in *>(i->ifa_addr);
            uint8_t prefix = 32;
            if (i->ifa_netmask) {
                auto nm = reinterpret_cast<sockaddr_in *>(i->ifa_netmask);
                prefix = static_cast<uint8_t>(__builtin_popcount(ntohl(nm->sin_addr.s_addr)));
            }
            v4_addrs.emplace_back(ip4->sin_addr, prefix);
        } else if (i->ifa_addr->sa_family == AF_INET6) {
            auto ip6 = reinterpret_cast<sockaddr_in6 *>(i->ifa_addr);
            uint8_t prefix = 128;
            if (i->ifa_netmask) {
                auto nm6 = reinterpret_cast<sockaddr_in6 *>(i->ifa_netmask);
                prefix = 0;
                for (int b = 0; b < 16; ++b) {
                    prefix += static_cast<uint8_t>(__builtin_popcount(nm6->sin6_addr.s6_addr[b]));
                }
            }
            v6_addrs.emplace_back(ip6->sin6_addr, prefix);
        }
    }
    freeifaddrs(ifap);

    // The early return above already skipped getifaddrs when a host set was
    // present, so this point is only reached with no explicit host_spec. Pass the
    // computed flag (not a hard-coded false) so the helper enforces the same skip
    // independently — defense-in-depth that keeps an explicit host_spec
    // authoritative even if the early return is ever changed.
    const bool host_set_provided = !_hostIPv4.empty() || !_hostIPv6.empty();
    lib::utils::append_interface_host_subnets(host_set_provided, v4_addrs, v6_addrs, _hostIPv4, _hostIPv6);
#endif
}

void PcapInputStream::info_json(json &j) const
{
    common_info_json(j);
    json info;
    info["available_iface"] = _get_interface_list();
    info["host_ips"] = json::object();
    for (auto &i : _hostIPv4) {
        std::stringstream out;
        out << i.str;
        info["host_ips"]["ipv4"].push_back(out.str());
    }
    for (auto &i : _hostIPv6) {
        std::stringstream out;
        out << i.str;
        info["host_ips"]["ipv6"].push_back(out.str());
    }
    switch (_cur_pcap_source) {
    case PcapSource::unknown:
        info["pcap_source"] = "unknown";
        break;
    case PcapSource::libpcap:
        info["pcap_source"] = "libpcap";
        break;
    case PcapSource::af_packet:
        info["pcap_source"] = "af_packet";
        break;
    case PcapSource::mock:
        info["pcap_source"] = "mock";
        break;
    }
    j[schema_key()] = info;
}

std::unique_ptr<InputEventProxy> PcapInputStream::create_event_proxy(const Configurable &filter)
{
    return std::make_unique<PcapInputEventProxy>(_name, filter);
}

void PcapInputStream::parse_host_spec()
{
    // Recompute the host set from scratch on every call. start() calls this each
    // time, and stop() does not clear these lists, so without this a stopped/
    // restarted stream would accumulate stale entries: a no-host_spec restart
    // would keep the previous start's auto-detected interface subnets (and the
    // _get_hosts_from_libpcap_iface() early return would then skip refreshing
    // them via getifaddrs), and a host_spec restart would duplicate entries.
    _hostIPv4.clear();
    _hostIPv6.clear();
    if (config_exists("host_spec")) {
        lib::utils::parse_host_specs(lib::utils::split_str_to_vec_str(config_get<std::string>("host_spec"), ','),
            _hostIPv4, _hostIPv6);
    }
}
}
