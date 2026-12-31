/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#include "FlowInputStream.h"
#include "FlowException.h"
#include "ThreadName.h"
#ifdef __GNUC__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#pragma GCC diagnostic ignored "-Wold-style-cast"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wzero-as-null-pointer-constant"
#endif
#include <pcapplusplus/IPv4Layer.h>
#include <pcapplusplus/IPv6Layer.h>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/PcapFileDevice.h>
#include <pcapplusplus/UdpLayer.h>
#include <uvw/async.h>
#include <uvw/loop.h>
#include <uvw/timer.h>
#include <uvw/udp.h>
#ifdef __GNUC__
#pragma GCC diagnostic pop
#endif

namespace visor::input::flow {

std::string unmapped_ip(const std::string &ip)
{
    static const uint8_t v4_mapped_prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    uint8_t addr6[16];
    char addr4[INET_ADDRSTRLEN];
    if (uv_inet_pton(AF_INET6, ip.c_str(), addr6) == 0
        && std::memcmp(addr6, v4_mapped_prefix, sizeof(v4_mapped_prefix)) == 0
        && uv_inet_ntop(AF_INET, addr6 + sizeof(v4_mapped_prefix), addr4, sizeof(addr4)) == 0) {
        return addr4;
    }
    return ip;
}

std::string sflow_agent_ip(const SFSample &sflow)
{
    if (sflow.agent_addr.type == SFLADDRESSTYPE_IP_V4) {
        return pcpp::IPv4Address(sflow.agent_addr.address.ip_v4.addr).toString();
    }
    if (sflow.agent_addr.type == SFLADDRESSTYPE_IP_V6) {
        return unmapped_ip(pcpp::IPv6Address(sflow.agent_addr.address.ip_v6.addr).toString());
    }
    return {};
}

static std::string packet_source_ip(const pcpp::Packet &packet)
{
    if (auto IP4layer = packet.getLayerOfType<pcpp::IPv4Layer>(); IP4layer) {
        return IP4layer->getSrcIPv4Address().toString();
    }
    if (auto IP6layer = packet.getLayerOfType<pcpp::IPv6Layer>(); IP6layer) {
        return IP6layer->getSrcIPv6Address().toString();
    }
    return {};
}

FlowInputStream::FlowInputStream(const std::string &name)
    : visor::InputStream(name)
    , _flow_type(Type::SFLOW)
    , _error_count(0)
{
    _logger = spdlog::get("visor");
    assert(_logger);
}

void FlowInputStream::start()
{

    if (_running) {
        return;
    }

    validate_configs(_config_defs);

    if (config_exists("flow_type")) {
        auto flow_type = config_get<std::string>("flow_type");
        if (flow_type == "sflow") {
            _flow_type = Type::SFLOW;
        } else if (flow_type == "netflow" || flow_type == "ipfix") {
            _flow_type = Type::NETFLOW;
        } else {
            throw ConfigException(fmt::format("invalid flow_type \"{}\". Supported types: \"sflow\", \"netflow\" and \"ipfix\"", flow_type));
        }
    } else {
        _logger->warn("flow_type not specified, using sflow");
    }

    if (config_exists("pcap_file")) {
        // read sflow from pcap file. this is a special case from a command line utility
        _running = true;
        _read_from_pcap_file();
        return;
    } else if (config_exists("port") && config_exists("bind")) {
        _create_frame_stream_udp_socket();
    } else {
        throw ConfigException("flow config must specify port and bind");
    }

    _running = true;
}

void FlowInputStream::_read_from_pcap_file()
{
    const auto pcap_file = config_get<std::string>("pcap_file");
    pcpp::IFileReaderDevice *reader = pcpp::IFileReaderDevice::getReader(pcap_file);
    if (!reader->open()) {
        delete reader;
        _running = false;
        throw FlowException(fmt::format("cannot open pcap file \"{}\"", pcap_file));
    }

    pcpp::RawPacket rawPacket;

    datasketches::frequent_items_sketch<uint16_t> sketch(3);

    // the handlers' periods follow the capture time, as they do for the pcap input
    bool first_packet = true;
    timespec last_tstamp{};
    while (reader->getNextPacket(rawPacket)) {
        last_tstamp = rawPacket.getPacketTimeStamp();
        if (first_packet) {
            first_packet = false;
            std::shared_lock lock(_input_mutex);
            for (auto &proxy : _event_proxies) {
                static_cast<FlowInputEventProxy *>(proxy.get())->start_tstamp_cb(last_tstamp);
            }
        }
        if (_flow_type == Type::SFLOW) {
            pcpp::Packet sflow_pkt(&rawPacket);
            if (sflow_pkt.isPacketOfType(pcpp::UDP)) {
                pcpp::UdpLayer *udpLayer = sflow_pkt.getLayerOfType<pcpp::UdpLayer>();
                SFSample sample;
                sample.rawSample = udpLayer->getLayerPayload();
                sample.rawSampleLen = udpLayer->getLayerPayloadSize();
                sample.pcapTimestamp = last_tstamp.tv_sec;
                _process_sflow(sample, packet_source_ip(sflow_pkt), rawPacket.getRawDataLen());
            }
        } else if (_flow_type == Type::NETFLOW) {
            pcpp::Packet netflow_pkt(&rawPacket);
            if (netflow_pkt.isPacketOfType(pcpp::UDP)) {
                pcpp::UdpLayer *udpLayer = netflow_pkt.getLayerOfType<pcpp::UdpLayer>();
                NFSample sample;
                sample.raw_sample = udpLayer->getLayerPayload();
                sample.raw_sample_len = udpLayer->getLayerPayloadSize();
                sample.pcap_timestamp = last_tstamp.tv_sec;
                // Extract the exporter's address and port before parsing
                // (not just for the callback below) -- process_netflow_packet
                // uses them (plus this stream's own listener_id) as part of
                // the template-map key, so two different exporters replayed
                // from the same pcap -- or through the same listener as
                // another configured tap -- can't collide.
                sample.exporter_ip = packet_source_ip(netflow_pkt);
                sample.listener_id = _name;
                sample.exporter_port = udpLayer->getSrcPort();
                _process_netflow(sample, rawPacket.getRawDataLen());
            }
        }
    }

    if (!first_packet) {
        std::shared_lock lock(_input_mutex);
        for (auto &proxy : _event_proxies) {
            static_cast<FlowInputEventProxy *>(proxy.get())->end_tstamp_cb(last_tstamp);
        }
    }

    reader->close();
    delete reader;
}

void FlowInputStream::_process_sflow(SFSample &sample, const std::string &sender, std::size_t size)
{
    std::optional<DecodeFailure> failure;
    std::string error;
    try {
        read_sflow_datagram(&sample);
    } catch (const std::out_of_range &e) {
        // every read past the end of the datagram
        failure = DecodeFailure::Truncated;
        error = e.what();
    } catch (const std::exception &e) {
        failure = sflow_version_supported(sample.datagramVersion) ? DecodeFailure::Malformed : DecodeFailure::UnsupportedVersion;
        error = e.what();
    }
    if (failure.has_value()) {
        if (sample.pcapTimestamp) {
            _logger->error(error);
        }
        auto exporter = sample.agent_addr_read ? sflow_agent_ip(sample) : std::string();
        _fail_datagram({exporter.empty() ? sender : exporter, *failure, 0, sample.pcapTimestamp});
        return;
    }
    try {
        std::shared_lock lock(_input_mutex);
        for (auto &proxy : _event_proxies) {
            static_cast<FlowInputEventProxy *>(proxy.get())->sflow_cb(sample, size);
        }
    } catch (const std::exception &e) {
        // a handler's error, not the exporter's: the datagram decoded
        ++_error_count;
        _logger->error("[{}] unable to process an sflow datagram: {}", _name, e.what());
    }
}

void FlowInputStream::_process_netflow(NFSample &sample, std::size_t size)
{
    if (!process_netflow_packet(&sample)) {
        if (sample.pcap_timestamp) {
            _logger->error("invalid netflow or ipfix packet");
        }
        _fail_datagram({sample.exporter_ip, sample.failure, sample.sets_without_template, sample.pcap_timestamp});
        return;
    }
    std::shared_lock lock(_input_mutex);
    for (auto &proxy : _event_proxies) {
        static_cast<FlowInputEventProxy *>(proxy.get())->netflow_cb(sample.exporter_ip, sample, size);
    }
}

void FlowInputStream::_fail_datagram(const FailedDatagram &datagram)
{
    ++_error_count;
    std::shared_lock lock(_input_mutex);
    for (auto &proxy : _event_proxies) {
        static_cast<FlowInputEventProxy *>(proxy.get())->failed_datagram_cb(datagram);
    }
}

void FlowInputStream::_create_frame_stream_udp_socket()
{
    auto bind = config_get<std::string>("bind");
    auto port = config_get<uint64_t>("port");
    // port 0 would bind an ephemeral port no exporter sends to
    if (port == 0 || port > 65535) {
        throw ConfigException(fmt::format("flow port {} is out of range 1-65535", port));
    }
    // built here rather than by uvw's bind(ip, port), which cuts an IPv6 address down to a 16-byte sockaddr
    sockaddr_storage bind_addr{};
    if (uv_ip4_addr(bind.c_str(), static_cast<int>(port), reinterpret_cast<sockaddr_in *>(&bind_addr)) != 0
        && uv_ip6_addr(bind.c_str(), static_cast<int>(port), reinterpret_cast<sockaddr_in6 *>(&bind_addr)) != 0) {
        throw ConfigException(fmt::format("flow bind \"{}\" is not an IPv4 or IPv6 address", bind));
    }
    // main io loop, run in its own thread
    _io_loop = uvw::loop::create();
    if (!_io_loop) {
        throw FlowException("unable to create io loop");
    }
    // AsyncHandle lets us stop the loop from its own thread
    _async_h = _io_loop->resource<uvw::async_handle>();
    if (!_async_h) {
        throw FlowException("unable to initialize AsyncHandle");
    }
    _async_h->on<uvw::async_event>([this](const auto &, auto &handle) {
        // Stop and close the handles, then stop the loop so uv_run() returns.
        // Do NOT close the loop here: uv_loop_close() while uv_run() is still on
        // the stack frees structures that uv__io_poll keeps using, crashing with
        // SIGSEGV/SIGBUS. The loop is closed in the io thread after run() returns.
        _timer->stop();
        _timer->close();
        _udp_server_h->stop();
        _udp_server_h->close();
        _io_loop->stop();
        handle.close();
    });
    _async_h->on<uvw::error_event>([this](const auto &err, auto &handle) {
        _logger->error("[{}] AsyncEvent error: {}", _name, err.what());
        handle.close();
    });

    _timer = _io_loop->resource<uvw::timer_handle>();
    if (!_timer) {
        throw FlowException("unable to initialize TimerHandle");
    }
    _timer->on<uvw::timer_event>([this](const auto &, auto &) {
        timespec stamp;
        // use now()
        std::timespec_get(&stamp, TIME_UTC);
        std::shared_lock lock(_input_mutex);
        for (auto &proxy : _event_proxies) {
            static_cast<FlowInputEventProxy *>(proxy.get())->heartbeat_cb(stamp);
        }
    });
    _timer->on<uvw::error_event>([this](const auto &err, auto &handle) {
        _logger->error("[{}] TimerEvent error: {}", _name, err.what());
        handle.close();
    });

    // setup server socket
    _udp_server_h = _io_loop->resource<uvw::udp_handle>();
    if (!_udp_server_h) {
        throw FlowException("unable to initialize server pipe_handle");
    }

    // only reached from the loop thread, where a throw would terminate the process
    _udp_server_h->on<uvw::error_event>([this](const auto &err, auto &) {
        _logger->error("[{}] socket error: {}", _name, err.what());
    });

    // listen_event happens on client connection
    if (_flow_type == Type::SFLOW) {
        _udp_server_h->on<uvw::udp_data_event>([this](const uvw::udp_data_event &event, uvw::udp_handle &) {
            SFSample sample;
            sample.rawSample = reinterpret_cast<uint8_t *>(event.data.get());
            sample.rawSampleLen = event.length;
            // the sender by its own family: an IPv6 bind receives from IPv6 peers
            sample.sourceIP = SFLAddress{};
            auto sender = unmapped_ip(event.sender.ip);
            in_addr peer4{};
            in6_addr peer6{};
            if (inet_pton(AF_INET, sender.c_str(), &peer4) == 1) {
                sample.sourceIP.type = SFLADDRESSTYPE_IP_V4;
                std::memcpy(&sample.sourceIP.address.ip_v4.addr, &peer4, 4);
            } else if (inet_pton(AF_INET6, sender.c_str(), &peer6) == 1) {
                sample.sourceIP.type = SFLADDRESSTYPE_IP_V6;
                std::memcpy(&sample.sourceIP.address.ip_v6.addr, &peer6, 16);
            }
            _process_sflow(sample, sender, event.length);
        });
    } else if (_flow_type == Type::NETFLOW) {
        _udp_server_h->on<uvw::udp_data_event>([this](const uvw::udp_data_event &event, uvw::udp_handle &) {
            NFSample sample;
            sample.raw_sample = reinterpret_cast<uint8_t *>(event.data.get());
            sample.raw_sample_len = event.length;
            // See the equivalent note in the pcap-file path above: fold in
            // this stream's own identity and the exporter's UDP source port,
            // in addition to its address, so two independently configured
            // taps in the same process (or two exporters behind the same
            // NAT'd address) can't collide in the process-global template
            // maps.
            sample.exporter_ip = unmapped_ip(event.sender.ip);
            sample.listener_id = _name;
            sample.exporter_port = static_cast<uint16_t>(event.sender.port);
            _process_netflow(sample, event.length);
        });
    }

    _logger->info("[{}] binding flow UDP server on {}:{}", _name, bind, port);
    // uvw returns these errors rather than emitting them. A port another listener holds must fail the start:
    // otherwise recv() starts on a socket that never got the port, and the input runs without receiving anything
    if (auto rc = _udp_server_h->bind(reinterpret_cast<const sockaddr &>(bind_addr)); rc < 0) {
        _close_unstarted_loop();
        auto error = fmt::format("unable to bind flow UDP server on {}:{}: {}", bind, port, uv_strerror(rc));
        if (rc == UV_EADDRINUSE) {
            throw AddressInUseException(error);
        }
        throw FlowException(error);
    }
    if (auto rc = _udp_server_h->recv(); rc < 0) {
        _close_unstarted_loop();
        throw FlowException(fmt::format("unable to receive on flow UDP server {}:{}: {}", bind, port, uv_strerror(rc)));
    }

    // spawn the loop
    _io_thread = std::make_unique<std::thread>([this] {
        _timer->start(uvw::timer_handle::time{1000}, uvw::timer_handle::time{HEARTBEAT_INTERVAL * 1000});
        thread::change_self_name(schema_key(), name());
        _io_loop->run();
        // run() has returned and every handle is closed; safe to close the loop.
        _io_loop->close();
    });
}

void FlowInputStream::_close_unstarted_loop()
{
    // the loop never ran: close its handles, let one pass of the loop finish the closes, then close the loop
    _timer->close();
    _udp_server_h->close();
    _async_h->close();
    _io_loop->run(uvw::loop::run_mode::NOWAIT);
    if (auto rc = _io_loop->close(); rc != 0) {
        _logger->warn("[{}] unable to close io loop: {}", _name, uv_strerror(rc));
    }
    _udp_server_h.reset();
    _timer.reset();
    _async_h.reset();
    _io_loop.reset();
}

void FlowInputStream::stop()
{
    if (!_running) {
        return;
    }

    if (_async_h && _io_thread) {
        // we have to use AsyncHandle to stop the loop from the same thread the loop is running in
        _async_h->send();
        // waits for _io_loop->run() to return
        if (_io_thread->joinable()) {
            _io_thread->join();
        }
    }

    _running = false;
}

void FlowInputStream::info_json(json &j) const
{
    common_info_json(j);
    j[schema_key()]["packet_errors"] = _error_count.load();
}

std::unique_ptr<InputEventProxy> FlowInputStream::create_event_proxy(const Configurable &filter)
{
    return std::make_unique<FlowInputEventProxy>(_name, filter);
}
}
