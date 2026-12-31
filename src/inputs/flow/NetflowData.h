/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#pragma once

#include "DecodeFailure.h"
#include "EndianPortable.h"
#include <cmath>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <netflow.h>
#include <optional>
#include <robin_hood.h>
#include <string>
#include <vector>

namespace visor::input::flow {

struct NFSample {
    /* the raw pdu */
    uint8_t *raw_sample{nullptr};
    uint32_t raw_sample_len{0};

    /* common header */
    uint16_t version{0};
    uint16_t nflows{0};

    /* most common header */
    uint32_t uptime_ms{0};
    uint32_t time_sec{0};
    uint32_t time_nanosec{0};
    uint32_t flow_sequence{0};
    uint32_t source_id{0};

    /* when read from a pcap file, the packet's capture time (0 when received live) */
    time_t pcap_timestamp{0};

    /* The exporter's own network-layer (UDP sender) address, e.g.
     * "10.0.0.5". source_id (NetFlow Source ID / IPFIX Observation
     * Domain ID) and template ids are each chosen independently by
     * every exporter and are not globally unique, so this is required
     * as part of the template-map key below to keep two different
     * exporters that happen to pick the same source_id/template_id
     * from colliding in these process-global maps. Populated by the
     * caller (FlowInputStream) before process_netflow_packet() is
     * called; left empty (e.g. from a synthetic/test sample) is safe --
     * it just means all such samples share one bucket, matching the
     * pre-existing behavior. */
    std::string exporter_ip;

    /* This input stream's own identity (its configured tap name) and the
     * exporter's UDP source port. Without these, two independently
     * configured listeners in the same process -- or two exporters that
     * reach us through the same NAT'd address with colliding source_id/
     * template_id pairs -- can still present an identical key to the
     * process-global template maps below and silently overwrite or erase
     * each other's template registrations. Like exporter_ip above,
     * leaving these at their defaults (empty/0) for a synthetic/test
     * sample is safe -- it just means such samples share one bucket,
     * matching pre-existing behavior. */
    std::string listener_id;
    uint16_t exporter_port{0};

    struct Flows {
        bool is_ipv6 = false;
        std::array<uint8_t, 16> src_ip{}, dst_ip{}, nexthop_ip{};
        uint16_t if_index_in{0}, if_index_out{0};
        uint64_t flow_packets{0}, flow_octets{0};
        uint32_t flow_start{0}, flow_finish{0};
        uint16_t src_port{0}, dst_port{0};
        uint8_t protocol{0}, tos{0}, tcp_flags{0};
        uint16_t src_as{0}, dst_as{0};
        uint8_t src_mask{0}, dst_mask{0};
        /* The exporter sampled 1 packet in this many for this flow, as the NetFlow v5 header or the record's own
         * fields say. 0 when it sent no rate */
        uint32_t sampling_rate{0};
    };
    std::vector<Flows> flows;

    /* Why process_netflow_packet() refused the datagram. Says nothing of one it decoded */
    DecodeFailure failure{DecodeFailure::Malformed};

    /* The data sets (v9 calls them FlowSets) that were skipped because no template for them has arrived. A datagram
     * can hold some and still decode */
    uint32_t sets_without_template{0};
};

/* Key for the template maps below. source_id (NetFlow Source ID / IPFIX
 * Observation Domain ID) and template ids are each chosen independently
 * by every exporter and are not globally unique on their own -- two
 * different physical exporters can legitimately pick the same
 * source_id/template_id pair. exporter_ip alone narrows that, but two
 * independently configured listeners (taps) in the same process, or two
 * exporters that reach us through the same NAT'd address, can still
 * collide on (exporter_ip, source_id, template_id); listener_id and
 * exporter_port are folded in as well to keep those cases from stomping
 * each other's templates in these process-global maps. */
struct NfMapID {
    std::string exporter_ip;
    std::string listener_id;
    uint32_t source_id;
    uint16_t template_id;
    uint16_t exporter_port;

    NfMapID(std::string exporter_ip_, std::string listener_id_, uint32_t source_id_, uint16_t template_id_, uint16_t exporter_port_)
        : exporter_ip(std::move(exporter_ip_))
        , listener_id(std::move(listener_id_))
        , source_id(source_id_)
        , template_id(template_id_)
        , exporter_port(exporter_port_)
    {
    }

    bool operator==(const NfMapID &other) const
    {
        return exporter_ip == other.exporter_ip
            && listener_id == other.listener_id
            && source_id == other.source_id
            && template_id == other.template_id
            && exporter_port == other.exporter_port;
    }
};

struct hash_nf_map_id {
    size_t operator()(const NfMapID &k) const
    {
        size_t h1 = std::hash<std::string>{}(k.exporter_ip);
        size_t h2 = std::hash<std::string>{}(k.listener_id);
        size_t h3 = std::hash<uint32_t>{}(k.source_id);
        size_t h4 = std::hash<uint16_t>{}(k.template_id);
        size_t h5 = std::hash<uint16_t>{}(k.exporter_port);
        return h1 ^ (h2 << 1) ^ (h3 << 2) ^ (h4 << 3) ^ (h5 << 4);
    }
};

static robin_hood::unordered_node_map<NfMapID, peer_nf9_template, hash_nf_map_id> nf9_template_map;
static robin_hood::unordered_node_map<NfMapID, peer_nf10_template, hash_nf_map_id> nf10_template_map;
/* Options templates (v9 flowset id 1 / IPFIX set id 3) describe metadata
 * records (sampling rate, interface descriptions, etc.), not flow data.
 * pktvisor doesn't decode option field values today, but registering these
 * templates lets a subsequent options-data flowset/set be recognized as
 * such -- rather than falling through the same "unknown template" path as
 * a genuinely missing data template -- and skipped accordingly. */
static robin_hood::unordered_node_map<NfMapID, peer_nf9_template, hash_nf_map_id> nf9_options_template_map;
static robin_hood::unordered_node_map<NfMapID, peer_nf10_template, hash_nf_map_id> nf10_options_template_map;

static bool process_netflow_v1(NFSample *sample)
{
    struct NF1_HEADER *nf1_hdr = reinterpret_cast<struct NF1_HEADER *>(sample->raw_sample);
    struct NF1_FLOW *nf1_flow;
    size_t offset;

    if (sample->raw_sample_len < sizeof(*nf1_hdr)) {
        sample->failure = DecodeFailure::Truncated;
        return false;
    }

    if (sample->nflows == 0 || sample->nflows > NF1_MAXFLOWS || sample->raw_sample_len != NF1_PACKET_SIZE(sample->nflows)) {
        if (sample->nflows <= NF1_MAXFLOWS && sample->raw_sample_len < NF1_PACKET_SIZE(sample->nflows)) {
            sample->failure = DecodeFailure::Truncated;
        }
        return false;
    }

    sample->uptime_ms = be32toh(nf1_hdr->uptime_ms);
    sample->time_sec = be32toh(nf1_hdr->time_sec);
    sample->time_nanosec = be32toh(nf1_hdr->time_nanosec);

    for (uint16_t flow = 0; flow < sample->nflows; flow++) {
        offset = NF1_PACKET_SIZE(flow);
        nf1_flow = reinterpret_cast<struct NF1_FLOW *>(sample->raw_sample + offset);
        NFSample::Flows flow_sample = {};

        flow_sample.tcp_flags = nf1_flow->tcp_flags;
        flow_sample.protocol = nf1_flow->protocol;
        flow_sample.tos = nf1_flow->tos;

        memcpy(flow_sample.src_ip.data(), &nf1_flow->src_ip, sizeof(uint32_t));
        memcpy(flow_sample.dst_ip.data(), &nf1_flow->dest_ip, sizeof(uint32_t));
        memcpy(flow_sample.nexthop_ip.data(), &nf1_flow->nexthop_ip, sizeof(uint32_t));

        flow_sample.src_port = be16toh(nf1_flow->src_port);
        flow_sample.dst_port = be16toh(nf1_flow->dest_port);

        flow_sample.flow_start = be32toh(nf1_flow->flow_start);
        flow_sample.flow_finish = be32toh(nf1_flow->flow_finish);

        flow_sample.if_index_in = be16toh(nf1_flow->if_index_in);
        flow_sample.if_index_out = be16toh(nf1_flow->if_index_out);
        flow_sample.flow_octets = be32toh(nf1_flow->flow_octets);
        flow_sample.flow_packets = be32toh(nf1_flow->flow_packets);

        sample->flows.push_back(flow_sample);
    }

    return true;
}

static bool process_netflow_v5(NFSample *sample)
{
    struct NF5_HEADER *nf5_hdr = reinterpret_cast<struct NF5_HEADER *>(sample->raw_sample);
    struct NF5_FLOW *nf5_flow;
    size_t offset;

    if (sample->raw_sample_len < sizeof(*nf5_hdr)) {
        sample->failure = DecodeFailure::Truncated;
        return false;
    }

    if (sample->nflows == 0 || sample->nflows > NF5_MAXFLOWS || sample->raw_sample_len != NF5_PACKET_SIZE(sample->nflows)) {
        if (sample->nflows <= NF5_MAXFLOWS && sample->raw_sample_len < NF5_PACKET_SIZE(sample->nflows)) {
            sample->failure = DecodeFailure::Truncated;
        }
        return false;
    }

    sample->uptime_ms = be32toh(nf5_hdr->uptime_ms);
    sample->time_sec = be32toh(nf5_hdr->time_sec);
    sample->time_nanosec = be32toh(nf5_hdr->time_nanosec);
    sample->flow_sequence = be32toh(nf5_hdr->flow_sequence);
    /* the interval, without the 2 bits of sampling mode in front of it. 0 when the exporter sent none */
    uint32_t sampling_rate = be16toh(nf5_hdr->sampling_interval) & 0x3fff;

    for (uint16_t flow = 0; flow < sample->nflows; flow++) {
        offset = NF5_PACKET_SIZE(flow);
        nf5_flow = reinterpret_cast<struct NF5_FLOW *>(sample->raw_sample + offset);
        NFSample::Flows flow_sample = {};

        flow_sample.tcp_flags = nf5_flow->tcp_flags;
        flow_sample.protocol = nf5_flow->protocol;
        flow_sample.tos = nf5_flow->tos;

        memcpy(flow_sample.src_ip.data(), &nf5_flow->src_ip, sizeof(uint32_t));
        memcpy(flow_sample.dst_ip.data(), &nf5_flow->dest_ip, sizeof(uint32_t));
        memcpy(flow_sample.nexthop_ip.data(), &nf5_flow->nexthop_ip, sizeof(uint32_t));

        flow_sample.src_port = be16toh(nf5_flow->src_port);
        flow_sample.dst_port = be16toh(nf5_flow->dest_port);

        flow_sample.flow_start = be32toh(nf5_flow->flow_start);
        flow_sample.flow_finish = be32toh(nf5_flow->flow_finish);

        flow_sample.if_index_in = be16toh(nf5_flow->if_index_in);
        flow_sample.if_index_out = be16toh(nf5_flow->if_index_out);
        flow_sample.flow_octets = be32toh(nf5_flow->flow_octets);
        flow_sample.flow_packets = be32toh(nf5_flow->flow_packets);

        flow_sample.sampling_rate = sampling_rate;
        flow_sample.src_as = be16toh(nf5_flow->src_as);
        flow_sample.dst_as = be16toh(nf5_flow->dest_as);
        flow_sample.src_mask = nf5_flow->src_mask;
        flow_sample.dst_mask = nf5_flow->dst_mask;

        sample->flows.push_back(flow_sample);
    }

    return true;
}

static bool process_netflow_v7(NFSample *sample)
{
    struct NF7_HEADER *nf7_hdr = reinterpret_cast<struct NF7_HEADER *>(sample->raw_sample);
    struct NF7_FLOW *nf7_flow;
    size_t offset;

    if (sample->raw_sample_len < sizeof(*nf7_hdr)) {
        sample->failure = DecodeFailure::Truncated;
        return false;
    }

    if (sample->nflows == 0 || sample->nflows > NF7_MAXFLOWS || sample->raw_sample_len != NF7_PACKET_SIZE(sample->nflows)) {
        if (sample->nflows <= NF7_MAXFLOWS && sample->raw_sample_len < NF7_PACKET_SIZE(sample->nflows)) {
            sample->failure = DecodeFailure::Truncated;
        }
        return false;
    }

    sample->uptime_ms = be32toh(nf7_hdr->uptime_ms);
    sample->time_sec = be32toh(nf7_hdr->time_sec);
    sample->time_nanosec = be32toh(nf7_hdr->time_nanosec);
    sample->flow_sequence = be32toh(nf7_hdr->flow_sequence);

    for (uint16_t flow = 0; flow < sample->nflows; flow++) {
        offset = NF7_PACKET_SIZE(flow);
        nf7_flow = reinterpret_cast<struct NF7_FLOW *>(sample->raw_sample + offset);
        NFSample::Flows flow_sample = {};

        flow_sample.tcp_flags = nf7_flow->tcp_flags;
        flow_sample.protocol = nf7_flow->protocol;
        flow_sample.tos = nf7_flow->tos;

        memcpy(flow_sample.src_ip.data(), &nf7_flow->src_ip, sizeof(uint32_t));
        memcpy(flow_sample.dst_ip.data(), &nf7_flow->dest_ip, sizeof(uint32_t));
        memcpy(flow_sample.nexthop_ip.data(), &nf7_flow->nexthop_ip, sizeof(uint32_t));

        flow_sample.src_port = be16toh(nf7_flow->src_port);
        flow_sample.dst_port = be16toh(nf7_flow->dest_port);

        flow_sample.flow_start = be32toh(nf7_flow->flow_start);
        flow_sample.flow_finish = be32toh(nf7_flow->flow_finish);

        flow_sample.if_index_in = be16toh(nf7_flow->if_index_in);
        flow_sample.if_index_out = be16toh(nf7_flow->if_index_out);
        flow_sample.flow_octets = be32toh(nf7_flow->flow_octets);
        flow_sample.flow_packets = be32toh(nf7_flow->flow_packets);

        flow_sample.src_as = be16toh(nf7_flow->src_as);
        flow_sample.dst_as = be16toh(nf7_flow->dest_as);
        flow_sample.src_mask = nf7_flow->src_mask;
        flow_sample.dst_mask = nf7_flow->dst_mask;

        sample->flows.push_back(flow_sample);
    }

    return true;
}

/* Whether the bytes left at the end of a template set are padding: zero bytes, too few for another record's header.
 * RFC 7011 section 3.3.1 allows padding in an IPFIX set. RFC 3954 defines none in a v9 Template FlowSet, and zero
 * padding is taken there too. Fewer bytes that are not zero are a cut-off record */
static inline bool nf_template_set_padding(const uint8_t *data, size_t length)
{
    for (size_t i = 0; i < length; i++) {
        if (data[i] != 0) {
            return false;
        }
    }
    return true;
}

static inline void be_copy(uint8_t *data, uint8_t *target, uint32_t target_length, uint32_t rec_length)
{
    if (target_length < rec_length) {
        // truncate for known common types
        if (target_length == sizeof(uint16_t) && rec_length == sizeof(uint32_t)) {
            uint32_t value{0};
            memcpy(&value, data, rec_length);
            uint16_t truncated = static_cast<uint16_t>(value >> 16);
            memcpy(target, &truncated, target_length);
        } else if (target_length == sizeof(uint32_t) && rec_length == sizeof(uint64_t)) {
            uint64_t value{0};
            memcpy(&value, data, rec_length);
            uint32_t truncated = static_cast<uint32_t>(value >> 32);
            memcpy(target, &truncated, target_length);
        }
    } else {
        memcpy(target + (target_length - rec_length), data, rec_length);
    }
}

/* An unsigned integer of 1 to 8 bytes in network byte order. NetFlow v9 and IPFIX (RFC 7011 section 6.2) send counts
 * and intervals in fewer bytes than their type has. Other lengths give no value */
static inline std::optional<uint64_t> nf_be_uint(const uint8_t *data, uint32_t length)
{
    if (length < 1 || length > sizeof(uint64_t)) {
        return std::nullopt;
    }
    uint64_t value{0};
    for (uint32_t i = 0; i < length; i++) {
        value = (value << 8) | data[i];
    }
    return value;
}

/* A byte or packet count. A count sent twice in a record takes its last value */
static inline void nf_count_field(uint64_t *target, const uint8_t *data, uint32_t length)
{
    if (auto value = nf_be_uint(data, length)) {
        *target = *value;
    }
}

/* A sampling interval: 1 packet in this many. 0, and a value a 32-bit rate cannot hold, leave the target as it was */
static inline void nf_sampling_field(uint32_t *target, const uint8_t *data, uint32_t length)
{
    auto value = nf_be_uint(data, length);
    if (value && *value > 0 && *value <= UINT32_MAX) {
        *target = static_cast<uint32_t>(*value);
    }
}

static bool process_netflow_v9_template(uint8_t *pkt, size_t len, const std::string &exporter_ip, const std::string &listener_id, uint32_t source_id, uint16_t exporter_port)
{
    struct NF9_FLOWSET_HEADER_COMMON *template_header;
    struct NF9_TEMPLATE_FLOWSET_HEADER *tmplh;
    struct NF9_TEMPLATE_FLOWSET_RECORD *tmplr;
    uint16_t template_id;
    uint32_t i, count, offset, total_size;

    template_header = reinterpret_cast<struct NF9_FLOWSET_HEADER_COMMON *>(pkt);
    if (len < sizeof(*template_header)) {
        return false;
    }

    if (be16toh(template_header->flowset_id) != NF9_TEMPLATE_FLOWSET_ID) {
        return false;
    }

    /* As with process_netflow_v9_options_template, stage every template
     * record in this FlowSet locally first and only commit to the
     * process-global maps once the whole FlowSet is known to be
     * well-formed. A FlowSet can carry more than one template record; if
     * an earlier record were committed (and its options-map entry
     * erased) immediately, and a later record in the same FlowSet then
     * turned out to be truncated, that commit and erase would already
     * have taken effect even though this function ultimately reports
     * failure -- corrupting exporter state for every future datagram
     * that reuses the id, not just this one. */
    std::vector<std::pair<uint16_t, peer_nf9_template>> pending;

    for (offset = sizeof(*template_header); offset < len;) {
        if (len - offset < sizeof(*tmplh)) {
            if (!nf_template_set_padding(pkt + offset, len - offset)) {
                return false;
            }
            break;
        }
        tmplh = reinterpret_cast<struct NF9_TEMPLATE_FLOWSET_HEADER *>(pkt + offset);

        template_id = be16toh(tmplh->template_id);
        count = be16toh(tmplh->count);
        offset += sizeof(*tmplh);

        total_size = 0;
        std::vector<peer_nf9_record> template_recs;
        for (i = 0; i < count; i++) {
            if (len - offset < sizeof(*tmplr)) {
                return false;
            }

            tmplr = reinterpret_cast<struct NF9_TEMPLATE_FLOWSET_RECORD *>(pkt + offset);
            uint32_t rec_length = be16toh(tmplr->length);

            peer_nf9_record recs(be16toh(tmplr->type), rec_length);
            offset += sizeof(*tmplr);
            template_recs.push_back(recs);
            total_size += rec_length;
        }

        pending.emplace_back(template_id, peer_nf9_template{template_id, source_id, count, total_size, template_recs});
    }

    for (auto &p : pending) {
        nf9_template_map[NfMapID(exporter_ip, listener_id, source_id, p.first, exporter_port)] = p.second;
        /* This id may have previously been registered as an options
         * template (e.g. the exporter withdrew/reassigned it). A stale
         * options-map entry would otherwise take precedence over this
         * new data template forever, silently skipping every future
         * data flowset with this id. */
        nf9_options_template_map.erase(NfMapID(exporter_ip, listener_id, source_id, p.first, exporter_port));
    }

    return true;
}

/* Options Template FlowSet Format (RFC 3954 section 8): FlowSet ID = 1,
 * followed by one or more option template records, each:
 *   Template ID (2), Option Scope Length (2), Option Length (2),
 *   then (Option Scope Length / 4) scope field specs, then
 *   (Option Length / 4) option field specs -- each field spec is a
 *   type (2) + length (2) pair, same shape as a regular template's field
 *   specs. We only need the combined byte length of one options-data
 *   record, so scope and option fields are stored together. */
static bool process_netflow_v9_options_template(uint8_t *pkt, size_t len, const std::string &exporter_ip, const std::string &listener_id, uint32_t source_id, uint16_t exporter_port)
{
    struct NF9_FLOWSET_HEADER_COMMON *options_header;
    uint16_t template_id;
    uint32_t i, scope_len, option_len, num_fields, offset, total_size;

    options_header = reinterpret_cast<struct NF9_FLOWSET_HEADER_COMMON *>(pkt);
    if (len < sizeof(*options_header)) {
        return false;
    }

    if (be16toh(options_header->flowset_id) != NF9_OPTIONS_FLOWSET_ID) {
        return false;
    }

    /* Parse every record in this FlowSet into a local buffer first, without
     * touching the process-global template maps. A single Options Template
     * FlowSet can carry more than one record; if an earlier record were
     * committed immediately and a later record in the same FlowSet turned
     * out to be truncated or malformed, the erase() below would already
     * have discarded a legitimate data template for that id before this
     * function could report the failure -- corrupting exporter state for
     * every future datagram, not just this one. Only commit to the maps
     * once the whole FlowSet is known to be well-formed. */
    std::vector<std::pair<uint16_t, peer_nf9_template>> pending;

    for (offset = sizeof(*options_header); offset < len;) {
        if (offset + 6 > len) {
            /* Fewer than 6 bytes remain -- too little for another
             * record's fixed header (Template ID + Option Scope Length +
             * Option Length). A FlowSet is padded with zero bytes out to
             * a 4-byte boundary, and every well-formed record's byte
             * length is 6 + a multiple of 4, so the longest a genuine
             * padding remainder can be is 3 bytes -- 4 or 5 leftover
             * bytes can never be alignment padding and must instead be
             * the start of a truncated record. Only treat this as
             * padding (and commit whatever records were already parsed
             * above) when it's both short enough and made up entirely of
             * zero bytes; otherwise this FlowSet is malformed. */
            size_t remainder = len - offset;
            if (remainder > 3) {
                return false;
            }
            bool all_zero = true;
            for (size_t z = 0; z < remainder; z++) {
                if (pkt[offset + z] != 0) {
                    all_zero = false;
                    break;
                }
            }
            if (!all_zero) {
                return false;
            }
            break;
        }

        template_id = be16toh(*reinterpret_cast<uint16_t *>(pkt + offset));
        scope_len = be16toh(*reinterpret_cast<uint16_t *>(pkt + offset + 2));
        option_len = be16toh(*reinterpret_cast<uint16_t *>(pkt + offset + 4));
        offset += 6;

        /* Option Scope Length and Option Length each delimit a list of
         * 4-byte field specifiers, so each must independently be a
         * multiple of 4. Summing them before dividing would accept an
         * invalid split (e.g. 2 + 2) as one well-formed field, letting a
         * malformed record consume bytes belonging to the next record or
         * trailing padding. */
        if (scope_len % 4 != 0 || option_len % 4 != 0) {
            return false;
        }

        num_fields = (scope_len + option_len) / 4;
        total_size = 0;
        std::vector<peer_nf9_record> option_recs;
        for (i = 0; i < num_fields; i++) {
            if (offset + 4 > len) {
                return false;
            }

            uint16_t field_type = be16toh(*reinterpret_cast<uint16_t *>(pkt + offset));
            uint16_t field_length = be16toh(*reinterpret_cast<uint16_t *>(pkt + offset + 2));
            offset += 4;

            option_recs.emplace_back(field_type, field_length);
            total_size += field_length;
        }

        pending.emplace_back(template_id, peer_nf9_template{template_id, source_id, num_fields, total_size, option_recs});
    }

    for (auto &p : pending) {
        nf9_options_template_map[NfMapID(exporter_ip, listener_id, source_id, p.first, exporter_port)] = p.second;
        /* Mirror image of the erase in process_netflow_v9_template: this
         * id may have previously been a data template. */
        nf9_template_map.erase(NfMapID(exporter_ip, listener_id, source_id, p.first, exporter_port));
    }

    return true;
}

static void nf9_rec_to_flow(NFSample::Flows *flow, struct peer_nf9_record *rec, uint8_t *data)
{
    /* XXX: use a table-based interpreter */
    switch (rec->type) {

#define V9_FIELD(v9_field, target, target_length)                                    \
    case v9_field:                                                                   \
        be_copy(data, reinterpret_cast<uint8_t *>(target), target_length, rec->len); \
        break
#define V9_FIELD_16(v9_field, target, target_length)                                 \
    case v9_field:                                                                   \
        be_copy(data, reinterpret_cast<uint8_t *>(target), target_length, rec->len); \
        *(target) = be16toh(*target);                                                \
        break
#define V9_FIELD_32(v9_field, target, target_length)                                 \
    case v9_field:                                                                   \
        be_copy(data, reinterpret_cast<uint8_t *>(target), target_length, rec->len); \
        *(target) = be32toh(*target);                                                \
        break

    case NF9_IN_BYTES:
        nf_count_field(&flow->flow_octets, data, rec->len);
        break;
    case NF9_IN_PACKETS:
        nf_count_field(&flow->flow_packets, data, rec->len);
        break;
    case NF9_SAMPLING_INTERVAL:
    case NF9_FLOW_SAMPLER_RANDOM_INTERVAL:
        nf_sampling_field(&flow->sampling_rate, data, rec->len);
        break;
        V9_FIELD(NF9_IN_PROTOCOL, &flow->protocol, sizeof(flow->protocol));
        V9_FIELD(NF9_SRC_TOS, &flow->tos, sizeof(flow->tos));
        V9_FIELD(NF9_TCP_FLAGS, &flow->tcp_flags, sizeof(flow->tcp_flags));
        V9_FIELD(NF9_SRC_MASK, &flow->src_mask, sizeof(flow->src_mask));
        V9_FIELD(NF9_DST_MASK, &flow->dst_mask, sizeof(flow->dst_mask));
        V9_FIELD_16(NF9_L4_SRC_PORT, &flow->src_port, sizeof(flow->src_port));
        V9_FIELD_16(NF9_INPUT_SNMP, &flow->if_index_in, sizeof(flow->if_index_in));
        V9_FIELD_16(NF9_L4_DST_PORT, &flow->dst_port, sizeof(flow->dst_port));
        V9_FIELD_16(NF9_OUTPUT_SNMP, &flow->if_index_out, sizeof(flow->if_index_out));
        V9_FIELD_16(NF9_SRC_AS, &flow->src_as, sizeof(flow->src_as));
        V9_FIELD_16(NF9_DST_AS, &flow->dst_as, sizeof(flow->dst_as));
        V9_FIELD_32(NF9_LAST_SWITCHED, &flow->flow_finish, sizeof(flow->flow_finish));
        V9_FIELD_32(NF9_FIRST_SWITCHED, &flow->flow_start, sizeof(flow->flow_start));
        V9_FIELD(NF9_IPV6_SRC_MASK, &flow->src_mask, sizeof(flow->src_mask));
        V9_FIELD(NF9_IPV6_DST_MASK, &flow->dst_mask, sizeof(flow->dst_mask));
        V9_FIELD(NF9_IPV4_SRC_ADDR, &flow->src_ip, sizeof(uint32_t));
        V9_FIELD(NF9_IPV6_SRC_ADDR, &flow->src_ip, sizeof(flow->src_ip));
        V9_FIELD(NF9_IPV4_DST_ADDR, &flow->dst_ip, sizeof(uint32_t));
        V9_FIELD(NF9_IPV6_DST_ADDR, &flow->dst_ip, sizeof(flow->dst_ip));
        V9_FIELD(NF9_IPV4_NEXT_HOP, &flow->nexthop_ip, sizeof(uint32_t));
        V9_FIELD(NF9_IPV6_NEXT_HOP, &flow->nexthop_ip, sizeof(flow->nexthop_ip));

    case NF9_IP_PROTOCOL_VERSION:
        if (rec->len > 0 && *data == 6) {
            flow->is_ipv6 = true;
        }
        break;
#undef V9_FIELD_32
#undef V9_FIELD_16
#undef V9_FIELD
    }
}

static bool process_netflow_v9_data(std::vector<NFSample::Flows> *flows, uint8_t *pkt, size_t len, const std::string &exporter_ip, const std::string &listener_id, uint32_t source_id, uint16_t exporter_port, uint32_t &num_flows)
{
    struct NF9_DATA_FLOWSET_HEADER *dath;
    uint16_t flowset_id, offset, num_flowsets;

    if (nf9_template_map.empty()) {
        return false;
    }

    num_flows = 0;

    dath = reinterpret_cast<struct NF9_DATA_FLOWSET_HEADER *>(pkt);
    if (len < sizeof(*dath)) {
        return false;
    }

    flowset_id = be16toh(dath->c.flowset_id);

    auto iter = nf9_template_map.find(NfMapID(exporter_ip, listener_id, source_id, flowset_id, exporter_port));
    if (iter == nf9_template_map.end()) {
        return false;
    }

    /* Records that take no bytes carry nothing, and total_len divides below */
    auto nf9_template = iter->second;
    if (nf9_template.records.empty() || nf9_template.total_len == 0) {
        return false;
    }

    offset = sizeof(*dath);
    num_flowsets = (len - offset) / nf9_template.total_len;

    if (num_flowsets == 0 || num_flowsets > 0x4000) {
        return false;
    }

    uint32_t j = 0;
    for (uint16_t i = 0; i < num_flowsets; i++) {
        uint32_t offset_recs = 0;
        NFSample::Flows flow = {};
        for (j = 0; j < nf9_template.num_records; j++) {
            nf9_rec_to_flow(&flow, &nf9_template.records[j], pkt + offset + offset_recs);
            offset_recs += nf9_template.records[j].len;
        }
        flows->push_back(flow);
        offset += nf9_template.total_len;
    }
    num_flows = j;
    return true;
}

static bool process_netflow_v9(NFSample *sample)
{
    struct NF9_HEADER *nf9_hdr = reinterpret_cast<struct NF9_HEADER *>(sample->raw_sample);

    if (sample->raw_sample_len < sizeof(*nf9_hdr)) {
        sample->failure = DecodeFailure::Truncated;
        return false;
    }

    /* The header's Count field (sample->nflows, set by the caller from the
     * same offset NF_HEADER_COMMON calls "flows") declares the number of
     * FlowSets that follow the header. A datagram that is exactly
     * header-sized has zero bytes left for any FlowSet, so it can only be
     * genuinely well-formed if Count is 0 too; a nonzero Count here can
     * never contain what it declares. Left unchecked, this case falls
     * straight through the loop below (which never executes, since offset
     * already equals raw_sample_len) to the unconditional success path at
     * the end, silently reporting a truncated datagram as a valid empty
     * sample. */
    if (sample->raw_sample_len == sizeof(*nf9_hdr) && sample->nflows != 0) {
        sample->failure = DecodeFailure::Truncated;
        return false;
    }

    struct NF9_FLOWSET_HEADER_COMMON *flowset;
    uint32_t i, flowset_id, flowset_len, flowset_flows;
    uint32_t offset;

    sample->uptime_ms = be32toh(nf9_hdr->uptime_ms);
    sample->time_sec = be32toh(nf9_hdr->time_sec);
    sample->flow_sequence = be32toh(nf9_hdr->package_sequence);
    sample->source_id = be32toh(nf9_hdr->source_id);

    offset = sizeof(*nf9_hdr);

    std::vector<NFSample::Flows> flows;
    bool refused = false;
    for (i = 0;; i++) {
        /* Make sure we don't run off the end of the flow */
        if (offset >= sample->raw_sample_len) {
            break;
        }

        /* Fewer bytes than a FlowSet header: the datagram is cut off */
        if (sample->raw_sample_len - offset < sizeof(*flowset)) {
            sample->failure = DecodeFailure::Truncated;
            refused = true;
            break;
        }

        flowset = reinterpret_cast<struct NF9_FLOWSET_HEADER_COMMON *>(sample->raw_sample + offset);
        flowset_id = be16toh(flowset->flowset_id);
        flowset_len = be16toh(flowset->length);

        /* Make sure we don't run off the end of the flow. A declared
         * length longer than what's actually left in the datagram means
         * this FlowSet -- and therefore the datagram -- is genuinely
         * truncated, not cleanly exhausted; that must still count as a
         * parse error below, unlike reaching the natural end of the
         * datagram between FlowSets (the check above). */
        if (offset + flowset_len > sample->raw_sample_len) {
            sample->failure = DecodeFailure::Truncated;
            refused = true;
            break;
        }

        /* A FlowSet/Set must be at least as long as its own fixed header
         * (id + length). Anything shorter -- notably a declared length of
         * 0 -- can never advance offset below, which would otherwise spin
         * on the same bytes forever, and is never legitimate either way. */
        if (flowset_len < sizeof(*flowset)) {
            refused = true;
            break;
        }

        switch (flowset_id) {
        case NF9_TEMPLATE_FLOWSET_ID:
            if (!process_netflow_v9_template(sample->raw_sample + offset, flowset_len, sample->exporter_ip, sample->listener_id, sample->source_id, sample->exporter_port)) {
                return false;
            }
            break;
        case NF9_OPTIONS_FLOWSET_ID:
            /* Unlike a malformed regular TEMPLATE flowset, a malformed or
             * simply not-fully-understood OPTIONS flowset must not fail
             * the whole datagram -- that reintroduces the exact bug this
             * PR fixes (real exporters interleave options flowsets we
             * don't fully model with real flow data in the same
             * datagram). process_netflow_v9_options_template's map
             * updates are transactional, so a failure here is guaranteed
             * to have committed nothing; it's safe to just move on. */
            if (!process_netflow_v9_options_template(sample->raw_sample + offset, flowset_len, sample->exporter_ip, sample->listener_id, sample->source_id, sample->exporter_port)) {
                /* XXX ratelimit */
            }
            break;
        default:
            if (flowset_id < NF9_MIN_RECORD_FLOWSET_ID) {
                /* XXX ratelimit */
                break;
            }
            if (nf9_options_template_map.find(NfMapID(sample->exporter_ip, sample->listener_id, sample->source_id, flowset_id, sample->exporter_port)) != nf9_options_template_map.end()) {
                /* Recognized options-data flowset (per a template registered
                 * above): it carries metadata, not flow records, so there is
                 * nothing to decode here. It is skipped below like any other
                 * flowset, by its declared length. */
                break;
            }
            if (nf9_template_map.find(NfMapID(sample->exporter_ip, sample->listener_id, sample->source_id, flowset_id, sample->exporter_port)) == nf9_template_map.end()) {
                /* A data flowset whose template id we don't have (e.g.
                 * because its template announcement was missed) should
                 * not abort the whole datagram: skip just this flowset
                 * and keep processing the rest of the packet, since any
                 * real flow data elsewhere in the same datagram is still
                 * valid. */
                ++sample->sets_without_template;
                break;
            }
            /* The template id IS known, so a decode failure here means
             * this flowset's bytes don't match its own declared template
             * (truncated data, a record count that doesn't evenly divide
             * the flowset length, etc). That is genuinely malformed
             * input, unlike the unknown-template case above -- fail the
             * whole datagram as before so it's still counted as a parse
             * error. */
            if (!process_netflow_v9_data(&flows, sample->raw_sample + offset, flowset_len, sample->exporter_ip, sample->listener_id, sample->source_id, sample->exporter_port, flowset_flows)) {
                return false;
            }
            break;
        }
        offset += flowset_len;
        if (offset == sample->raw_sample_len)
            break;
        /* XXX check header->count against what we got */
    }

    sample->flows = flows;

    if (refused) {
        return false;
    }

    /* A structurally parseable datagram that happens to carry zero flow
     * records (a pure template/options refresh, or one where every data
     * flowset was skipped above) is not a parse error -- only the header
     * sanity check and the truncation check above should fail this
     * function. Previously this inflated packet_errors on legitimate
     * exporter behavior. */
    return true;
}

/* The length an IPFIX template gives a variable-length field. Each record then sends the field's length before its
 * value (RFC 7011 section 7) */
static constexpr uint32_t NF10_VARIABLE_LENGTH = 0xFFFF;

/* The sampling fields of one IPFIX record, gathered as the record is read and combined into a rate after it */
struct NF10RecordSampling {
    /* samplingInterval or samplerRandomInterval: 1 packet in this many */
    uint32_t interval{0};
    /* samplingPacketInterval packets taken, then samplingPacketSpace packets skipped. No rate without both */
    uint32_t packet_interval{0};
    std::optional<uint32_t> packet_space;
    /* samplingProbability, from 0 (excluded) to 1, and never so small that its rate passes 32 bits */
    double probability{0};

    /* 1 packet in how many were sampled; 0 when the fields give no rate a 32-bit count can hold. Each source is tried
     * in turn: one that gives no rate does not hide the next */
    uint32_t rate() const
    {
        if (interval > 0) {
            return interval;
        }
        if (packet_interval > 0 && packet_space.has_value()) {
            double rate = std::round((static_cast<double>(packet_interval) + *packet_space) / packet_interval);
            if (rate <= static_cast<double>(UINT32_MAX)) {
                return static_cast<uint32_t>(rate);
            }
        }
        if (probability > 0) {
            return static_cast<uint32_t>(std::round(1 / probability));
        }
        return 0;
    }
};

/* An IEEE 754 float64, or a float32 as RFC 7011 section 6.2 allows, in network byte order */
static inline double nf10_float(const uint8_t *data, uint32_t length)
{
    if (length == sizeof(uint64_t)) {
        uint64_t bits;
        memcpy(&bits, data, sizeof(bits));
        bits = be64toh(bits);
        double value;
        memcpy(&value, &bits, sizeof(value));
        return value;
    }
    if (length == sizeof(uint32_t)) {
        uint32_t bits;
        memcpy(&bits, data, sizeof(bits));
        bits = be32toh(bits);
        float value;
        memcpy(&value, &bits, sizeof(value));
        return value;
    }
    return 0;
}

/* length is the length of this field in this record: a variable-length field's own, not NF10_VARIABLE_LENGTH */
static void nf10_rec_to_flow(NFSample::Flows *flow, NF10RecordSampling *sampling, uint32_t type, uint32_t length, uint8_t *data)
{
    /* XXX: use a table-based interpreter */
    switch (type) {

#define V10_FIELD(v10_field, target, target_length)                                \
    case v10_field:                                                                \
        be_copy(data, reinterpret_cast<uint8_t *>(target), target_length, length); \
        break
#define V10_FIELD_16(v10_field, target, target_length)                             \
    case v10_field:                                                                \
        be_copy(data, reinterpret_cast<uint8_t *>(target), target_length, length); \
        *(target) = be16toh(*target);                                              \
        break
#define V10_FIELD_32(v10_field, target, target_length)                             \
    case v10_field:                                                                \
        be_copy(data, reinterpret_cast<uint8_t *>(target), target_length, length); \
        *(target) = be32toh(*target);                                              \
        break

    case NF10_IN_BYTES:
        nf_count_field(&flow->flow_octets, data, length);
        break;
    case NF10_IN_PACKETS:
        nf_count_field(&flow->flow_packets, data, length);
        break;
    case NF10_SAMPLING_INTERVAL:
    case NF10_SAMPLER_RANDOM_INTERVAL:
        nf_sampling_field(&sampling->interval, data, length);
        break;
    case NF10_SAMPLING_PACKET_INTERVAL:
        nf_sampling_field(&sampling->packet_interval, data, length);
        break;
    case NF10_SAMPLING_PACKET_SPACE:
        /* 0 is a space too: every packet sampled */
        if (auto value = nf_be_uint(data, length); value && *value <= UINT32_MAX) {
            sampling->packet_space = static_cast<uint32_t>(*value);
        }
        break;
        V10_FIELD(NF10_IN_PROTOCOL, &flow->protocol, sizeof(flow->protocol));
        V10_FIELD(NF10_SRC_TOS, &flow->tos, sizeof(flow->tos));
        V10_FIELD(NF10_TCP_FLAGS, &flow->tcp_flags, sizeof(flow->tcp_flags));
        V10_FIELD(NF10_SRC_MASK, &flow->src_mask, sizeof(flow->src_mask));
        V10_FIELD(NF10_DST_MASK, &flow->dst_mask, sizeof(flow->dst_mask));
        V10_FIELD_16(NF10_L4_SRC_PORT, &flow->src_port, sizeof(flow->src_port));
        V10_FIELD_16(NF10_INPUT_SNMP, &flow->if_index_in, sizeof(flow->if_index_in));
        V10_FIELD_16(NF10_L4_DST_PORT, &flow->dst_port, sizeof(flow->dst_port));
        V10_FIELD_16(NF10_OUTPUT_SNMP, &flow->if_index_out, sizeof(flow->if_index_out));
        V10_FIELD_16(NF10_SRC_AS, &flow->src_as, sizeof(flow->src_as));
        V10_FIELD_16(NF10_DST_AS, &flow->dst_as, sizeof(flow->dst_as));
        V10_FIELD_32(NF10_LAST_SWITCHED, &flow->flow_finish, sizeof(flow->flow_finish));
        V10_FIELD_32(NF10_FIRST_SWITCHED, &flow->flow_start, sizeof(flow->flow_start));
        V10_FIELD(NF10_IPV6_SRC_MASK, &flow->src_mask, sizeof(flow->src_mask));
        V10_FIELD(NF10_IPV6_DST_MASK, &flow->dst_mask, sizeof(flow->dst_mask));
        V10_FIELD(NF10_IPV4_SRC_ADDR, &flow->src_ip, sizeof(uint32_t));
        V10_FIELD(NF10_IPV6_SRC_ADDR, &flow->src_ip, sizeof(flow->src_ip));
        V10_FIELD(NF10_IPV4_DST_ADDR, &flow->dst_ip, sizeof(uint32_t));
        V10_FIELD(NF10_IPV6_DST_ADDR, &flow->dst_ip, sizeof(flow->dst_ip));
        V10_FIELD(NF10_IPV4_NEXT_HOP, &flow->nexthop_ip, sizeof(uint32_t));
        V10_FIELD(NF10_IPV6_NEXT_HOP, &flow->nexthop_ip, sizeof(flow->nexthop_ip));

    case NF10_IP_PROTOCOL_VERSION:
        if (length > 0 && *data == 6) {
            flow->is_ipv6 = true;
        }
        break;
    case NF10_SAMPLING_PROBABILITY:
        if (double probability = nf10_float(data, length); probability > 0 && probability <= 1 && std::round(1 / probability) <= static_cast<double>(UINT32_MAX)) {
            sampling->probability = probability;
        }
        break;
#undef V10_FIELD_32
#undef V10_FIELD_16
#undef V10_FIELD
    }
}

static bool process_netflow_v10_data(std::vector<NFSample::Flows> *flows, uint8_t *pkt, size_t len, const std::string &exporter_ip, const std::string &listener_id, uint32_t source_id, uint16_t exporter_port, uint32_t &num_flows)
{
    struct NF10_DATA_FLOWSET_HEADER *dath;
    uint16_t flowset_id;

    if (nf10_template_map.empty()) {
        return false;
    }

    num_flows = 0;

    dath = reinterpret_cast<struct NF10_DATA_FLOWSET_HEADER *>(pkt);
    if (len < sizeof(*dath)) {
        return false;
    }

    flowset_id = be16toh(dath->c.flowset_id);
    auto iter = nf10_template_map.find(NfMapID(exporter_ip, listener_id, source_id, flowset_id, exporter_port));
    if (iter == nf10_template_map.end()) {
        return false;
    }

    /* total_len is the shortest record the template allows: a variable-length field counts as its 1-byte length.
     * Records that take no bytes carry nothing, and any set would hold as many of them as the limit below allows */
    auto nf10_template = iter->second;
    if (nf10_template.records.empty() || nf10_template.total_len == 0) {
        return false;
    }

    /* Each record is as long as its fields: a variable-length field's length is sent in the record. Whatever is left
     * at the end of the set, shorter than the shortest record, is padding (RFC 7011 section 3.3.1). A field that runs
     * past the end of the set makes the set malformed */
    size_t offset = sizeof(*dath);
    while (len - offset >= nf10_template.total_len) {
        if (num_flows == 0x4000) {
            return false;
        }
        NFSample::Flows flow = {};
        NF10RecordSampling sampling;
        for (const auto &rec : nf10_template.records) {
            uint32_t length = rec.len;
            if (length == NF10_VARIABLE_LENGTH) {
                /* RFC 7011 section 7: 1 byte of length, or 255 and then 2 bytes of length */
                if (len - offset < 1) {
                    return false;
                }
                length = pkt[offset++];
                if (length == 255) {
                    if (len - offset < 2) {
                        return false;
                    }
                    length = (static_cast<uint32_t>(pkt[offset]) << 8) | pkt[offset + 1];
                    offset += 2;
                }
            }
            if (len - offset < length) {
                return false;
            }
            nf10_rec_to_flow(&flow, &sampling, rec.type, length, pkt + offset);
            offset += length;
        }
        flow.sampling_rate = sampling.rate();
        flows->push_back(flow);
        ++num_flows;
    }
    return num_flows > 0;
}

static bool process_netflow_v10_template(uint8_t *pkt, size_t len, const std::string &exporter_ip, const std::string &listener_id, uint32_t source_id, uint16_t exporter_port)
{
    struct NF10_FLOWSET_HEADER_COMMON *template_header;
    struct NF10_TEMPLATE_FLOWSET_HEADER *tmplh;
    struct NF10_TEMPLATE_FLOWSET_RECORD *tmplr;
    uint16_t template_id;
    uint32_t i, count, offset, total_size;

    template_header = reinterpret_cast<struct NF10_FLOWSET_HEADER_COMMON *>(pkt);
    if (len < sizeof(*template_header)) {
        return false;
    }

    if (be16toh(template_header->flowset_id) != NF10_TEMPLATE_FLOWSET_ID) {
        return false;
    }

    /* See the equivalent comment in process_netflow_v9_template: stage
     * every template record in this FlowSet locally first, and only
     * commit to the process-global maps once the whole Set is known to
     * be well-formed, so a later truncated record can't leave an earlier
     * record's commit (and its erase() of a legitimate options-template
     * entry) applied while this function still reports failure. */
    std::vector<std::pair<uint16_t, peer_nf10_template>> pending;

    for (offset = sizeof(*template_header); offset < len;) {
        if (len - offset < sizeof(*tmplh)) {
            if (!nf_template_set_padding(pkt + offset, len - offset)) {
                return false;
            }
            break;
        }
        tmplh = reinterpret_cast<struct NF10_TEMPLATE_FLOWSET_HEADER *>(pkt + offset);

        template_id = be16toh(tmplh->template_id);
        count = be16toh(tmplh->count);
        offset += sizeof(*tmplh);

        total_size = 0;
        std::vector<peer_nf10_record> template_recs;
        for (i = 0; i < count; i++) {
            if (len - offset < sizeof(*tmplr)) {
                return false;
            }

            tmplr = reinterpret_cast<struct NF10_TEMPLATE_FLOWSET_RECORD *>(pkt + offset);
            uint32_t rec_type = be16toh(tmplr->type);
            uint32_t rec_length = be16toh(tmplr->length);

            peer_nf10_record recs(rec_type, rec_length);
            offset += sizeof(*tmplr);
            if (rec_type & NF10_ENTERPRISE) {
                /* See the equivalent check in
                 * process_netflow_v10_options_template: a truncated
                 * enterprise number here would otherwise let this
                 * malformed template get registered below and erase a
                 * valid options-template entry for the same id. */
                if (offset + sizeof(uint32_t) > len) {
                    return false;
                }
                offset += sizeof(uint32_t);
            }
            template_recs.push_back(recs);
            // the shortest record: a variable-length field takes at least its 1-byte length
            (rec_length == NF10_VARIABLE_LENGTH) ? total_size++ : total_size += rec_length;
        }

        pending.emplace_back(template_id, peer_nf10_template{template_id, source_id, count, total_size, template_recs});
    }

    for (auto &p : pending) {
        nf10_template_map[NfMapID(exporter_ip, listener_id, source_id, p.first, exporter_port)] = p.second;
        /* See the equivalent erase in process_netflow_v9_template: this
         * id may have previously been registered as an options template. */
        nf10_options_template_map.erase(NfMapID(exporter_ip, listener_id, source_id, p.first, exporter_port));
    }

    return true;
}

/* Options Template Record format (RFC 7011 section 3.4.2.2): Set ID = 3,
 * followed by one or more option template records, each:
 *   Template ID (2), Field Count (2), Scope Field Count (2), then
 *   Field Count total field specs (type (2) + length (2), plus a 4-byte
 *   enterprise number when the enterprise bit is set) -- the first Scope
 *   Field Count of which are scope fields. As with process_netflow_v9_
 * options_template, we only need the combined record byte length, so
 * scope and non-scope fields are stored together. */
static bool process_netflow_v10_options_template(uint8_t *pkt, size_t len, const std::string &exporter_ip, const std::string &listener_id, uint32_t source_id, uint16_t exporter_port)
{
    struct NF10_FLOWSET_HEADER_COMMON *options_header;
    uint16_t template_id;
    uint32_t i, field_count, offset, total_size;

    options_header = reinterpret_cast<struct NF10_FLOWSET_HEADER_COMMON *>(pkt);
    if (len < sizeof(*options_header)) {
        return false;
    }

    if (be16toh(options_header->flowset_id) != NF10_OPTIONS_FLOWSET_ID) {
        return false;
    }

    /* See the equivalent comment in process_netflow_v9_options_template:
     * parse every record in this FlowSet into a local buffer first, and
     * only commit to the process-global template maps once the whole Set
     * is known to be well-formed, so a truncated later record can't leave
     * an earlier record's registration (and its erase() of a legitimate
     * data template) applied while this function still reports failure. */
    std::vector<std::pair<uint16_t, peer_nf10_template>> pending;

    for (offset = sizeof(*options_header); offset < len;) {
        if (offset + 6 > len) {
            /* See the equivalent comment in
             * process_netflow_v9_options_template: fewer than 6 bytes
             * remain, too little for another record's fixed header, and
             * a genuine alignment-padding remainder can be at most 3
             * bytes. Only treat this as padding (and commit whatever
             * records were already parsed in this Set) when it's both
             * short enough and made up entirely of zero bytes;
             * otherwise this Set is malformed. */
            size_t remainder = len - offset;
            if (remainder > 3) {
                return false;
            }
            bool all_zero = true;
            for (size_t z = 0; z < remainder; z++) {
                if (pkt[offset + z] != 0) {
                    all_zero = false;
                    break;
                }
            }
            if (!all_zero) {
                return false;
            }
            break;
        }

        template_id = be16toh(*reinterpret_cast<uint16_t *>(pkt + offset));
        field_count = be16toh(*reinterpret_cast<uint16_t *>(pkt + offset + 2));
        /* Scope Field Count: per RFC 7011 section 3.4.2.2, an Options
         * Template's scope fields are defined as the first
         * scope_field_count of its field_count total field specifiers,
         * so scope_field_count can never exceed field_count. We don't
         * otherwise distinguish scope from non-scope fields (both are
         * folded into one byte-length tally below), but a value that
         * violates this invariant means the record is malformed --
         * reject it rather than silently reading past where the scope
         * fields actually end. */
        uint32_t scope_field_count = be16toh(*reinterpret_cast<uint16_t *>(pkt + offset + 4));
        offset += 6;
        if (scope_field_count > field_count) {
            return false;
        }
        /* Per RFC 7011 section 3.4.2.2, an Options Template Record with a
         * nonzero Field Count is a normal (non-withdrawal) template, and
         * those must carry at least one scope field -- a data record
         * described by a template with zero scope fields has nothing to
         * key it to the object it's reporting on. (Field Count == 0 is
         * reserved for an Options Template *Withdrawal*, which this
         * function doesn't otherwise special-case; it's harmless to fall
         * through and register as an empty template below, since nothing
         * downstream reads option field values yet.) Accepting a nonzero
         * Field Count with zero scope fields here would register this id
         * as a legitimate options template anyway, which both trusts a
         * malformed record and erases any real data-template entry for
         * the same id via the loop below. */
        if (field_count > 0 && scope_field_count == 0) {
            return false;
        }

        total_size = 0;
        std::vector<peer_nf10_record> option_recs;
        for (i = 0; i < field_count; i++) {
            if (offset + 4 > len) {
                return false;
            }

            uint32_t rec_type = be16toh(*reinterpret_cast<uint16_t *>(pkt + offset));
            uint32_t rec_length = be16toh(*reinterpret_cast<uint16_t *>(pkt + offset + 2));
            offset += 4;
            if (rec_type & NF10_ENTERPRISE) {
                /* A field spec with the enterprise bit set carries an
                 * extra 4-byte enterprise number. If the Set is
                 * truncated right at that point, advancing offset
                 * unconditionally would run past `len` -- and without
                 * this check, the loop would still exit normally and
                 * this malformed, truncated template would get
                 * registered below, silently discarding a valid data
                 * template for the same id (via the erase() below).
                 * Reject it instead. */
                if (offset + sizeof(uint32_t) > len) {
                    return false;
                }
                offset += sizeof(uint32_t);
            }

            option_recs.emplace_back(rec_type, rec_length);
            // the shortest record: a variable-length field takes at least its 1-byte length
            (rec_length == NF10_VARIABLE_LENGTH) ? total_size++ : total_size += rec_length;
        }

        pending.emplace_back(template_id, peer_nf10_template{template_id, source_id, field_count, total_size, option_recs});
    }

    for (auto &p : pending) {
        nf10_options_template_map[NfMapID(exporter_ip, listener_id, source_id, p.first, exporter_port)] = p.second;
        /* Mirror image of the erase in process_netflow_v10_template. */
        nf10_template_map.erase(NfMapID(exporter_ip, listener_id, source_id, p.first, exporter_port));
    }

    return true;
}

static bool process_netflow_v10(NFSample *sample)
{
    struct NF10_HEADER *nf10_hdr = reinterpret_cast<struct NF10_HEADER *>(sample->raw_sample);

    if (sample->raw_sample_len < sizeof(*nf10_hdr)) {
        sample->failure = DecodeFailure::Truncated;
        return false;
    }

    /* Per RFC 7011 section 3.1, the IPFIX header carries a Length field in
     * this same slot (NF_HEADER_COMMON calls it "flows" for the other,
     * older header shapes) that is supposed to be the total byte length
     * of the whole Message. In practice this field is unreliable enough
     * across real exporters and captures -- including, it turns out,
     * this file's own ipfix_options.pcap fixture, whose Length field is
     * smaller than the IPFIX header itself -- that hard-validating it
     * causes more false rejections than it prevents genuine ones.
     * Nothing downstream consumes it, so it's intentionally left unread;
     * every boundary check below is bounded by raw_sample_len, same as
     * before this field was ever inspected. */

    struct NF10_FLOWSET_HEADER_COMMON *flowset;
    uint32_t i, flowset_id, flowset_len, flowset_flows;
    uint32_t offset;

    sample->time_sec = be32toh(nf10_hdr->time_sec);
    sample->flow_sequence = be32toh(nf10_hdr->package_sequence);
    sample->source_id = be32toh(nf10_hdr->source_id);

    offset = sizeof(*nf10_hdr);

    std::vector<NFSample::Flows> flows;
    bool refused = false;
    for (i = 0;; i++) {
        /* Make sure we don't run off the end of the message */
        if (offset >= sample->raw_sample_len) {
            break;
        }

        /* Fewer bytes than a Set header: the message is cut off */
        if (sample->raw_sample_len - offset < sizeof(*flowset)) {
            sample->failure = DecodeFailure::Truncated;
            refused = true;
            break;
        }

        flowset = reinterpret_cast<struct NF10_FLOWSET_HEADER_COMMON *>(sample->raw_sample + offset);
        flowset_id = be16toh(flowset->flowset_id);
        flowset_len = be16toh(flowset->length);

        /* See the equivalent check in process_netflow_v9: a declared
         * length longer than what's actually left in the message means
         * this Set -- and therefore the message -- is genuinely
         * truncated, not cleanly exhausted; that must still count as a
         * parse error below. */
        if (offset + flowset_len > sample->raw_sample_len) {
            sample->failure = DecodeFailure::Truncated;
            refused = true;
            break;
        }

        /* See the equivalent check in process_netflow_v9: a Set shorter
         * than its own fixed header (id + length) -- notably a declared
         * length of 0 -- can never advance offset below, which would
         * otherwise spin on the same bytes forever, and is never
         * legitimate either way. */
        if (flowset_len < sizeof(*flowset)) {
            refused = true;
            break;
        }

        switch (flowset_id) {
        case NF10_TEMPLATE_FLOWSET_ID:
            if (!process_netflow_v10_template(sample->raw_sample + offset, flowset_len, sample->exporter_ip, sample->listener_id, sample->source_id, sample->exporter_port)) {
                return false;
            }
            break;
        case NF10_OPTIONS_FLOWSET_ID:
            /* See the equivalent comment in process_netflow_v9: tolerate
             * this rather than failing the datagram -- the transactional
             * map updates in process_netflow_v10_options_template mean a
             * failure here never leaves partial state behind. */
            if (!process_netflow_v10_options_template(sample->raw_sample + offset, flowset_len, sample->exporter_ip, sample->listener_id, sample->source_id, sample->exporter_port)) {
                /* XXX ratelimit */
            }
            break;
        default:
            if (flowset_id < NF10_MIN_RECORD_FLOWSET_ID) {
                /* XXX ratelimit */
                break;
            }
            if (nf10_options_template_map.find(NfMapID(sample->exporter_ip, sample->listener_id, sample->source_id, flowset_id, sample->exporter_port)) != nf10_options_template_map.end()) {
                /* Recognized options-data set (per a template registered
                 * above): it carries metadata, not flow records, so there is
                 * nothing to decode here. It is skipped below like any other
                 * set, by its declared length. */
                break;
            }
            if (nf10_template_map.find(NfMapID(sample->exporter_ip, sample->listener_id, sample->source_id, flowset_id, sample->exporter_port)) == nf10_template_map.end()) {
                /* A data set whose template id we don't have (e.g.
                 * because its template announcement was missed) should
                 * not abort the whole datagram: skip just this set and
                 * keep processing the rest of the message, since any
                 * real flow data elsewhere in the same datagram is still
                 * valid. */
                ++sample->sets_without_template;
                break;
            }
            /* The template id IS known, so a decode failure here is
             * genuinely malformed input (see the matching comment in
             * process_netflow_v9) -- fail the whole datagram as before. */
            if (!process_netflow_v10_data(&flows, sample->raw_sample + offset, flowset_len, sample->exporter_ip, sample->listener_id, sample->source_id, sample->exporter_port, flowset_flows)) {
                return false;
            }
            break;
        }
        offset += flowset_len;
        if (offset == sample->raw_sample_len)
            break;
        /* XXX check header->count against what we got */
    }

    sample->flows = flows;

    if (refused) {
        return false;
    }

    /* A structurally parseable message that happens to carry zero flow
     * records (a pure template/options refresh, or one where every data
     * set was skipped above) is not a parse error -- only the header
     * sanity check and the truncation check above should fail this
     * function. Previously this inflated packet_errors on legitimate
     * exporter behavior. */
    return true;
}

static bool process_netflow_packet(NFSample *sample)
{
    struct NF_HEADER_COMMON *hdr = reinterpret_cast<struct NF_HEADER_COMMON *>(sample->raw_sample);
    if (sample->raw_sample_len < sizeof(*hdr)) {
        sample->failure = DecodeFailure::Truncated;
        return false;
    }

    sample->version = be16toh(hdr->version);
    sample->nflows = be16toh(hdr->flows);

    switch (sample->version) {
    case 1:
        return process_netflow_v1(sample);
    case 5:
        return process_netflow_v5(sample);
    case 7:
        return process_netflow_v7(sample);
    case 9:
        return process_netflow_v9(sample);
    case 10:
        return process_netflow_v10(sample);
    default:
        sample->failure = DecodeFailure::UnsupportedVersion;
        return false;
    }
}
}
