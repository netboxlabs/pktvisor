/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#pragma once

#include <cstdint>
#include <string>

namespace pcpp {
class DnsLayer;
}

// DNS query building and response checks shared by the doh and dns probes.
namespace visor::input::netprobe {

// Case-insensitive ASCII string equality (DNS names compare case-insensitively).
bool iequals(const std::string &a, const std::string &b);

// The name as pcpp encodes and decodes it: the root "." is the empty name.
std::string dns_wire_qname(const std::string &qname);

// A query for wire_qname and qtype_code in class IN, with RD set and transaction ID 0, in wire format.
// wire_qname is at most 250 characters, as the config checks: pcpp builds the question in a 256-byte buffer.
std::string build_dns_query(const std::string &wire_qname, uint16_t qtype_code);

// Whether the response's first question is wire_qname, in any case, with qtype_code and class IN.
bool dns_question_matches(const pcpp::DnsLayer &dns, const std::string &wire_qname, uint16_t qtype_code);

// Whether every answer and authority record the header declares parsed. pcpp stops at the first record
// that runs past the buffer, so a truncated or malformed section parses fewer records than declared; a
// NODATA response (0 answers) passes. The additional section is not checked: it commonly carries an
// EDNS OPT record, and an OPT-parsing edge case must not fail a healthy resolver.
bool dns_response_fully_parsed(const pcpp::DnsLayer &dns);

}
