/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#include "DnsMessage.h"
#ifdef __GNUC__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wold-style-cast"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wzero-as-null-pointer-constant"
#endif
#include <pcapplusplus/DnsLayer.h>
#ifdef __GNUC__
#pragma GCC diagnostic pop
#endif
#include <cctype>

namespace visor::input::netprobe {

bool iequals(const std::string &a, const std::string &b)
{
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

std::string dns_wire_qname(const std::string &qname)
{
    return (qname == ".") ? std::string() : qname;
}

std::string build_dns_query(const std::string &wire_qname, uint16_t qtype_code)
{
    pcpp::DnsLayer q;
    // addQuery fails only when it cannot extend the layer, which a detached layer always can
    q.addQuery(wire_qname, static_cast<pcpp::DnsType>(qtype_code), pcpp::DNS_CLASS_IN);
    q.getDnsHeader()->recursionDesired = 1;
    q.getDnsHeader()->transactionID = 0;
    return std::string(reinterpret_cast<const char *>(q.getData()), q.getDataLen());
}

bool dns_question_matches(const pcpp::DnsLayer &dns, const std::string &wire_qname, uint16_t qtype_code)
{
    auto *query = dns.getFirstQuery();
    return query && static_cast<uint16_t>(query->getDnsType()) == qtype_code && query->getDnsClass() == pcpp::DNS_CLASS_IN
        && iequals(query->getName(), wire_qname);
}

bool dns_response_fully_parsed(const pcpp::DnsLayer &dns)
{
    size_t answers_parsed = 0;
    for (auto *r = dns.getFirstAnswer(); r != nullptr; r = dns.getNextAnswer(r)) {
        ++answers_parsed;
    }
    if (answers_parsed < dns.getAnswerCount()) {
        return false;
    }
    size_t authority_parsed = 0;
    for (auto *r = dns.getFirstAuthority(); r != nullptr; r = dns.getNextAuthority(r)) {
        ++authority_parsed;
    }
    return authority_parsed >= dns.getAuthorityCount();
}

}
