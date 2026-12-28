
set(FIXTURE_DIR ${PROJECT_SOURCE_DIR}/src/tests/fixtures)
# a list, so the option and its value reach pktvisor-reader as two arguments
set(HOST_VAR -H 127.0.0.1/32)
set(PCAP_BINARY ${CMAKE_BINARY_DIR}/bin/pktvisor-reader)
set(INT_SH ${PROJECT_SOURCE_DIR}/integration_tests/integration.sh)
set(WORKING_DIR ${PROJECT_SOURCE_DIR}/integration_tests)

macro(visor_pcap_int_test name)
    add_test(NAME ${name}
            WORKING_DIRECTORY ${WORKING_DIR}
            COMMAND ${INT_SH} ${PCAP_BINARY} -- ${HOST_VAR} --geo-city ${FIXTURE_DIR}/GeoIP2-City-Test.mmdb --geo-asn ${FIXTURE_DIR}/GeoIP2-ISP-Test.mmdb ${FIXTURE_DIR}/${name}.pcap)
endmacro()

# a pcap of flow packets; type is the reader's input type (sflow or netflow, which also reads IPFIX), and
# window is the output's window key ("5m" for the default 5 periods). Any further arguments go to the reader.
# Every flow capture tested has an interface with flows, so the output has a cardinality section.
macro(visor_flow_int_test type name window)
    add_test(NAME ${type}_${name}
            WORKING_DIRECTORY ${WORKING_DIR}
            COMMAND ${INT_SH} ${PCAP_BINARY} --expect "{\"${window}\":{\"flow\":" --expect "\"cardinality\"" -- -i ${type} ${ARGN} ${FIXTURE_DIR}/${name}.pcap)
endmacro()

visor_pcap_int_test(dns_ipv4_udp)
visor_pcap_int_test(dns_ipv4_tcp)
visor_pcap_int_test(dns_ipv6_udp)
visor_pcap_int_test(dns_ipv6_tcp)
visor_pcap_int_test(dhcp-flow)

visor_flow_int_test(sflow ecmp 5m)
visor_flow_int_test(netflow nf9 1m --periods 1)
visor_flow_int_test(netflow ipfix 5m)

# this allows local, non-public integration tests (for example, on private pcap data)
#add_test(NAME external-tests
#        WORKING_DIRECTORY ${WORKING_DIR}
#        COMMAND ${PROJECT_SOURCE_DIR}/integration_tests/external.sh ${PCAP_BINARY}
#        )
