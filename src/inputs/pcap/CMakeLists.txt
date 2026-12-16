message(STATUS "Input Module: Pcap")

add_library(VisorInputPcap STATIC
        PcapInputModulePlugin.cpp
        PcapInputStream.cpp
        afpacket.cpp
        )
add_library(Visor::Input::Pcap ALIAS VisorInputPcap)

target_include_directories(VisorInputPcap
        INTERFACE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
        )

target_link_libraries(VisorInputPcap
        PUBLIC
        Visor::Core
        Visor::Lib::Tcp
        Visor::Lib::Utils
        )

set(VISOR_STATIC_PLUGINS ${VISOR_STATIC_PLUGINS} Visor::Input::Pcap PARENT_SCOPE)

## TEST SUITE
add_executable(unit-tests-input-pcap
        tests/test_iface.cpp
        tests/test_mock_traffic.cpp
        tests/test_parse_pcap.cpp
        tests/test_replay_locks.cpp)

find_package(Catch2 REQUIRED)

target_link_libraries(unit-tests-input-pcap
        PRIVATE Visor::Input::Pcap
        Visor::Lib::Test
        Catch2::Catch2WithMain)

add_test(NAME unit-tests-input-pcap
        WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}/src
        COMMAND unit-tests-input-pcap)