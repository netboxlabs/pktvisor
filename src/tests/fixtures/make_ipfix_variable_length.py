"""Write an IPFIX capture whose records carry a variable-length field.

Each IPv4 UDP or TCP packet of the input capture becomes one IPFIX data record:
the packet's addresses, the whole frame as dataLinkFrameSection (IE 315,
variable length), then its ports, protocol, IP length, a packet count of 1 and
two interface indexes. A frame of 255 bytes or more is sent with the 3-byte
length form (RFC 7011 section 7). Records go out six to a message; the first
message also carries the template.

ipfix_variable_length.pcap was made from dns_udp_mixed_rcode.pcap, from the src directory:

    python3 tests/fixtures/make_ipfix_variable_length.py \
        tests/fixtures/dns_udp_mixed_rcode.pcap tests/fixtures/ipfix_variable_length.pcap
"""

import struct
import sys

TEMPLATE_ID = 256
DOMAIN_ID = 1
RECORDS_PER_MESSAGE = 6
EXPORTER = bytes([192, 0, 2, 10])
COLLECTOR = bytes([192, 0, 2, 20])
EXPORTER_PORT = 50000
COLLECTOR_PORT = 4739
VARIABLE = 0xFFFF

# (information element, length)
FIELDS = [
    (8, 4),  # sourceIPv4Address
    (12, 4),  # destinationIPv4Address
    (315, VARIABLE),  # dataLinkFrameSection
    (7, 2),  # sourceTransportPort
    (11, 2),  # destinationTransportPort
    (4, 1),  # protocolIdentifier
    (1, 8),  # octetDeltaCount
    (2, 8),  # packetDeltaCount
    (10, 4),  # ingressInterface
    (14, 4),  # egressInterface
]


def read_pcap(path):
    data = open(path, "rb").read()
    magic = struct.unpack("<I", data[:4])[0]
    if magic == 0xA1B2C3D4:
        endian = "<"
    elif magic == 0xD4C3B2A1:
        endian = ">"
    else:
        sys.exit(f"{path}: not a microsecond pcap file")
    if struct.unpack(endian + "I", data[20:24])[0] != 1:
        sys.exit(f"{path}: not an Ethernet capture")
    offset = 24
    while offset + 16 <= len(data):
        sec, usec, incl, _ = struct.unpack(endian + "IIII", data[offset : offset + 16])
        offset += 16
        yield sec, usec, data[offset : offset + incl]
        offset += incl


def record(frame):
    if struct.unpack(">H", frame[12:14])[0] != 0x0800:
        return None
    ip = frame[14:]
    if ip[0] >> 4 != 4 or ip[9] not in (6, 17):
        return None
    ihl = (ip[0] & 0x0F) * 4
    total_length = struct.unpack(">H", ip[2:4])[0]
    src_port, dst_port = struct.unpack(">HH", ip[ihl : ihl + 4])
    if len(frame) < 255:
        section = bytes([len(frame)]) + frame
    else:
        section = bytes([255]) + struct.pack(">H", len(frame)) + frame
    return (
        ip[12:16]
        + ip[16:20]
        + section
        + struct.pack(">HHBQQII", src_port, dst_port, ip[9], total_length, 1, 1, 2)
    )


def template_set():
    fields = b"".join(struct.pack(">HH", ie, length) for ie, length in FIELDS)
    body = struct.pack(">HH", TEMPLATE_ID, len(FIELDS)) + fields
    return struct.pack(">HH", 2, 4 + len(body)) + body


def message(sec, sequence, records, with_template):
    sets = template_set() if with_template else b""
    data = b"".join(records)
    sets += struct.pack(">HH", TEMPLATE_ID, 4 + len(data)) + data
    return struct.pack(">HHIII", 10, 16 + len(sets), sec, sequence, DOMAIN_ID) + sets


def checksum(header):
    total = sum(struct.unpack(f">{len(header) // 2}H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def frame(payload):
    udp = struct.pack(">HHHH", EXPORTER_PORT, COLLECTOR_PORT, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0x4000, 64, 17, 0, EXPORTER, COLLECTOR)
    ip = ip[:10] + struct.pack(">H", checksum(ip)) + ip[12:]
    ethernet = bytes.fromhex("020000000014") + bytes.fromhex("02000000000a") + b"\x08\x00"
    return ethernet + ip + udp


def main(source, target):
    packets = [(sec, usec, r) for sec, usec, f in read_pcap(source) if (r := record(f)) is not None]
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    sequence = 0
    for start in range(0, len(packets), RECORDS_PER_MESSAGE):
        batch = packets[start : start + RECORDS_PER_MESSAGE]
        sec, usec, _ = batch[-1]
        datagram = frame(message(sec, sequence, [r for _, _, r in batch], start == 0))
        out.append(struct.pack("<IIII", sec, usec, len(datagram), len(datagram)) + datagram)
        sequence += len(batch)
    open(target, "wb").write(b"".join(out))
    print(f"{target}: {len(packets)} records in {len(out) - 1} messages")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
