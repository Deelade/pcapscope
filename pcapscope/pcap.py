"""Classic pcap file parsing and packet decoding."""

from __future__ import annotations

import socket
import struct

from .models import Capture, Packet, PcapError

GLOBAL_HEADER_LEN = 24
PACKET_HEADER_LEN = 16
LINKTYPE_ETHERNET = 1
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_QINQ = 0x88A8
MAX_VLAN_TAGS = 2

# File magic bytes -> (struct byte order, nanosecond timestamps)
MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", False),  # little-endian, microseconds
    b"\xa1\xb2\xc3\xd4": (">", False),  # big-endian, microseconds
    b"\x4d\x3c\xb2\xa1": ("<", True),   # little-endian, nanoseconds
    b"\xa1\xb2\x3c\x4d": (">", True),   # big-endian, nanoseconds
}

PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMP = 1


def parse_dns_question(message: bytes) -> str | None:
    """Return the lower-case QNAME of a DNS message, or None."""
    if len(message) < 12:
        return None
    qdcount = struct.unpack_from("!H", message, 4)[0]
    if qdcount < 1:
        return None
    pos = 12
    labels: list[str] = []
    for _ in range(128):
        if pos >= len(message):
            return None
        length = message[pos]
        if length == 0:
            pos += 1
            if not labels:
                return None
            return ".".join(labels)
        if length & 0xC0:
            return None  # compression pointers are not valid in a question
        pos += 1
        if length > 63 or pos + length > len(message):
            return None
        raw = message[pos : pos + length]
        pos += length
        try:
            labels.append(raw.decode("ascii").lower())
        except UnicodeDecodeError:
            labels.append(raw.decode("latin-1").lower())
    return None


def _decode_frame(frame: bytes, index: int, ts: float, wire_len: int) -> Packet:
    cap_len = len(frame)

    def other(**extra):
        return Packet(index=index, ts=ts, wire_len=wire_len, cap_len=cap_len, protocol="OTHER", **extra)

    if cap_len < 14:
        return other()
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    pos = 14
    tags = 0
    while ethertype in (ETHERTYPE_VLAN, ETHERTYPE_QINQ) and tags < MAX_VLAN_TAGS:
        if cap_len < pos + 4:
            return other()
        ethertype = struct.unpack_from("!H", frame, pos + 2)[0]
        pos += 4
        tags += 1
    if ethertype != ETHERTYPE_IPV4:
        return other()
    if cap_len < pos + 20:
        return other()

    version_ihl = frame[pos]
    if version_ihl >> 4 != 4:
        return other()
    ihl = (version_ihl & 0x0F) * 4
    if ihl < 20 or cap_len < pos + ihl:
        return other()

    total_len = struct.unpack_from("!H", frame, pos + 2)[0]
    frag_field = struct.unpack_from("!H", frame, pos + 6)[0]
    frag_offset = frag_field & 0x1FFF
    proto = frame[pos + 9]
    src_ip = socket.inet_ntoa(frame[pos + 12 : pos + 16])
    dst_ip = socket.inet_ntoa(frame[pos + 16 : pos + 20])

    if total_len >= ihl:
        ip_end = min(cap_len, pos + total_len)
    else:
        ip_end = cap_len
    payload = frame[pos + ihl : ip_end]
    base = {"src_ip": src_ip, "dst_ip": dst_ip}

    if frag_offset != 0:
        return other(**base)

    if proto == PROTO_TCP:
        if len(payload) < 4:
            return other(**base)
        src_port, dst_port = struct.unpack_from("!HH", payload, 0)
        flags = payload[13] if len(payload) >= 14 else None
        return Packet(
            index=index, ts=ts, wire_len=wire_len, cap_len=cap_len, protocol="TCP",
            src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port, tcp_flags=flags,
        )

    if proto == PROTO_UDP:
        if len(payload) < 8:
            return other(**base)
        src_port, dst_port = struct.unpack_from("!HH", payload, 0)
        dns_query = None
        if dst_port == 53 and src_port != 53:
            dns_query = parse_dns_question(payload[8:])
        return Packet(
            index=index, ts=ts, wire_len=wire_len, cap_len=cap_len, protocol="UDP",
            src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port, dns_query=dns_query,
        )

    if proto == PROTO_ICMP:
        icmp_type = payload[0] if payload else None
        return Packet(
            index=index, ts=ts, wire_len=wire_len, cap_len=cap_len, protocol="ICMP",
            src_ip=src_ip, dst_ip=dst_ip, icmp_type=icmp_type,
        )

    return other(**base)


def parse_pcap(data: bytes, label: str = "<memory>") -> Capture:
    """Decode a classic pcap file held in memory."""
    if len(data) < GLOBAL_HEADER_LEN:
        raise PcapError(f"{label}: file is too short to be a pcap capture ({len(data)} bytes)")
    magic = data[:4]
    if magic not in MAGICS:
        raise PcapError(f"{label}: not a classic pcap file (unsupported magic {magic.hex()})")
    endian, nanosecond = MAGICS[magic]
    _snaplen, network = struct.unpack_from(endian + "II", data, 16)
    if network != LINKTYPE_ETHERNET:
        raise PcapError(
            f"{label}: unsupported link type {network} (only Ethernet, link type 1, is supported)"
        )

    divisor = 1_000_000_000 if nanosecond else 1_000_000
    packets: list[Packet] = []
    offset = GLOBAL_HEADER_LEN
    index = 0
    while offset < len(data):
        if len(data) - offset < PACKET_HEADER_LEN:
            raise PcapError(f"{label}: truncated packet header at offset {offset}")
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack_from(endian + "IIII", data, offset)
        offset += PACKET_HEADER_LEN
        if incl_len > len(data) - offset:
            raise PcapError(f"{label}: truncated packet data at packet {index}")
        frame = data[offset : offset + incl_len]
        offset += incl_len
        wire_len = orig_len if orig_len >= incl_len else incl_len
        ts = ts_sec + ts_frac / divisor
        packets.append(_decode_frame(frame, index, ts, wire_len))
        index += 1

    return Capture(
        packets=tuple(packets),
        linktype=network,
        endian="little" if endian == "<" else "big",
        nanosecond=nanosecond,
    )
