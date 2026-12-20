"""Shared helpers for the pcapscope test suite."""

import socket
import struct

from pcapscope.pcap import parse_pcap
from pcapscope.rules import evaluate_capture


def ip(addr):
    return socket.inet_aton(addr)


def eth(payload, ethertype=0x0800, vlan=None):
    hdr = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01"
    if vlan is not None:
        hdr += struct.pack("!HH", 0x8100, vlan)
    return hdr + struct.pack("!H", ethertype) + payload


def ipv4(src, dst, proto, payload=b"", frag_offset=0, flags=0x4000, ihl=5, total_len=None, version=4):
    ihl_bytes = ihl * 4
    if total_len is None:
        total_len = ihl_bytes + len(payload)
    hdr = struct.pack(
        "!BBHHHBBH4s4s", (version << 4) | ihl, 0, total_len, 1, flags | frag_offset,
        64, proto, 0, ip(src), ip(dst),
    )
    if ihl > 5:
        hdr += b"\x00" * (ihl_bytes - 20)
    return hdr + payload


def tcp(sport, dport, flags=0x02, data=b"", header_len=20):
    hdr = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, (header_len // 4) << 4, flags, 65535, 0, 0)
    if header_len > 20:
        hdr += b"\x00" * (header_len - 20)
    return hdr + data


def udp(sport, dport, payload=b""):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def icmp(icmp_type=8, code=0, payload=b"\x00\x00\x00\x00"):
    return struct.pack("!BBH", icmp_type, code, 0) + payload


def dns_query(name, qid=1, qdcount=1):
    if name:
        qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\x00"
    else:
        qname = b"\x00"
    return struct.pack("!HHHHHH", qid, 0x0100, qdcount, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def tcp_frame(src, dst, sport, dport, flags=0x02, data=b""):
    return eth(ipv4(src, dst, 6, tcp(sport, dport, flags, data)))


def udp_frame(src, dst, sport, dport, payload=b""):
    return eth(ipv4(src, dst, 17, udp(sport, dport, payload)))


def dns_frame(src, dst, name, sport=53000, dport=53, qid=1):
    return udp_frame(src, dst, sport, dport, dns_query(name, qid))


def icmp_frame(src, dst, icmp_type=8, payload=b"\x00\x00\x00\x00"):
    return eth(ipv4(src, dst, 1, icmp(icmp_type, 0, payload)))


def build_pcap(frames, endian="<", nano=False, linktype=1, snaplen=65535, orig_lens=None, frac=0, start=1700000000):
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, snaplen, linktype)
    for i, frame in enumerate(frames):
        orig = orig_lens[i] if orig_lens is not None else len(frame)
        out += struct.pack(endian + "IIII", start + i, frac, len(frame), orig) + frame
    return out


def capture_from_frames(frames, **kwargs):
    return parse_pcap(build_pcap(frames, **kwargs), "test.pcap")


def findings_for_frames(frames, **kwargs):
    return evaluate_capture(capture_from_frames(frames, **kwargs), "test.pcap")


def ids(findings):
    return [finding.rule_id for finding in findings]
