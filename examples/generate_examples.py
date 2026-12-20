#!/usr/bin/env python3
"""Generate the three synthetic example captures in this folder.

All packets are generated from scratch. No real traffic or hosts are used
(10.0.0.0/24 and 93.184.216.34 are RFC 5737 / documentation ranges).
"""
import os
import socket
import struct

HERE = os.path.dirname(os.path.abspath(__file__))
MAC_DST = b"\x02\x00\x00\x00\x00\x02"
MAC_SRC = b"\x02\x00\x00\x00\x00\x01"
BASE_TS = 1700000000

SYN, ACK, PSH, RST, FIN = 0x02, 0x10, 0x08, 0x04, 0x01
SYN_ACK = SYN | ACK
PSH_ACK = PSH | ACK


def ip(addr):
    return socket.inet_aton(addr)


def ipv4(src, dst, proto, payload, frag=0x4000):
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, frag, 64, proto, 0, ip(src), ip(dst))
    return hdr + payload


def tcp(sport, dport, flags, data=b""):
    hdr = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, flags, 65535, 0, 0)
    return hdr + data


def udp(sport, dport, payload=b""):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def icmp(icmp_type, code=0, payload=b"\x00\x00\x00\x00"):
    return struct.pack("!BBH", icmp_type, code, 0) + payload


def dns_query(name, qid=1):
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def eth(payload, ethertype=0x0800):
    return MAC_DST + MAC_SRC + struct.pack("!H", ethertype) + payload


def tcp_frame(src, dst, sport, dport, flags, data=b""):
    return eth(ipv4(src, dst, 6, tcp(sport, dport, flags, data)))


def udp_frame(src, dst, sport, dport, payload=b""):
    return eth(ipv4(src, dst, 17, udp(sport, dport, payload)))


def icmp_frame(src, dst, icmp_type, payload=b"\x00\x00\x00\x00"):
    return eth(ipv4(src, dst, 1, icmp(icmp_type, 0, payload)))


def write_pcap(path, frames):
    data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, frame in enumerate(frames):
        ts_sec = BASE_TS + i // 10
        ts_frac = (i % 10) * 100000
        data += struct.pack("<IIII", ts_sec, ts_frac, len(frame), len(frame)) + frame
    with open(path, "wb") as fh:
        fh.write(data)


def clean_web():
    client, server, dns = "10.0.0.10", "93.184.216.34", "10.0.0.1"
    frames = [
        udp_frame(client, dns, 53000, 53, dns_query("example.com", 0x1111)),
        udp_frame(
            dns, client, 53, 53000,
            struct.pack("!HHHHHH", 0x1111, 0x8180, 1, 1, 0, 0)
            + b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1),
        ),
        tcp_frame(client, server, 51000, 443, SYN),
        tcp_frame(server, client, 443, 51000, SYN_ACK),
        tcp_frame(client, server, 51000, 443, ACK),
        tcp_frame(client, server, 51000, 443, PSH_ACK, b"\x16\x03\x01\x00\x05hello"),
        tcp_frame(client, server, 51000, 443, ACK),
        tcp_frame(client, server, 51001, 443, SYN),
        tcp_frame(server, client, 443, 51001, SYN_ACK),
        icmp_frame(client, dns, 8),
        icmp_frame(dns, client, 0),
    ]
    write_pcap(os.path.join(HERE, "clean-web.pcap"), frames)


def port_scan():
    scanner, target = "10.0.0.66", "10.0.0.5"
    frames = [
        tcp_frame(scanner, target, 40000 + i, port, SYN)
        for i, port in enumerate(range(8000, 8040))
    ]
    write_pcap(os.path.join(HERE, "port-scan.pcap"), frames)


def dns_tunnel():
    client, dns = "10.0.0.77", "10.0.0.1"
    frames = []
    for i in range(12):
        label = f"{i:02x}" + "a" * 30
        name = f"{label}.t{i:02d}.tunnel.example.net"
        frames.append(udp_frame(client, dns, 53001 + i, 53, dns_query(name, 0x2000 + i)))
    write_pcap(os.path.join(HERE, "dns-tunnel.pcap"), frames)


def main():
    clean_web()
    port_scan()
    dns_tunnel()
    for name in ("clean-web.pcap", "port-scan.pcap", "dns-tunnel.pcap"):
        path = os.path.join(HERE, name)
        print(f"wrote {name}: {os.path.getsize(path)} bytes")


if __name__ == "__main__":
    main()
