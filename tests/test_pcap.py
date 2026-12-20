"""Tests for pcap parsing and packet decoding."""

import struct
import unittest
from pathlib import Path

from pcapscope.engine import scan_path
from pcapscope.models import PcapError
from pcapscope.pcap import parse_dns_question, parse_pcap
from support import (
    build_pcap, capture_from_frames, dns_frame, dns_query, eth, icmp_frame,
    ipv4, tcp, tcp_frame, udp, udp_frame,
)

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
MAC_DST = b"\x02\x00\x00\x00\x00\x02"
MAC_SRC = b"\x02\x00\x00\x00\x00\x01"


class GlobalHeaderTests(unittest.TestCase):
    def test_little_endian_microsecond(self):
        data = build_pcap([tcp_frame("10.0.0.1", "10.0.0.2", 1000, 443)], endian="<")
        capture = parse_pcap(data)
        self.assertEqual(capture.endian, "little")
        self.assertFalse(capture.nanosecond)
        self.assertEqual(capture.linktype, 1)
        self.assertEqual(capture.packets[0].ts, 1700000000.0)

    def test_big_endian_microsecond(self):
        data = build_pcap([tcp_frame("10.0.0.1", "10.0.0.2", 1000, 443)], endian=">")
        capture = parse_pcap(data)
        self.assertEqual(capture.endian, "big")
        self.assertFalse(capture.nanosecond)
        self.assertEqual(capture.packet_count, 1)

    def test_little_endian_nanosecond(self):
        data = build_pcap(
            [tcp_frame("10.0.0.1", "10.0.0.2", 1000, 443)], endian="<", nano=True, frac=250000000
        )
        capture = parse_pcap(data)
        self.assertTrue(capture.nanosecond)
        self.assertEqual(capture.endian, "little")
        self.assertAlmostEqual(capture.packets[0].ts, 1700000000.25)

    def test_big_endian_nanosecond(self):
        data = build_pcap(
            [tcp_frame("10.0.0.1", "10.0.0.2", 1000, 443)], endian=">", nano=True, frac=500000000
        )
        capture = parse_pcap(data)
        self.assertTrue(capture.nanosecond)
        self.assertEqual(capture.endian, "big")
        self.assertAlmostEqual(capture.packets[0].ts, 1700000000.5)

    def test_microsecond_fraction(self):
        data = build_pcap([tcp_frame("10.0.0.1", "10.0.0.2", 1000, 443)], frac=500000)
        capture = parse_pcap(data)
        self.assertAlmostEqual(capture.packets[0].ts, 1700000000.5)

    def test_short_file_raises(self):
        with self.assertRaises(PcapError) as ctx:
            parse_pcap(b"\xd4\xc3\xb2\xa1" + b"\x00" * 10)
        self.assertIn("too short", str(ctx.exception))

    def test_empty_file_raises(self):
        with self.assertRaises(PcapError):
            parse_pcap(b"")

    def test_bad_magic_raises(self):
        with self.assertRaises(PcapError) as ctx:
            parse_pcap(b"\x00" * 24)
        self.assertIn("not a classic pcap file", str(ctx.exception))

    def test_unsupported_link_type_raises(self):
        data = build_pcap([], linktype=101)
        with self.assertRaises(PcapError) as ctx:
            parse_pcap(data)
        self.assertIn("unsupported link type 101", str(ctx.exception))

    def test_label_is_used_in_errors(self):
        with self.assertRaises(PcapError) as ctx:
            parse_pcap(b"", label="capture.pcap")
        self.assertIn("capture.pcap", str(ctx.exception))

    def test_header_only_capture(self):
        capture = parse_pcap(build_pcap([]))
        self.assertEqual(capture.packet_count, 0)
        self.assertEqual(capture.byte_count, 0)
        self.assertEqual(capture.duration, 0.0)
        self.assertEqual(capture.protocol_counts(), {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0})

    def test_truncated_packet_header_raises(self):
        data = build_pcap([tcp_frame("10.0.0.1", "10.0.0.2", 1000, 443)]) + b"\x00" * 8
        with self.assertRaises(PcapError) as ctx:
            parse_pcap(data)
        self.assertIn("truncated packet header", str(ctx.exception))

    def test_truncated_packet_data_raises(self):
        data = build_pcap([tcp_frame("10.0.0.1", "10.0.0.2", 1000, 443)])
        with self.assertRaises(PcapError) as ctx:
            parse_pcap(data[:-5])
        self.assertIn("truncated packet data at packet 0", str(ctx.exception))


class PacketDecodeTests(unittest.TestCase):
    def test_tcp_fields(self):
        capture = capture_from_frames([tcp_frame("10.0.0.1", "10.0.0.2", 12345, 443, 0x18)])
        p = capture.packets[0]
        self.assertEqual(p.protocol, "TCP")
        self.assertEqual(p.src_ip, "10.0.0.1")
        self.assertEqual(p.dst_ip, "10.0.0.2")
        self.assertEqual(p.src_port, 12345)
        self.assertEqual(p.dst_port, 443)
        self.assertEqual(p.tcp_flags, 0x18)
        self.assertIsNone(p.icmp_type)
        self.assertIsNone(p.dns_query)

    def test_tcp_syn_flag(self):
        capture = capture_from_frames([tcp_frame("10.0.0.1", "10.0.0.2", 1000, 80, 0x02)])
        self.assertEqual(capture.packets[0].tcp_flags & 0x02, 0x02)
        self.assertEqual(capture.packets[0].tcp_flags & 0x10, 0)

    def test_udp_fields(self):
        capture = capture_from_frames([udp_frame("10.0.0.1", "10.0.0.2", 53000, 9999, b"abc")])
        p = capture.packets[0]
        self.assertEqual(p.protocol, "UDP")
        self.assertEqual(p.src_port, 53000)
        self.assertEqual(p.dst_port, 9999)
        self.assertIsNone(p.tcp_flags)

    def test_icmp_echo_type(self):
        capture = capture_from_frames([icmp_frame("10.0.0.1", "10.0.0.2", 8)])
        p = capture.packets[0]
        self.assertEqual(p.protocol, "ICMP")
        self.assertEqual(p.icmp_type, 8)
        self.assertIsNone(p.src_port)

    def test_icmp_redirect_type(self):
        capture = capture_from_frames([icmp_frame("10.0.0.1", "10.0.0.2", 5)])
        self.assertEqual(capture.packets[0].icmp_type, 5)

    def test_icmp_empty_payload_has_no_type(self):
        frame = eth(ipv4("10.0.0.1", "10.0.0.2", 1, b""))
        capture = capture_from_frames([frame])
        self.assertEqual(capture.packets[0].protocol, "ICMP")
        self.assertIsNone(capture.packets[0].icmp_type)

    def test_wire_len_uses_original_length(self):
        frame = tcp_frame("10.0.0.1", "10.0.0.2", 1000, 443)
        capture = capture_from_frames([frame], orig_lens=[1500])
        p = capture.packets[0]
        self.assertEqual(p.wire_len, 1500)
        self.assertEqual(p.cap_len, len(frame))
        self.assertEqual(capture.byte_count, 1500)

    def test_original_length_below_captured_uses_captured(self):
        frame = tcp_frame("10.0.0.1", "10.0.0.2", 1000, 443)
        capture = capture_from_frames([frame], orig_lens=[1])
        self.assertEqual(capture.packets[0].wire_len, len(frame))

    def test_single_vlan_tag(self):
        frame = eth(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(1000, 443)), vlan=100)
        p = capture_from_frames([frame]).packets[0]
        self.assertEqual(p.protocol, "TCP")
        self.assertEqual(p.dst_port, 443)

    def test_qinq_double_tag(self):
        payload = ipv4("10.0.0.1", "10.0.0.2", 6, tcp(1000, 443))
        frame = MAC_DST + MAC_SRC + struct.pack("!HHHH", 0x88A8, 100, 0x8100, 200) + struct.pack("!H", 0x0800) + payload
        p = capture_from_frames([frame]).packets[0]
        self.assertEqual(p.protocol, "TCP")
        self.assertEqual(p.dst_port, 443)

    def test_truncated_vlan_tag_is_other(self):
        frame = MAC_DST + MAC_SRC + struct.pack("!H", 0x8100) + b"\x00\x0a"
        p = capture_from_frames([frame]).packets[0]
        self.assertEqual(p.protocol, "OTHER")

    def test_arp_is_other(self):
        frame = eth(b"\x00" * 28, ethertype=0x0806)
        p = capture_from_frames([frame]).packets[0]
        self.assertEqual(p.protocol, "OTHER")

    def test_ipv6_ethertype_is_other(self):
        frame = eth(b"\x60" + b"\x00" * 39, ethertype=0x86DD)
        p = capture_from_frames([frame]).packets[0]
        self.assertEqual(p.protocol, "OTHER")

    def test_short_ethernet_frame_is_other(self):
        capture = capture_from_frames([b"\x00" * 10])
        p = capture.packets[0]
        self.assertEqual(p.protocol, "OTHER")
        self.assertEqual(p.cap_len, 10)

    def test_short_ipv4_header_is_other(self):
        frame = eth(b"\x45" + b"\x00" * 10)
        p = capture_from_frames([frame]).packets[0]
        self.assertEqual(p.protocol, "OTHER")

    def test_ipv4_version_mismatch_is_other(self):
        frame = eth(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(1000, 443), version=6))
        p = capture_from_frames([frame]).packets[0]
        self.assertEqual(p.protocol, "OTHER")

    def test_ipv4_options_are_skipped(self):
        frame = eth(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(1234, 443), ihl=6))
        p = capture_from_frames([frame]).packets[0]
        self.assertEqual(p.protocol, "TCP")
        self.assertEqual(p.src_port, 1234)
        self.assertEqual(p.dst_port, 443)

    def test_ipv4_fragment_offset_skips_transport(self):
        frame = eth(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(1234, 443), frag_offset=1, flags=0))
        p = capture_from_frames([frame]).packets[0]
        self.assertEqual(p.protocol, "OTHER")
        self.assertEqual(p.src_ip, "10.0.0.1")
        self.assertIsNone(p.src_port)

    def test_ipv4_first_fragment_is_parsed(self):
        frame = eth(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(1234, 443), flags=0x2000))
        p = capture_from_frames([frame]).packets[0]
        self.assertEqual(p.protocol, "TCP")
        self.assertEqual(p.dst_port, 443)

    def test_total_length_trims_ethernet_padding(self):
        ip_part = ipv4("10.0.0.1", "10.0.0.2", 6, tcp(1234, 80, 0x18, b"hello"), total_len=40)
        frame = eth(ip_part + b"\x00" * 10)
        p = capture_from_frames([frame]).packets[0]
        self.assertEqual(p.protocol, "TCP")
        self.assertEqual(p.src_port, 1234)
        self.assertEqual(p.dst_port, 80)
        self.assertEqual(p.tcp_flags, 0x18)

    def test_total_length_zero_uses_captured_bytes(self):
        frame = eth(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(1234, 80), total_len=0))
        p = capture_from_frames([frame]).packets[0]
        self.assertEqual(p.protocol, "TCP")
        self.assertEqual(p.dst_port, 80)

    def test_tcp_short_payload_is_other(self):
        frame = eth(ipv4("10.0.0.1", "10.0.0.2", 6, b"\x00\x00"))
        p = capture_from_frames([frame]).packets[0]
        self.assertEqual(p.protocol, "OTHER")
        self.assertEqual(p.src_ip, "10.0.0.1")

    def test_tcp_ports_only_has_no_flags(self):
        frame = eth(ipv4("10.0.0.1", "10.0.0.2", 6, struct.pack("!HH", 1000, 443)))
        p = capture_from_frames([frame]).packets[0]
        self.assertEqual(p.protocol, "TCP")
        self.assertIsNone(p.tcp_flags)

    def test_tcp_header_options(self):
        frame = eth(ipv4("10.0.0.1", "10.0.0.2", 6, tcp(1000, 443, 0x10, header_len=24)))
        p = capture_from_frames([frame]).packets[0]
        self.assertEqual(p.protocol, "TCP")
        self.assertEqual(p.tcp_flags, 0x10)

    def test_udp_short_payload_is_other(self):
        frame = eth(ipv4("10.0.0.1", "10.0.0.2", 17, b"\x00\x00\x00\x00"))
        p = capture_from_frames([frame]).packets[0]
        self.assertEqual(p.protocol, "OTHER")

    def test_unknown_ip_protocol_is_other_with_ips(self):
        frame = eth(ipv4("10.0.0.1", "10.0.0.2", 47, b"\x00" * 8))
        p = capture_from_frames([frame]).packets[0]
        self.assertEqual(p.protocol, "OTHER")
        self.assertEqual(p.src_ip, "10.0.0.1")
        self.assertEqual(p.dst_ip, "10.0.0.2")

    def test_packet_indexes_and_order(self):
        frames = [
            tcp_frame("10.0.0.1", "10.0.0.2", 1000, 443),
            dns_frame("10.0.0.1", "10.0.0.53", "example.com"),
            icmp_frame("10.0.0.1", "10.0.0.2", 8),
        ]
        capture = capture_from_frames(frames)
        self.assertEqual([p.index for p in capture.packets], [0, 1, 2])
        self.assertEqual([p.protocol for p in capture.packets], ["TCP", "UDP", "ICMP"])
        self.assertAlmostEqual(capture.duration, 2.0)

    def test_protocol_counts(self):
        frames = [
            tcp_frame("10.0.0.1", "10.0.0.2", 1000, 443),
            tcp_frame("10.0.0.1", "10.0.0.2", 1000, 443),
            dns_frame("10.0.0.1", "10.0.0.53", "example.com"),
            icmp_frame("10.0.0.1", "10.0.0.2", 8),
            eth(b"\x00" * 28, ethertype=0x0806),
        ]
        counts = capture_from_frames(frames).protocol_counts()
        self.assertEqual(counts, {"TCP": 2, "UDP": 1, "ICMP": 1, "OTHER": 1})

    def test_top_talkers_order_and_limit(self):
        frames = [
            tcp_frame("10.0.0.1", "10.0.0.2", 1000, 443),
            tcp_frame("10.0.0.1", "10.0.0.2", 1001, 443),
            tcp_frame("10.0.0.1", "10.0.0.2", 1002, 443),
            tcp_frame("10.0.0.3", "10.0.0.4", 1000, 443),
            tcp_frame("10.0.0.5", "10.0.0.6", 1000, 443),
            tcp_frame("10.0.0.7", "10.0.0.8", 1000, 443),
        ]
        capture = capture_from_frames(frames)
        rows = capture.top_talkers(limit=2)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0], {"src": "10.0.0.1", "dst": "10.0.0.2", "packets": 3, "bytes": 162})
        self.assertEqual(rows[1]["src"], "10.0.0.3")
        self.assertEqual(rows[1]["packets"], 1)

    def test_top_destination_ports_order(self):
        frames = [
            tcp_frame("10.0.0.1", "10.0.0.2", 1000, 443),
            tcp_frame("10.0.0.1", "10.0.0.2", 1001, 443),
            tcp_frame("10.0.0.1", "10.0.0.2", 1002, 80),
            dns_frame("10.0.0.1", "10.0.0.53", "example.com"),
            eth(b"\x00" * 28, ethertype=0x0806),
        ]
        rows = capture_from_frames(frames).top_destination_ports()
        self.assertEqual(rows, [{"port": 443, "packets": 2}, {"port": 53, "packets": 1}, {"port": 80, "packets": 1}])

    def test_top_destination_ports_limit(self):
        frames = [tcp_frame("10.0.0.1", "10.0.0.2", 1000 + i, 8000 + i) for i in range(8)]
        self.assertEqual(len(capture_from_frames(frames).top_destination_ports(limit=3)), 3)

    def test_dns_queries_list(self):
        frames = [
            dns_frame("10.0.0.1", "10.0.0.53", "Example.COM"),
            dns_frame("10.0.0.1", "10.0.0.53", "b.example.com"),
            tcp_frame("10.0.0.1", "10.0.0.2", 1000, 443),
        ]
        self.assertEqual(capture_from_frames(frames).dns_queries(), ("example.com", "b.example.com"))


class DnsQuestionTests(unittest.TestCase):
    def test_simple_name(self):
        self.assertEqual(parse_dns_question(dns_query("example.com")), "example.com")

    def test_upper_case_is_lowercased(self):
        self.assertEqual(parse_dns_question(dns_query("EXAMPLE.COM")), "example.com")

    def test_multi_label_name(self):
        self.assertEqual(parse_dns_question(dns_query("a.b.c.d.example.org")), "a.b.c.d.example.org")

    def test_short_message_returns_none(self):
        self.assertIsNone(parse_dns_question(b"\x00" * 11))

    def test_zero_questions_returns_none(self):
        message = struct.pack("!HHHHHH", 1, 0x0100, 0, 0, 0, 0) + b"\x00"
        self.assertIsNone(parse_dns_question(message))

    def test_pointer_returns_none(self):
        message = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
        self.assertIsNone(parse_dns_question(message))

    def test_label_too_long_returns_none(self):
        message = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + bytes([70]) + b"a" * 70 + b"\x00"
        self.assertIsNone(parse_dns_question(message))

    def test_truncated_label_returns_none(self):
        message = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x05abc"
        self.assertIsNone(parse_dns_question(message))

    def test_missing_terminator_returns_none(self):
        message = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x03com\x03net"
        self.assertIsNone(parse_dns_question(message))

    def test_root_query_returns_none(self):
        message = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x00" + struct.pack("!HH", 1, 1)
        self.assertIsNone(parse_dns_question(message))

    def test_non_ascii_label_decodes_latin1(self):
        message = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x04caf\xe9\x03com\x00" + struct.pack("!HH", 1, 1)
        self.assertEqual(parse_dns_question(message), "caf\u00e9.com")

    def test_trailing_bytes_are_ignored(self):
        message = dns_query("example.com") + b"\x00\x00\x00\x00"
        self.assertEqual(parse_dns_question(message), "example.com")

    def test_single_label_query(self):
        self.assertEqual(parse_dns_question(dns_query("localhost")), "localhost")

    def test_udp_query_to_dns_port_is_parsed(self):
        capture = capture_from_frames([dns_frame("10.0.0.1", "10.0.0.53", "example.com")])
        self.assertEqual(capture.packets[0].dns_query, "example.com")

    def test_udp_response_from_dns_port_is_not_query(self):
        frame = udp_frame("10.0.0.53", "10.0.0.1", 53, 53000, dns_query("example.com"))
        capture = capture_from_frames([frame])
        self.assertIsNone(capture.packets[0].dns_query)

    def test_non_dns_udp_has_no_query(self):
        frame = udp_frame("10.0.0.1", "10.0.0.2", 5353, 5353, dns_query("example.com"))
        capture = capture_from_frames([frame])
        self.assertIsNone(capture.packets[0].dns_query)

    def test_mdns_query_is_not_parsed(self):
        frame = udp_frame("10.0.0.1", "224.0.0.251", 5353, 5353, dns_query("printer.local"))
        self.assertIsNone(capture_from_frames([frame]).packets[0].dns_query)


class ExampleFileTests(unittest.TestCase):
    def test_clean_web_capture_has_no_findings(self):
        result = scan_path(EXAMPLES / "clean-web.pcap", min_severity="low")
        self.assertEqual(result.findings, ())
        self.assertEqual(result.capture.packet_count, 11)
        self.assertEqual(result.capture.protocol_counts(), {"TCP": 7, "UDP": 2, "ICMP": 2, "OTHER": 0})
        self.assertEqual(result.capture.dns_queries(), ("example.com",))

    def test_port_scan_capture_reports_port_scan(self):
        result = scan_path(EXAMPLES / "port-scan.pcap")
        self.assertEqual(result.capture.packet_count, 40)
        self.assertEqual([f.rule_id for f in result.findings], ["PCS-005"])
        self.assertEqual(result.findings[0].evidence["distinct_ports"], 40)

    def test_dns_tunnel_capture_reports_long_names(self):
        result = scan_path(EXAMPLES / "dns-tunnel.pcap")
        self.assertEqual(result.capture.packet_count, 12)
        self.assertEqual([f.rule_id for f in result.findings], ["PCS-007"])
        self.assertEqual(result.findings[0].evidence["queries"], 12)
        self.assertEqual(result.findings[0].evidence["longest_length"], 55)


if __name__ == "__main__":
    unittest.main()
