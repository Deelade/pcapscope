"""Tests for the pcapscope rule catalog and every detection rule."""

import unittest

from pcapscope.models import SEVERITIES
from pcapscope.rules import (
    DNS_FLOOD_QUERIES, HIGH_VOLUME_PACKETS, LARGE_TRANSFER_BYTES, LONG_DNS_NAME,
    MANY_DESTINATIONS, RULE_HANDLERS, RULES, SCAN_MIN_PORTS, SWEEP_MIN_HOSTS,
    SYN_STORM_SYNS, evaluate_capture,
)
from support import (
    capture_from_frames, dns_frame, findings_for_frames, icmp_frame, ids,
    tcp_frame, udp_frame,
)

ACK = 0x10
SYN = 0x02
SYN_ACK = 0x12


class RuleCatalogTests(unittest.TestCase):
    def test_rule_count(self):
        self.assertEqual(len(RULES), 13)

    def test_rule_ids_are_sequential(self):
        self.assertEqual([rule.id for rule in RULES], [f"PCS-{i:03d}" for i in range(1, 14)])

    def test_every_rule_has_a_handler(self):
        for rule in RULES:
            self.assertIn(rule.id, RULE_HANDLERS)

    def test_every_handler_belongs_to_a_rule(self):
        self.assertEqual(set(RULE_HANDLERS), {rule.id for rule in RULES})

    def test_severities_are_valid(self):
        for rule in RULES:
            self.assertIn(rule.severity, SEVERITIES)

    def test_titles_descriptions_and_fixes_present(self):
        for rule in RULES:
            self.assertTrue(rule.title)
            self.assertTrue(rule.description)
            self.assertTrue(rule.remediation)
            self.assertTrue(rule.tags)

    def test_threshold_constants(self):
        self.assertEqual(SCAN_MIN_PORTS, 15)
        self.assertEqual(SWEEP_MIN_HOSTS, 10)
        self.assertEqual(LONG_DNS_NAME, 50)
        self.assertEqual(MANY_DESTINATIONS, 20)
        self.assertEqual(LARGE_TRANSFER_BYTES, 1_000_000)
        self.assertEqual(HIGH_VOLUME_PACKETS, 500)
        self.assertEqual(DNS_FLOOD_QUERIES, 50)
        self.assertEqual(SYN_STORM_SYNS, 50)


class CleartextRuleTests(unittest.TestCase):
    def test_telnet_to_server_port(self):
        findings = findings_for_frames([tcp_frame("10.0.0.1", "10.0.0.2", 50000, 23, 0x18)])
        self.assertEqual(ids(findings), ["PCS-001"])
        self.assertEqual(findings[0].severity, "critical")
        self.assertEqual(findings[0].evidence["packets"], 1)

    def test_telnet_from_server_port(self):
        findings = findings_for_frames([tcp_frame("10.0.0.2", "10.0.0.1", 23, 50000, 0x18)])
        self.assertEqual(ids(findings), ["PCS-001"])

    def test_telnet_over_udp_is_ignored(self):
        findings = findings_for_frames([udp_frame("10.0.0.1", "10.0.0.2", 50000, 23)])
        self.assertEqual(ids(findings), [])

    def test_ssh_is_not_flagged(self):
        self.assertEqual(ids(findings_for_frames([tcp_frame("10.0.0.1", "10.0.0.2", 50000, 22)])), [])

    def test_ftp_port_21(self):
        findings = findings_for_frames([tcp_frame("10.0.0.1", "10.0.0.2", 50000, 21, 0x18)])
        self.assertEqual(ids(findings), ["PCS-002"])

    def test_ftp_port_20(self):
        self.assertEqual(ids(findings_for_frames([tcp_frame("10.0.0.2", "10.0.0.1", 20, 50000)])), ["PCS-002"])

    def test_http_port_80(self):
        findings = findings_for_frames([tcp_frame("10.0.0.1", "10.0.0.2", 50000, 80, 0x18)])
        self.assertEqual(ids(findings), ["PCS-003"])
        self.assertEqual(findings[0].severity, "high")

    def test_https_port_443_is_not_flagged(self):
        self.assertEqual(ids(findings_for_frames([tcp_frame("10.0.0.1", "10.0.0.2", 50000, 443)])), [])

    def test_http_alt_port_8080_is_not_flagged(self):
        self.assertEqual(ids(findings_for_frames([tcp_frame("10.0.0.1", "10.0.0.2", 50000, 8080)])), [])

    def test_cleartext_mail_ports(self):
        for port in (25, 110, 143):
            with self.subTest(port=port):
                findings = findings_for_frames([tcp_frame("10.0.0.1", "10.0.0.2", 50000, port)])
                self.assertEqual(ids(findings), ["PCS-004"])
                self.assertEqual(findings[0].evidence["ports"], [port])

    def test_encrypted_mail_ports_are_not_flagged(self):
        for port in (465, 993, 995):
            with self.subTest(port=port):
                self.assertEqual(ids(findings_for_frames([tcp_frame("10.0.0.1", "10.0.0.2", 50000, port)])), [])

    def test_multiple_mail_ports_in_evidence(self):
        frames = [
            tcp_frame("10.0.0.1", "10.0.0.2", 50000, 25),
            tcp_frame("10.0.0.1", "10.0.0.2", 50001, 110),
        ]
        findings = findings_for_frames(frames)
        self.assertEqual(findings[0].evidence["ports"], [25, 110])

    def test_http_evidence_example_flow(self):
        frames = [tcp_frame("10.0.0.1", "10.0.0.2", 50000, 80), tcp_frame("10.0.0.1", "10.0.0.2", 50001, 80)]
        finding = findings_for_frames(frames)[0]
        self.assertEqual(finding.evidence["packets"], 2)
        self.assertEqual(finding.evidence["example_flow"], "10.0.0.1->10.0.0.2")


class PortScanTests(unittest.TestCase):
    def scan_frames(self, count, src="10.0.0.66", dst="10.0.0.5"):
        return [
            tcp_frame(src, dst, 40000 + i, 8000 + i, SYN)
            for i in range(count)
        ]

    def test_fourteen_ports_is_not_a_scan(self):
        self.assertEqual(ids(findings_for_frames(self.scan_frames(14))), [])

    def test_fifteen_ports_is_a_scan(self):
        findings = findings_for_frames(self.scan_frames(15))
        self.assertEqual(ids(findings), ["PCS-005"])
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].evidence["distinct_ports"], 15)
        self.assertEqual(findings[0].evidence["source"], "10.0.0.66")
        self.assertEqual(findings[0].evidence["sample_ports"], list(range(8000, 8010)))

    def test_repeated_packets_to_few_ports_are_not_a_scan(self):
        frames = []
        for _ in range(10):
            for port in range(1, 11):
                frames.append(tcp_frame("10.0.0.66", "10.0.0.5", 40000, port, ACK))
        self.assertEqual(ids(findings_for_frames(frames)), [])

    def test_udp_ports_count_toward_scan(self):
        frames = [udp_frame("10.0.0.66", "10.0.0.5", 40000 + i, 9000 + i) for i in range(15)]
        self.assertEqual(ids(findings_for_frames(frames)), ["PCS-005"])

    def test_icmp_does_not_add_ports(self):
        frames = self.scan_frames(14) + [icmp_frame("10.0.0.66", "10.0.0.5", 8)]
        self.assertEqual(ids(findings_for_frames(frames)), [])

    def test_worst_source_is_reported(self):
        frames = self.scan_frames(15, src="10.0.0.1") + self.scan_frames(30, src="10.0.0.2")
        findings = findings_for_frames(frames)
        self.assertEqual(ids(findings), ["PCS-005"])
        self.assertEqual(findings[0].evidence["source"], "10.0.0.2")
        self.assertEqual(findings[0].evidence["distinct_ports"], 30)

    def test_two_scanners_produce_one_finding(self):
        frames = self.scan_frames(20, src="10.0.0.1") + self.scan_frames(20, src="10.0.0.2")
        findings = findings_for_frames(frames)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "PCS-005")


class IcmpSweepTests(unittest.TestCase):
    def sweep(self, count):
        return [icmp_frame("10.0.0.9", f"10.0.1.{i + 1}", 8) for i in range(count)]

    def test_nine_hosts_is_not_a_sweep(self):
        self.assertEqual(ids(findings_for_frames(self.sweep(9))), [])

    def test_ten_hosts_is_a_sweep(self):
        findings = findings_for_frames(self.sweep(10))
        self.assertEqual(ids(findings), ["PCS-006"])
        self.assertEqual(findings[0].severity, "medium")
        self.assertEqual(findings[0].evidence["distinct_hosts"], 10)
        self.assertEqual(findings[0].evidence["source"], "10.0.0.9")
        self.assertEqual(len(findings[0].evidence["sample_hosts"]), 5)

    def test_echo_replies_do_not_count(self):
        frames = [icmp_frame(f"10.0.1.{i + 1}", "10.0.0.9", 0) for i in range(12)]
        self.assertEqual(ids(findings_for_frames(frames)), [])

    def test_repeated_pings_to_one_host_do_not_count(self):
        frames = [icmp_frame("10.0.0.9", "10.0.1.1", 8) for _ in range(12)]
        self.assertEqual(ids(findings_for_frames(frames)), [])


class LongDnsTests(unittest.TestCase):
    def test_name_of_fifty_characters_is_not_flagged(self):
        name = "a" * 46 + ".com"
        self.assertEqual(len(name), 50)
        findings = findings_for_frames([dns_frame("10.0.0.1", "10.0.0.53", name)])
        self.assertEqual(ids(findings), [])

    def test_name_of_fifty_one_characters_is_flagged(self):
        name = "a" * 47 + ".com"
        self.assertEqual(len(name), 51)
        findings = findings_for_frames([dns_frame("10.0.0.1", "10.0.0.53", name)])
        self.assertEqual(ids(findings), ["PCS-007"])
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].evidence["queries"], 1)
        self.assertEqual(findings[0].evidence["longest_length"], 51)

    def test_only_long_names_are_counted(self):
        frames = [
            dns_frame("10.0.0.1", "10.0.0.53", "example.com"),
            dns_frame("10.0.0.1", "10.0.0.53", "b" * 47 + ".net"),
        ]
        findings = findings_for_frames(frames)
        self.assertEqual(findings[0].evidence["queries"], 1)
        self.assertEqual(findings[0].evidence["longest_length"], 51)

    def test_deep_subdomain_chain_is_flagged(self):
        name = ".".join(["abcd"] * 12) + ".com"
        findings = findings_for_frames([dns_frame("10.0.0.1", "10.0.0.53", name)])
        self.assertEqual(ids(findings), ["PCS-007"])


class ManyDestinationsTests(unittest.TestCase):
    def frames(self, count):
        return [tcp_frame("10.0.0.9", f"10.0.2.{i + 1}", 40000, 443, ACK) for i in range(count)]

    def test_nineteen_destinations_is_not_flagged(self):
        self.assertEqual(ids(findings_for_frames(self.frames(19))), [])

    def test_twenty_destinations_is_flagged(self):
        findings = findings_for_frames(self.frames(20))
        self.assertEqual(ids(findings), ["PCS-008"])
        self.assertEqual(findings[0].evidence["distinct_destinations"], 20)
        self.assertEqual(findings[0].evidence["source"], "10.0.0.9")
        self.assertEqual(len(findings[0].evidence["sample_destinations"]), 5)

    def test_repeated_traffic_to_few_hosts_is_not_flagged(self):
        frames = [tcp_frame("10.0.0.9", "10.0.2.1", 40000, 443, ACK) for _ in range(30)]
        self.assertEqual(ids(findings_for_frames(frames)), [])


class LargeTransferTests(unittest.TestCase):
    def frame(self):
        return tcp_frame("10.0.0.1", "10.0.0.2", 40000, 443, ACK)

    def test_just_below_threshold_is_not_flagged(self):
        self.assertEqual(ids(findings_for_frames([self.frame()], orig_lens=[999_999])), [])

    def test_single_packet_at_threshold_is_flagged(self):
        findings = findings_for_frames([self.frame()], orig_lens=[1_000_000])
        self.assertEqual(ids(findings), ["PCS-009"])
        self.assertEqual(findings[0].evidence["bytes"], 1_000_000)
        self.assertEqual(findings[0].evidence["source"], "10.0.0.1")
        self.assertEqual(findings[0].evidence["destination"], "10.0.0.2")

    def test_split_transfer_adds_up(self):
        findings = findings_for_frames([self.frame(), self.frame()], orig_lens=[500_000, 500_000])
        self.assertEqual(ids(findings), ["PCS-009"])
        self.assertEqual(findings[0].evidence["bytes"], 1_000_000)

    def test_directions_are_counted_separately(self):
        frames = [
            tcp_frame("10.0.0.1", "10.0.0.2", 40000, 443, ACK),
            tcp_frame("10.0.0.2", "10.0.0.1", 443, 40000, ACK),
        ]
        self.assertEqual(ids(findings_for_frames(frames, orig_lens=[600_000, 600_000])), [])

    def test_worst_flow_is_reported(self):
        frames = [
            tcp_frame("10.0.0.1", "10.0.0.2", 40000, 443, ACK),
            tcp_frame("10.0.0.3", "10.0.0.4", 40000, 443, ACK),
        ]
        findings = findings_for_frames(frames, orig_lens=[1_000_000, 2_000_000])
        self.assertEqual(findings[0].evidence["source"], "10.0.0.3")
        self.assertEqual(findings[0].evidence["bytes"], 2_000_000)


class HighVolumeTests(unittest.TestCase):
    def frames(self, count):
        return [tcp_frame("10.0.0.9", "10.0.0.10", 40000, 443, ACK) for _ in range(count)]

    def test_499_packets_is_not_flagged(self):
        self.assertEqual(ids(findings_for_frames(self.frames(499))), [])

    def test_500_packets_is_flagged(self):
        findings = findings_for_frames(self.frames(500))
        self.assertEqual(ids(findings), ["PCS-010"])
        self.assertEqual(findings[0].severity, "low")
        self.assertEqual(findings[0].evidence["packets"], 500)
        self.assertEqual(findings[0].evidence["source"], "10.0.0.9")

    def test_worst_source_is_reported(self):
        frames = self.frames(500) + [tcp_frame("10.0.0.8", "10.0.0.10", 40000, 443, ACK)] * 600
        findings = findings_for_frames(frames)
        evidence = [f.evidence for f in findings if f.rule_id == "PCS-010"][0]
        self.assertEqual(evidence["source"], "10.0.0.8")
        self.assertEqual(evidence["packets"], 600)


class DnsFloodTests(unittest.TestCase):
    def frames(self, count):
        return [
            dns_frame("10.0.0.20", "10.0.0.53", f"h{i}.example.com", sport=50000 + i)
            for i in range(count)
        ]

    def test_49_queries_is_not_flagged(self):
        self.assertEqual(ids(findings_for_frames(self.frames(49))), [])

    def test_50_queries_is_flagged(self):
        findings = findings_for_frames(self.frames(50))
        self.assertEqual(ids(findings), ["PCS-011"])
        self.assertEqual(findings[0].severity, "medium")
        self.assertEqual(findings[0].evidence["queries"], 50)
        self.assertEqual(findings[0].evidence["distinct_names"], 50)
        self.assertEqual(findings[0].evidence["source"], "10.0.0.20")

    def test_repeated_queries_still_count(self):
        frames = [dns_frame("10.0.0.20", "10.0.0.53", "example.com") for _ in range(50)]
        findings = findings_for_frames(frames)
        self.assertEqual(ids(findings), ["PCS-011"])
        self.assertEqual(findings[0].evidence["distinct_names"], 1)


class SynStormTests(unittest.TestCase):
    def frames(self, count, flags=SYN, dport=443):
        return [tcp_frame("10.0.0.30", "10.0.0.40", 40000 + (i % 100), dport, flags) for i in range(count)]

    def test_49_syns_is_not_flagged(self):
        self.assertEqual(ids(findings_for_frames(self.frames(49))), [])

    def test_50_syns_is_flagged(self):
        findings = findings_for_frames(self.frames(50))
        self.assertEqual(ids(findings), ["PCS-012"])
        self.assertEqual(findings[0].severity, "medium")
        self.assertEqual(findings[0].evidence["syn_packets"], 50)
        self.assertEqual(findings[0].evidence["port"], 443)
        self.assertEqual(findings[0].evidence["source"], "10.0.0.30")
        self.assertEqual(findings[0].evidence["destination"], "10.0.0.40")

    def test_syn_ack_is_not_counted(self):
        self.assertEqual(ids(findings_for_frames(self.frames(60, flags=SYN_ACK))), [])

    def test_ack_syn_is_not_counted(self):
        self.assertEqual(ids(findings_for_frames(self.frames(60, flags=0x10 | SYN))), [])

    def test_mixed_syn_and_syn_ack_counts_only_syn(self):
        frames = self.frames(50, flags=SYN) + self.frames(50, flags=SYN_ACK)
        findings = findings_for_frames(frames)
        evidence = [f.evidence for f in findings if f.rule_id == "PCS-012"][0]
        self.assertEqual(evidence["syn_packets"], 50)

    def test_syns_spread_over_two_ports_are_not_flagged(self):
        frames = self.frames(25, dport=8443) + self.frames(25, dport=9443)
        self.assertEqual(ids(findings_for_frames(frames)), [])


class IcmpRedirectTests(unittest.TestCase):
    def test_redirect_is_flagged(self):
        findings = findings_for_frames([icmp_frame("10.0.0.7", "10.0.0.8", 5)])
        self.assertEqual(ids(findings), ["PCS-013"])
        self.assertEqual(findings[0].severity, "medium")
        self.assertEqual(findings[0].evidence["packets"], 1)

    def test_echo_request_is_not_a_redirect(self):
        self.assertEqual(ids(findings_for_frames([icmp_frame("10.0.0.7", "10.0.0.8", 8)])), [])

    def test_destination_unreachable_is_not_a_redirect(self):
        self.assertEqual(ids(findings_for_frames([icmp_frame("10.0.0.7", "10.0.0.8", 3)])), [])

    def test_multiple_redirects_are_counted(self):
        frames = [icmp_frame("10.0.0.7", "10.0.0.8", 5), icmp_frame("10.0.0.7", "10.0.0.9", 5)]
        self.assertEqual(findings_for_frames(frames)[0].evidence["packets"], 2)


class OrderingAndCleanTests(unittest.TestCase):
    def test_findings_sorted_by_severity_then_rule_id(self):
        frames = [
            tcp_frame("10.0.0.1", "10.0.0.2", 50000, 23, 0x18),
            tcp_frame("10.0.0.3", "10.0.0.4", 50001, 80, 0x18),
            icmp_frame("10.0.0.7", "10.0.0.8", 5),
        ]
        frames += [tcp_frame("10.0.0.5", "10.0.0.6", 40000 + i, 8000 + i, SYN) for i in range(15)]
        findings = findings_for_frames(frames)
        self.assertEqual(ids(findings), ["PCS-001", "PCS-003", "PCS-005", "PCS-013"])
        self.assertEqual([f.severity for f in findings], ["critical", "high", "high", "medium"])

    def test_clean_https_capture_has_no_findings(self):
        frames = [
            dns_frame("10.0.0.10", "10.0.0.1", "example.com"),
            tcp_frame("10.0.0.10", "93.184.216.34", 51000, 443, SYN),
            tcp_frame("93.184.216.34", "10.0.0.10", 443, 51000, SYN_ACK),
            tcp_frame("10.0.0.10", "93.184.216.34", 51000, 443, ACK),
        ]
        self.assertEqual(findings_for_frames(frames), ())

    def test_each_finding_is_tagged_with_the_file(self):
        findings = findings_for_frames([tcp_frame("10.0.0.1", "10.0.0.2", 50000, 23)])
        self.assertEqual(findings[0].file, "test.pcap")

    def test_evaluate_capture_accepts_direct_capture(self):
        capture = capture_from_frames([tcp_frame("10.0.0.1", "10.0.0.2", 50000, 23)])
        findings = evaluate_capture(capture, "other.pcap")
        self.assertEqual(findings[0].file, "other.pcap")


if __name__ == "__main__":
    unittest.main()
