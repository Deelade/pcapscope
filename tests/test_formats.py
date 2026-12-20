"""Tests for text and JSON renderers."""

import json
import unittest

from pcapscope import __version__
from pcapscope.formats import (
    FORMATS, build_report, format_json, format_rules_text, format_text, render,
)
from pcapscope.models import SEVERITY_RANK, ScanResult
from pcapscope.rules import RULES, evaluate_capture
from support import capture_from_frames, dns_frame, icmp_frame, tcp_frame

ACK = 0x10
PSH_ACK = 0x18
SYN = 0x02


def make_result(frames, min_severity="medium", file="test.pcap"):
    capture = capture_from_frames(frames)
    all_findings = evaluate_capture(capture, file)
    threshold = SEVERITY_RANK[min_severity]
    kept = tuple(f for f in all_findings if SEVERITY_RANK[f.severity] >= threshold)
    return ScanResult(file=file, capture=capture, min_severity=min_severity, findings=kept)


def https_result():
    return make_result([tcp_frame("10.0.0.10", "93.184.216.34", 51000, 443, PSH_ACK)])


def mixed_result(min_severity="medium"):
    frames = [
        tcp_frame("10.0.0.1", "10.0.0.2", 50000, 23, PSH_ACK),
        tcp_frame("10.0.0.3", "10.0.0.4", 50001, 80, PSH_ACK),
        icmp_frame("10.0.0.7", "10.0.0.8", 5),
    ]
    frames += [tcp_frame("10.0.0.5", "10.0.0.6", 40000 + i, 8000 + i, SYN) for i in range(15)]
    return make_result(frames, min_severity=min_severity)


class TextFormatTests(unittest.TestCase):
    def test_header_single_packet(self):
        text = format_text(https_result())
        self.assertIn(
            f"pcapscope {__version__}: analyzed test.pcap: 1 packet, 54 bytes, 0.000 s, "
            "0 findings (critical 0, high 0, medium 0, low 0; min severity medium)",
            text,
        )

    def test_protocol_mix_line(self):
        text = format_text(https_result())
        self.assertIn("Protocol mix: TCP 1, UDP 0, ICMP 0, other 0", text)

    def test_top_talkers_line(self):
        text = format_text(https_result())
        self.assertIn("Top talkers:\n  10.0.0.10 -> 93.184.216.34  1 packet, 54 bytes", text)

    def test_top_destination_ports_line(self):
        text = format_text(https_result())
        self.assertIn("Top destination ports:\n  443  (1 packet)", text)

    def test_dns_queries_none(self):
        self.assertIn("DNS queries: (none)", format_text(https_result()))

    def test_dns_queries_list(self):
        result = make_result(
            [
                dns_frame("10.0.0.10", "10.0.0.1", "example.com"),
                dns_frame("10.0.0.10", "10.0.0.1", "b.example.com"),
            ]
        )
        text = format_text(result)
        self.assertIn("DNS queries (2):", text)
        self.assertIn("  example.com", text)
        self.assertIn("  b.example.com", text)

    def test_many_dns_queries_truncated_in_text(self):
        frames = [dns_frame("10.0.0.10", "10.0.0.1", f"h{i}.example.com") for i in range(12)]
        text = format_text(make_result(frames))
        self.assertIn("DNS queries (12):", text)
        self.assertIn("... and 2 more", text)
        self.assertNotIn("h11.example.com", text)

    def test_zero_findings_message(self):
        text = format_text(https_result())
        self.assertEqual(text.count("No findings."), 1)
        self.assertTrue(text.endswith("\n"))

    def test_empty_capture_stats(self):
        capture = capture_from_frames([])
        result = ScanResult(file="empty.pcap", capture=capture, min_severity="medium", findings=())
        text = format_text(result)
        self.assertIn("analyzed empty.pcap: 0 packets, 0 bytes, 0.000 s, 0 findings", text)
        self.assertIn("Top talkers:\n  (none)", text)
        self.assertIn("Top destination ports:\n  (none)", text)
        self.assertIn("DNS queries: (none)", text)
        self.assertIn("No findings.", text)

    def test_finding_blocks(self):
        text = format_text(mixed_result())
        self.assertIn("[CRITICAL] PCS-001 Telnet traffic in clear text - test.pcap", text)
        self.assertIn("[HIGH] PCS-003 Unencrypted HTTP traffic - test.pcap", text)
        self.assertIn("[HIGH] PCS-005 Port scan heuristic - test.pcap", text)
        self.assertIn("[MEDIUM] PCS-013 ICMP redirect observed - test.pcap", text)
        self.assertEqual(text.count("[HIGH]"), 2)
        self.assertEqual(text.count("[MEDIUM]"), 1)

    def test_finding_block_contains_evidence_and_fix(self):
        text = format_text(mixed_result())
        self.assertIn("  Evidence: source=10.0.0.5; distinct_ports=15; sample_ports=[8000, 8001", text)
        self.assertIn("  Fix: Confirm the scan was authorized.", text)
        self.assertIn("pattern matches a port scan.", text)

    def test_header_counts_when_filtered_to_critical(self):
        text = format_text(mixed_result(min_severity="critical"))
        self.assertIn("1 finding (critical 1, high 0, medium 0, low 0; min severity critical)", text)
        self.assertIn("PCS-001", text)
        self.assertNotIn("PCS-003", text)
        self.assertNotIn("PCS-005", text)
        self.assertNotIn("PCS-013", text)

    def test_header_counts_when_filtered_to_high(self):
        text = format_text(mixed_result(min_severity="high"))
        self.assertIn("3 findings (critical 1, high 2, medium 0, low 0; min severity high)", text)
        self.assertIn("PCS-005", text)
        self.assertNotIn("PCS-013", text)


class JsonFormatTests(unittest.TestCase):
    def test_top_level_keys(self):
        self.assertEqual(
            list(build_report(https_result()).keys()),
            ["tool", "version", "file", "min_severity", "capture", "summary", "findings"],
        )

    def test_metadata(self):
        report = build_report(https_result())
        self.assertEqual(report["tool"], "pcapscope")
        self.assertEqual(report["version"], __version__)
        self.assertEqual(report["file"], "test.pcap")
        self.assertEqual(report["min_severity"], "medium")

    def test_capture_keys(self):
        self.assertEqual(
            list(build_report(https_result())["capture"].keys()),
            [
                "packets", "bytes", "duration_seconds", "protocol_mix", "top_talkers",
                "top_destination_ports", "dns_query_count", "dns_queries",
            ],
        )

    def test_capture_values(self):
        capture = build_report(https_result())["capture"]
        self.assertEqual(capture["packets"], 1)
        self.assertEqual(capture["bytes"], 54)
        self.assertEqual(capture["duration_seconds"], 0.0)
        self.assertEqual(capture["protocol_mix"], {"TCP": 1, "UDP": 0, "ICMP": 0, "OTHER": 0})
        self.assertEqual(
            capture["top_talkers"],
            [{"src": "10.0.0.10", "dst": "93.184.216.34", "packets": 1, "bytes": 54}],
        )
        self.assertEqual(capture["top_destination_ports"], [{"port": 443, "packets": 1}])
        self.assertEqual(capture["dns_query_count"], 0)
        self.assertEqual(capture["dns_queries"], [])

    def test_duration_seconds(self):
        result = make_result(
            [
                tcp_frame("10.0.0.10", "93.184.216.34", 51000, 443, ACK),
                tcp_frame("10.0.0.10", "93.184.216.34", 51000, 443, ACK),
            ]
        )
        self.assertEqual(build_report(result)["capture"]["duration_seconds"], 1.0)

    def test_summary_counts(self):
        self.assertEqual(
            build_report(mixed_result())["summary"],
            {"total": 4, "critical": 1, "high": 2, "medium": 1, "low": 0},
        )

    def test_finding_shape(self):
        finding = build_report(mixed_result())["findings"][0]
        self.assertEqual(
            list(finding.keys()),
            ["rule_id", "severity", "file", "title", "detail", "remediation", "evidence"],
        )
        self.assertEqual(finding["rule_id"], "PCS-001")
        self.assertEqual(finding["file"], "test.pcap")
        self.assertEqual(finding["evidence"]["packets"], 1)
        self.assertIn("example_flow", finding["evidence"])

    def test_json_round_trip(self):
        text = format_json(mixed_result())
        self.assertEqual(json.loads(text), build_report(mixed_result()))
        self.assertTrue(text.endswith("\n"))

    def test_zero_findings_report(self):
        report = build_report(https_result())
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["summary"], {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})

    def test_filtered_findings_in_report(self):
        report = build_report(mixed_result(min_severity="critical"))
        self.assertEqual(report["summary"]["total"], 1)
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["rule_id"], "PCS-001")
        self.assertEqual(report["min_severity"], "critical")

    def test_dns_queries_capped_at_twenty_in_json(self):
        frames = [dns_frame("10.0.0.10", "10.0.0.1", f"h{i}.example.com") for i in range(21)]
        capture = build_report(make_result(frames))["capture"]
        self.assertEqual(capture["dns_query_count"], 21)
        self.assertEqual(len(capture["dns_queries"]), 20)

    def test_top_talkers_capped_at_five_in_json(self):
        frames = [tcp_frame(f"10.0.0.{i + 1}", f"10.0.1.{i + 1}", 51000, 443, ACK) for i in range(6)]
        capture = build_report(make_result(frames))["capture"]
        self.assertEqual(len(capture["top_talkers"]), 5)


class RenderDispatchTests(unittest.TestCase):
    def test_formats_tuple(self):
        self.assertEqual(FORMATS, ("text", "json"))

    def test_render_each_format(self):
        result = mixed_result()
        self.assertEqual(render(result, "text"), format_text(result))
        self.assertEqual(render(result, "json"), format_json(result))

    def test_render_unknown_format_raises(self):
        with self.assertRaises(ValueError):
            render(mixed_result(), "xml")


class RulesTextTests(unittest.TestCase):
    def test_lists_every_rule_once_with_fix(self):
        text = format_rules_text()
        for rule in RULES:
            self.assertEqual(text.count(rule.id), 1, rule.id)
            self.assertIn(rule.title, text)
            self.assertIn(rule.description, text)
            self.assertIn(rule.remediation, text)
        self.assertEqual(text.count("Fix:"), len(RULES))

    def test_rules_text_contains_severity_and_ends_with_newline(self):
        text = format_rules_text()
        self.assertIn(f"{RULES[0].id}  {RULES[0].severity}", text)
        self.assertTrue(text.endswith("\n"))


if __name__ == "__main__":
    unittest.main()
