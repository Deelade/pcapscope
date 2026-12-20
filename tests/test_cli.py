"""End-to-end tests for the command line interface."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from pcapscope.rules import RULES

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
ALL_RULE_IDS = [rule.id for rule in RULES]


def run_cli(*args):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "pcapscope", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )


class VersionAndHelpTests(unittest.TestCase):
    def test_version_flag(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "pcapscope 1.0.0")

    def test_no_arguments_is_usage_error(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)

    def test_analyze_without_file_is_usage_error(self):
        proc = run_cli("analyze")
        self.assertEqual(proc.returncode, 2)

    def test_unknown_format_is_usage_error(self):
        proc = run_cli("analyze", "examples/clean-web.pcap", "--format", "xml")
        self.assertEqual(proc.returncode, 2)


class ExampleExitCodeTests(unittest.TestCase):
    def test_clean_capture_default_text_exit_zero(self):
        proc = run_cli("analyze", "examples/clean-web.pcap")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("analyzed examples/clean-web.pcap: 11 packets", proc.stdout)
        self.assertIn("0 findings", proc.stdout)
        self.assertIn("No findings.", proc.stdout)

    def test_clean_capture_low_threshold_still_clean(self):
        proc = run_cli("analyze", "examples/clean-web.pcap", "--min-severity", "low")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("No findings.", proc.stdout)

    def test_port_scan_exit_one(self):
        proc = run_cli("analyze", "examples/port-scan.pcap")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("1 finding (critical 0, high 1, medium 0, low 0; min severity medium)", proc.stdout)
        self.assertIn("[HIGH] PCS-005 Port scan heuristic - examples/port-scan.pcap", proc.stdout)
        self.assertIn("distinct_ports=40", proc.stdout)

    def test_port_scan_critical_threshold_exits_zero(self):
        proc = run_cli("analyze", "examples/port-scan.pcap", "--min-severity", "critical")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("No findings.", proc.stdout)
        self.assertIn("min severity critical", proc.stdout)

    def test_port_scan_low_threshold_exits_one(self):
        proc = run_cli("analyze", "examples/port-scan.pcap", "--min-severity", "low")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("PCS-005", proc.stdout)

    def test_dns_tunnel_exit_one(self):
        proc = run_cli("analyze", "examples/dns-tunnel.pcap")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("[HIGH] PCS-007 Long DNS query names (tunneling heuristic) - examples/dns-tunnel.pcap", proc.stdout)
        self.assertIn("queries=12", proc.stdout)
        self.assertIn("longest_length=55", proc.stdout)

    def test_dns_tunnel_critical_threshold_exits_zero(self):
        proc = run_cli("analyze", "examples/dns-tunnel.pcap", "--min-severity", "critical")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("No findings.", proc.stdout)

    def test_dns_tunnel_high_threshold_exits_one(self):
        proc = run_cli("analyze", "examples/dns-tunnel.pcap", "--min-severity", "high")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("PCS-007", proc.stdout)


class ReportOutputTests(unittest.TestCase):
    def test_json_format_clean_capture(self):
        proc = run_cli("analyze", "examples/clean-web.pcap", "--format", "json")
        self.assertEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertEqual(report["tool"], "pcapscope")
        self.assertEqual(report["file"], "examples/clean-web.pcap")
        self.assertEqual(report["summary"]["total"], 0)
        self.assertEqual(report["capture"]["packets"], 11)
        self.assertEqual(report["capture"]["dns_queries"], ["example.com"])

    def test_json_format_port_scan(self):
        proc = run_cli("analyze", "examples/port-scan.pcap", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual(report["summary"], {"total": 1, "critical": 0, "high": 1, "medium": 0, "low": 0})
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["rule_id"], "PCS-005")
        self.assertEqual(report["capture"]["packets"], 40)

    def test_json_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            proc = run_cli(
                "analyze", "examples/dns-tunnel.pcap", "--format", "json", "-o", str(out)
            )
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout, "")
            report = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["total"], 1)
        self.assertEqual(report["findings"][0]["rule_id"], "PCS-007")

    def test_output_to_missing_directory_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "nope" / "report.txt"
            proc = run_cli("analyze", "examples/clean-web.pcap", "-o", str(out))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot write", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_rules_command(self):
        proc = run_cli("rules")
        self.assertEqual(proc.returncode, 0)
        for rule_id in ALL_RULE_IDS:
            self.assertEqual(proc.stdout.count(rule_id), 1, rule_id)
        self.assertEqual(proc.stdout.count("Fix:"), len(RULES))
        self.assertIn("Port scan heuristic", proc.stdout)


class ErrorHandlingTests(unittest.TestCase):
    def test_missing_path_exits_two(self):
        proc = run_cli("analyze", "examples/does-not-exist.pcap")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("pcapscope: error:", proc.stderr)
        self.assertIn("no such file or directory", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_directory_path_exits_two(self):
        proc = run_cli("analyze", "examples")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("pcapscope: error:", proc.stderr)
        self.assertIn("is a directory", proc.stderr)

    def test_not_a_pcap_file_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "notes.txt"
            bad.write_text("this is definitely not a pcap capture file", encoding="utf-8")
            proc = run_cli("analyze", str(bad))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not a classic pcap file", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_short_file_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "short.pcap"
            path.write_bytes(b"\xd4\xc3\xb2\xa1")
            proc = run_cli("analyze", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("too short", proc.stderr)

    def test_truncated_capture_exits_two(self):
        data = (EXAMPLES / "port-scan.pcap").read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cut.pcap"
            path.write_bytes(data[:-4])
            proc = run_cli("analyze", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("truncated packet data at packet 39", proc.stderr)
        self.assertEqual(proc.stdout, "")


if __name__ == "__main__":
    unittest.main()
