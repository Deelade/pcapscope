"""Report renderers: text and JSON."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .models import SEVERITIES, Rule, ScanResult
from .rules import RULES

FORMATS = ("text", "json")
MAX_TEXT_DNS = 10
MAX_JSON_DNS = 20


def _count(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def _evidence_text(evidence: dict[str, Any]) -> str:
    parts: list[str] = []
    for key, value in evidence.items():
        if isinstance(value, str):
            parts.append(f"{key}={value}")
        elif isinstance(value, (int, float)):
            parts.append(f"{key}={value}")
        else:
            parts.append(f"{key}={json.dumps(value)}")
    return "; ".join(parts)


def format_text(result: ScanResult) -> str:
    """Human readable capture summary, stats and one block per finding."""
    capture = result.capture
    summary = result.summary()
    counts = capture.protocol_counts()
    lines = [
        f"pcapscope {__version__}: analyzed {result.file}: "
        f"{_count(capture.packet_count, 'packet')}, {capture.byte_count:,} bytes, "
        f"{capture.duration:.3f} s, {_count(summary['total'], 'finding')} "
        f"(critical {summary['critical']}, high {summary['high']}, "
        f"medium {summary['medium']}, low {summary['low']}; min severity {result.min_severity})",
        "",
        f"Protocol mix: TCP {counts['TCP']}, UDP {counts['UDP']}, ICMP {counts['ICMP']}, other {counts['OTHER']}",
        "Top talkers:",
    ]
    talkers = capture.top_talkers()
    if not talkers:
        lines.append("  (none)")
    for row in talkers:
        lines.append(
            f"  {row['src']} -> {row['dst']}  {_count(row['packets'], 'packet')}, {row['bytes']:,} bytes"
        )
    lines.append("Top destination ports:")
    ports = capture.top_destination_ports()
    if not ports:
        lines.append("  (none)")
    for row in ports:
        lines.append(f"  {row['port']}  ({_count(row['packets'], 'packet')})")
    queries = capture.dns_queries()
    if not queries:
        lines.append("DNS queries: (none)")
    else:
        lines.append(f"DNS queries ({len(queries)}):")
        shown: list[str] = []
        for name in queries:
            if name not in shown:
                shown.append(name)
        for name in shown[:MAX_TEXT_DNS]:
            lines.append(f"  {name}")
        if len(shown) > MAX_TEXT_DNS:
            lines.append(f"  ... and {len(shown) - MAX_TEXT_DNS} more")

    if not result.findings:
        lines.append("")
        lines.append("No findings.")
        return "\n".join(lines) + "\n"

    for finding in result.findings:
        lines.append("")
        lines.append(
            f"[{finding.severity.upper()}] {finding.rule_id} {finding.title} - {finding.file}"
        )
        lines.append(f"  {finding.detail}")
        lines.append(f"  Evidence: {_evidence_text(finding.evidence)}")
        lines.append(f"  Fix: {finding.remediation}")
    return "\n".join(lines) + "\n"


def build_report(result: ScanResult) -> dict[str, Any]:
    """Build the JSON report structure."""
    capture = result.capture
    summary = result.summary()
    queries = capture.dns_queries()
    return {
        "tool": "pcapscope",
        "version": __version__,
        "file": result.file,
        "min_severity": result.min_severity,
        "capture": {
            "packets": capture.packet_count,
            "bytes": capture.byte_count,
            "duration_seconds": round(capture.duration, 6),
            "protocol_mix": capture.protocol_counts(),
            "top_talkers": capture.top_talkers(),
            "top_destination_ports": capture.top_destination_ports(),
            "dns_query_count": len(queries),
            "dns_queries": list(queries[:MAX_JSON_DNS]),
        },
        "summary": {
            "total": summary["total"],
            **{severity: summary[severity] for severity in SEVERITIES},
        },
        "findings": [finding.to_dict() for finding in result.findings],
    }


def format_json(result: ScanResult) -> str:
    return json.dumps(build_report(result), indent=2) + "\n"


def render(result: ScanResult, fmt: str) -> str:
    """Render a scan result in the requested format."""
    if fmt == "text":
        return format_text(result)
    if fmt == "json":
        return format_json(result)
    raise ValueError(f"unknown format: {fmt}")


def format_rules_text(rules: tuple[Rule, ...] = RULES) -> str:
    """Plain text listing of every rule with its fix."""
    lines: list[str] = []
    for rule in rules:
        lines.append(f"{rule.id}  {rule.severity:<8}  {rule.title}")
        lines.append(f"    {rule.description}")
        lines.append(f"    Fix: {rule.remediation}")
    return "\n".join(lines) + "\n"
