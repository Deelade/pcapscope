"""Data models shared by the pcapscope modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
PROTOCOLS = ("TCP", "UDP", "ICMP", "OTHER")


class PcapError(Exception):
    """Raised when a capture file cannot be read, parsed or decoded."""


@dataclass(frozen=True)
class Rule:
    """Metadata for one detection rule."""

    id: str
    title: str
    severity: str
    description: str
    remediation: str
    tags: tuple[str, ...]


@dataclass(frozen=True)
class Packet:
    """One decoded packet (IP and transport fields when present)."""

    index: int
    ts: float
    wire_len: int
    cap_len: int
    protocol: str
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: int | None = None
    icmp_type: int | None = None
    dns_query: str | None = None


@dataclass(frozen=True)
class Capture:
    """A decoded pcap capture."""

    packets: tuple[Packet, ...] = field(default_factory=tuple)
    linktype: int = 1
    endian: str = "little"
    nanosecond: bool = False

    @property
    def packet_count(self) -> int:
        return len(self.packets)

    @property
    def byte_count(self) -> int:
        return sum(packet.wire_len for packet in self.packets)

    @property
    def start_ts(self) -> float:
        return min((packet.ts for packet in self.packets), default=0.0)

    @property
    def end_ts(self) -> float:
        return max((packet.ts for packet in self.packets), default=0.0)

    @property
    def duration(self) -> float:
        return self.end_ts - self.start_ts

    def protocol_counts(self) -> dict[str, int]:
        counts = {name: 0 for name in PROTOCOLS}
        for packet in self.packets:
            counts[packet.protocol] = counts.get(packet.protocol, 0) + 1
        return counts

    def dns_queries(self) -> tuple[str, ...]:
        return tuple(packet.dns_query for packet in self.packets if packet.dns_query)

    def top_talkers(self, limit: int = 5) -> list[dict[str, Any]]:
        buckets: dict[tuple[str, str], list[int]] = {}
        for packet in self.packets:
            if packet.src_ip is None or packet.dst_ip is None:
                continue
            key = (packet.src_ip, packet.dst_ip)
            bucket = buckets.setdefault(key, [0, 0])
            bucket[0] += 1
            bucket[1] += packet.wire_len
        rows = [
            {"src": key[0], "dst": key[1], "packets": value[0], "bytes": value[1]}
            for key, value in buckets.items()
        ]
        rows.sort(key=lambda row: (-row["packets"], -row["bytes"], row["src"], row["dst"]))
        return rows[:limit]

    def top_destination_ports(self, limit: int = 5) -> list[dict[str, int]]:
        counts: dict[int, int] = {}
        for packet in self.packets:
            if packet.dst_port is None:
                continue
            counts[packet.dst_port] = counts.get(packet.dst_port, 0) + 1
        rows = [{"port": port, "packets": count} for port, count in counts.items()]
        rows.sort(key=lambda row: (-row["packets"], row["port"]))
        return rows[:limit]


@dataclass(frozen=True)
class Finding:
    """One rule hit on one capture."""

    rule_id: str
    severity: str
    file: str
    title: str
    detail: str
    remediation: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class ScanResult:
    """Findings for one capture, already filtered by ``min_severity``."""

    file: str
    capture: Capture
    min_severity: str = "medium"
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {"total": len(self.findings)}
        for severity in SEVERITIES:
            counts[severity] = sum(1 for f in self.findings if f.severity == severity)
        return counts
