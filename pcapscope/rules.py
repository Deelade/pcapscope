"""Rule catalog and capture evaluation for pcapscope."""

from __future__ import annotations

from collections import Counter
from typing import Any, Callable

from .models import Capture, Finding, Rule, SEVERITY_RANK

SCAN_MIN_PORTS = 15
SWEEP_MIN_HOSTS = 10
LONG_DNS_NAME = 50
MANY_DESTINATIONS = 20
LARGE_TRANSFER_BYTES = 1_000_000
HIGH_VOLUME_PACKETS = 500
DNS_FLOOD_QUERIES = 50
SYN_STORM_SYNS = 50

RULES: tuple[Rule, ...] = (
    Rule(
        "PCS-001", "Telnet traffic in clear text", "critical",
        "Telnet (TCP port 23) sends credentials and session data without encryption.",
        "Replace Telnet with SSH and block TCP port 23 at the network boundary.",
        ("network", "cleartext", "telnet"),
    ),
    Rule(
        "PCS-002", "FTP traffic in clear text", "high",
        "FTP (TCP ports 20 and 21) sends credentials and files without encryption.",
        "Move file transfers to SFTP or FTPS, or tunnel FTP inside a VPN.",
        ("network", "cleartext", "ftp"),
    ),
    Rule(
        "PCS-003", "Unencrypted HTTP traffic", "high",
        "HTTP (TCP port 80) sends web traffic, cookies and form data in clear text.",
        "Serve the site over HTTPS on port 443 and redirect port 80 to 443.",
        ("network", "cleartext", "http"),
    ),
    Rule(
        "PCS-004", "Cleartext mail traffic", "medium",
        "SMTP, POP3 and IMAP on ports 25, 110 and 143 send mail and credentials in clear text.",
        "Require TLS on mail ports (SMTPS 465, POP3S 995, IMAPS 993) and disable plaintext auth.",
        ("network", "cleartext", "mail"),
    ),
    Rule(
        "PCS-005", "Port scan heuristic", "high",
        f"One source contacted {SCAN_MIN_PORTS} or more distinct destination ports on TCP or UDP.",
        "Confirm the scan was authorized. Block or rate-limit the scanning host and review its other traffic.",
        ("network", "recon", "port-scan"),
    ),
    Rule(
        "PCS-006", "ICMP host sweep", "medium",
        f"One source sent ICMP echo requests to {SWEEP_MIN_HOSTS} or more distinct hosts.",
        "Confirm the sweep is authorized. Identify the scanning host and restrict ICMP echo on untrusted networks.",
        ("network", "recon", "icmp"),
    ),
    Rule(
        "PCS-007", "Long DNS query names (tunneling heuristic)", "high",
        f"DNS queries with names longer than {LONG_DNS_NAME} characters can carry hidden data.",
        "Inspect the queried domain and the client. Block the domain and review DNS logs for the same host.",
        ("network", "dns", "tunneling", "exfiltration"),
    ),
    Rule(
        "PCS-008", "Host contacting many destinations", "medium",
        f"One source sent traffic to {MANY_DESTINATIONS} or more distinct IP addresses.",
        "Check whether the host is scanning, infected or running expected software. Review its process list.",
        ("network", "recon", "lateral-movement"),
    ),
    Rule(
        "PCS-009", "Large outbound transfer", "medium",
        f"One source sent at least {LARGE_TRANSFER_BYTES:,} bytes to one destination.",
        "Confirm the transfer is expected. Check what data left the host and where it went.",
        ("network", "exfiltration", "data-loss"),
    ),
    Rule(
        "PCS-010", "High packet volume from one source", "low",
        f"One source sent {HIGH_VOLUME_PACKETS} or more packets in the capture.",
        "Check for a loop, a flood or a noisy service on the host.",
        ("network", "flood", "availability"),
    ),
    Rule(
        "PCS-011", "DNS query flood", "medium",
        f"One source sent {DNS_FLOOD_QUERIES} or more DNS queries in the capture.",
        "Inspect the client for malware or tunneling tools and review its DNS activity.",
        ("network", "dns", "exfiltration"),
    ),
    Rule(
        "PCS-012", "TCP SYN storm", "medium",
        f"One source sent {SYN_STORM_SYNS} or more bare SYN packets to one destination port.",
        "Check whether the source is running a port scan or SYN flood and block it if unauthorized.",
        ("network", "flood", "port-scan"),
    ),
    Rule(
        "PCS-013", "ICMP redirect observed", "medium",
        "ICMP redirect messages can change host routes and send traffic through another device.",
        "Confirm the sender is a legitimate router. Block ICMP redirects on hosts that do not need them.",
        ("network", "routing", "mitm"),
    ),
)


def _finding(rule: Rule, file: str, detail: str, evidence: dict[str, Any]) -> Finding:
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        file=file,
        title=rule.title,
        detail=detail,
        remediation=rule.remediation,
        evidence=evidence,
    )


def _tcp_port_hits(capture: Capture, ports: tuple[int, ...]) -> list[Any]:
    return [
        p for p in capture.packets
        if p.protocol == "TCP" and (p.src_port in ports or p.dst_port in ports)
    ]


def _flow_example(hits: list[Any]) -> str:
    pairs = Counter(f"{p.src_ip}->{p.dst_ip}" for p in hits)
    return sorted(pairs.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]


def _rule_telnet(rule: Rule, capture: Capture, file: str) -> Finding | None:
    hits = _tcp_port_hits(capture, (23,))
    if not hits:
        return None
    return _finding(
        rule, file,
        f"Observed {len(hits)} Telnet packet(s) on TCP port 23; credentials and session data cross the network in clear text.",
        {"packets": len(hits), "example_flow": _flow_example(hits)},
    )


def _rule_ftp(rule: Rule, capture: Capture, file: str) -> Finding | None:
    hits = _tcp_port_hits(capture, (20, 21))
    if not hits:
        return None
    return _finding(
        rule, file,
        f"Observed {len(hits)} FTP packet(s) on TCP port 20 or 21; logins and file contents cross the network in clear text.",
        {"packets": len(hits), "example_flow": _flow_example(hits)},
    )


def _rule_http(rule: Rule, capture: Capture, file: str) -> Finding | None:
    hits = _tcp_port_hits(capture, (80,))
    if not hits:
        return None
    return _finding(
        rule, file,
        f"Observed {len(hits)} HTTP packet(s) on TCP port 80 without transport encryption.",
        {"packets": len(hits), "example_flow": _flow_example(hits)},
    )


def _rule_mail(rule: Rule, capture: Capture, file: str) -> Finding | None:
    hits = _tcp_port_hits(capture, (25, 110, 143))
    if not hits:
        return None
    ports = sorted({p.dst_port if p.dst_port in (25, 110, 143) else p.src_port for p in hits})
    return _finding(
        rule, file,
        f"Observed {len(hits)} cleartext mail packet(s) on TCP port(s) {', '.join(str(p) for p in ports)}.",
        {"packets": len(hits), "ports": ports, "example_flow": _flow_example(hits)},
    )


def _rule_port_scan(rule: Rule, capture: Capture, file: str) -> Finding | None:
    by_src: dict[str, set[int]] = {}
    for p in capture.packets:
        if p.src_ip and p.dst_port is not None and p.protocol in ("TCP", "UDP"):
            by_src.setdefault(p.src_ip, set()).add(p.dst_port)
    if not by_src:
        return None
    source, ports = max(by_src.items(), key=lambda kv: (len(kv[1]), kv[0]))
    if len(ports) < SCAN_MIN_PORTS:
        return None
    return _finding(
        rule, file,
        f"Source {source} contacted {len(ports)} distinct destination ports (threshold {SCAN_MIN_PORTS}); pattern matches a port scan.",
        {"source": source, "distinct_ports": len(ports), "sample_ports": sorted(ports)[:10]},
    )


def _rule_icmp_sweep(rule: Rule, capture: Capture, file: str) -> Finding | None:
    by_src: dict[str, set[str]] = {}
    for p in capture.packets:
        if p.protocol == "ICMP" and p.icmp_type == 8 and p.src_ip and p.dst_ip:
            by_src.setdefault(p.src_ip, set()).add(p.dst_ip)
    if not by_src:
        return None
    source, hosts = max(by_src.items(), key=lambda kv: (len(kv[1]), kv[0]))
    if len(hosts) < SWEEP_MIN_HOSTS:
        return None
    return _finding(
        rule, file,
        f"Source {source} sent ICMP echo requests to {len(hosts)} distinct hosts (threshold {SWEEP_MIN_HOSTS}); pattern matches a host sweep.",
        {"source": source, "distinct_hosts": len(hosts), "sample_hosts": sorted(hosts)[:5]},
    )


def _rule_long_dns(rule: Rule, capture: Capture, file: str) -> Finding | None:
    long_names = [q for q in capture.dns_queries() if len(q) > LONG_DNS_NAME]
    if not long_names:
        return None
    longest = max(len(q) for q in long_names)
    return _finding(
        rule, file,
        f"Observed {len(long_names)} DNS queries with names longer than {LONG_DNS_NAME} characters (longest {longest}); long labels can hide data in DNS tunnels.",
        {"queries": len(long_names), "longest_length": longest, "sample_queries": sorted(set(long_names))[:3]},
    )


def _rule_many_destinations(rule: Rule, capture: Capture, file: str) -> Finding | None:
    by_src: dict[str, set[str]] = {}
    for p in capture.packets:
        if p.src_ip and p.dst_ip:
            by_src.setdefault(p.src_ip, set()).add(p.dst_ip)
    if not by_src:
        return None
    source, dests = max(by_src.items(), key=lambda kv: (len(kv[1]), kv[0]))
    if len(dests) < MANY_DESTINATIONS:
        return None
    return _finding(
        rule, file,
        f"Source {source} sent traffic to {len(dests)} distinct destinations (threshold {MANY_DESTINATIONS}); check for scanning or malware.",
        {"source": source, "distinct_destinations": len(dests), "sample_destinations": sorted(dests)[:5]},
    )


def _rule_large_transfer(rule: Rule, capture: Capture, file: str) -> Finding | None:
    buckets: dict[tuple[str, str], int] = {}
    for p in capture.packets:
        if p.src_ip and p.dst_ip:
            key = (p.src_ip, p.dst_ip)
            buckets[key] = buckets.get(key, 0) + p.wire_len
    if not buckets:
        return None
    (source, destination), total = max(buckets.items(), key=lambda kv: (kv[1], kv[0]))
    if total < LARGE_TRANSFER_BYTES:
        return None
    return _finding(
        rule, file,
        f"Source {source} sent {total:,} bytes to {destination} (threshold {LARGE_TRANSFER_BYTES:,}); confirm the transfer is expected.",
        {"source": source, "destination": destination, "bytes": total},
    )


def _rule_high_volume(rule: Rule, capture: Capture, file: str) -> Finding | None:
    counts = Counter(p.src_ip for p in capture.packets if p.src_ip)
    if not counts:
        return None
    source, total = max(counts.items(), key=lambda kv: (kv[1], kv[0]))
    if total < HIGH_VOLUME_PACKETS:
        return None
    return _finding(
        rule, file,
        f"Source {source} sent {total} packets (threshold {HIGH_VOLUME_PACKETS}); verify this is not a flood or loop.",
        {"source": source, "packets": total},
    )


def _rule_dns_flood(rule: Rule, capture: Capture, file: str) -> Finding | None:
    queries_by_src: dict[str, list[str]] = {}
    for p in capture.packets:
        if p.dns_query and p.src_ip:
            queries_by_src.setdefault(p.src_ip, []).append(p.dns_query)
    if not queries_by_src:
        return None
    source, names = max(queries_by_src.items(), key=lambda kv: (len(kv[1]), kv[0]))
    if len(names) < DNS_FLOOD_QUERIES:
        return None
    return _finding(
        rule, file,
        f"Source {source} sent {len(names)} DNS queries (threshold {DNS_FLOOD_QUERIES}); high query volume can indicate tunneling or exfiltration.",
        {"source": source, "queries": len(names), "distinct_names": len(set(names))},
    )


def _rule_syn_storm(rule: Rule, capture: Capture, file: str) -> Finding | None:
    counts: Counter[tuple[str, str, int]] = Counter()
    for p in capture.packets:
        if (
            p.protocol == "TCP" and p.tcp_flags is not None
            and (p.tcp_flags & 0x02) and not (p.tcp_flags & 0x10)
            and p.src_ip and p.dst_ip and p.dst_port is not None
        ):
            counts[(p.src_ip, p.dst_ip, p.dst_port)] += 1
    if not counts:
        return None
    (source, destination, port), total = max(counts.items(), key=lambda kv: (kv[1], kv[0]))
    if total < SYN_STORM_SYNS:
        return None
    return _finding(
        rule, file,
        f"Source {source} sent {total} bare SYN packets to {destination}:{port} without completing the handshake (threshold {SYN_STORM_SYNS}); pattern matches a SYN flood.",
        {"source": source, "destination": destination, "port": port, "syn_packets": total},
    )


def _rule_icmp_redirect(rule: Rule, capture: Capture, file: str) -> Finding | None:
    hits = [p for p in capture.packets if p.protocol == "ICMP" and p.icmp_type == 5]
    if not hits:
        return None
    return _finding(
        rule, file,
        f"Observed {len(hits)} ICMP redirect packet(s); redirects can change routes and send traffic through another device.",
        {"packets": len(hits), "example_flow": _flow_example(hits)},
    )


RULE_HANDLERS: dict[str, Callable[[Rule, Capture, str], Finding | None]] = {
    "PCS-001": _rule_telnet,
    "PCS-002": _rule_ftp,
    "PCS-003": _rule_http,
    "PCS-004": _rule_mail,
    "PCS-005": _rule_port_scan,
    "PCS-006": _rule_icmp_sweep,
    "PCS-007": _rule_long_dns,
    "PCS-008": _rule_many_destinations,
    "PCS-009": _rule_large_transfer,
    "PCS-010": _rule_high_volume,
    "PCS-011": _rule_dns_flood,
    "PCS-012": _rule_syn_storm,
    "PCS-013": _rule_icmp_redirect,
}


def evaluate_capture(capture: Capture, file: str) -> tuple[Finding, ...]:
    """Run every rule on a capture and return findings sorted by severity."""
    findings: list[Finding] = []
    for rule in RULES:
        finding = RULE_HANDLERS[rule.id](rule, capture, file)
        if finding is not None:
            findings.append(finding)
    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id))
    return tuple(findings)
