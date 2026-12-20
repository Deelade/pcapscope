# PCAPScope

[![CI](https://github.com/Deelade/pcapscope/actions/workflows/ci.yml/badge.svg)](https://github.com/Deelade/pcapscope/actions/workflows/ci.yml)

Offline analyzer for classic `.pcap` capture files. PCAPScope decodes Ethernet (with 802.1Q and QinQ VLAN tags), IPv4, TCP, UDP, ICMP and DNS query names, prints capture statistics, and checks the traffic with 13 network detections (`PCS-001` to `PCS-013`). It reports text or JSON. Written in Python 3.10+ with zero external dependencies.

## Why

When an alert fires or a host acts strange, the first artifact is often a packet capture. PCAPScope answers quick triage questions on a laptop or in a CI job with no Wireshark, no tshark and no install: who talked to whom, which ports, which DNS names, and which cleartext protocols, scans or tunneling patterns appear in the capture.

## How it works

1. **Read the global header** (24 bytes). Supports the four classic magics: little-endian and big-endian byte order, microsecond and nanosecond timestamps. Only the Ethernet link type (1) is accepted.
2. **Decode every packet record**: Ethernet + optional VLAN tags, IPv4 (header length, total length, fragment offset), TCP (ports, flags), UDP (ports, DNS question names on destination port 53), ICMP (type). Non-IPv4 and truncated frames are counted as `OTHER`.
3. **Evaluate the rule catalog** on the decoded capture. Each rule produces at most one aggregate finding with evidence.
4. **Report** the capture summary, top talkers, top destination ports, DNS queries and findings sorted by severity.

## Requirements

Python 3.10 or newer. No third-party packages.

## Usage

Run from the repository root:

```
python -m pcapscope analyze FILE.pcap [--format text|json] [--min-severity medium] [-o FILE]
python -m pcapscope rules
python -m pcapscope --version
```

`--min-severity` (critical, high, medium or low, default `medium`) is the lowest severity that is shown and that makes the exit code `1`.

### Example: clean HTTPS capture

```
$ python -m pcapscope analyze examples/clean-web.pcap
pcapscope 1.0.0: analyzed examples/clean-web.pcap: 11 packets, 614 bytes, 1.000 s, 0 findings (critical 0, high 0, medium 0, low 0; min severity medium)

Protocol mix: TCP 7, UDP 2, ICMP 2, other 0
Top talkers:
  10.0.0.10 -> 93.184.216.34  5 packets, 280 bytes
  10.0.0.1 -> 10.0.0.10  2 packets, 113 bytes
  10.0.0.10 -> 10.0.0.1  2 packets, 113 bytes
  93.184.216.34 -> 10.0.0.10  2 packets, 108 bytes
Top destination ports:
  443  (5 packets)
  53  (1 packet)
  51000  (1 packet)
  51001  (1 packet)
  53000  (1 packet)
DNS queries (1):
  example.com

No findings.
```

This run exits with code `0`.

### Example: port scan

```
$ python -m pcapscope analyze examples/port-scan.pcap
pcapscope 1.0.0: analyzed examples/port-scan.pcap: 40 packets, 2,160 bytes, 3.900 s, 1 finding (critical 0, high 1, medium 0, low 0; min severity medium)

Protocol mix: TCP 40, UDP 0, ICMP 0, other 0
Top talkers:
  10.0.0.66 -> 10.0.0.5  40 packets, 2,160 bytes
Top destination ports:
  8000  (1 packet)
  8001  (1 packet)
  8002  (1 packet)
  8003  (1 packet)
  8004  (1 packet)
DNS queries: (none)

[HIGH] PCS-005 Port scan heuristic - examples/port-scan.pcap
  Source 10.0.0.66 contacted 40 distinct destination ports (threshold 15); pattern matches a port scan.
  Evidence: source=10.0.0.66; distinct_ports=40; sample_ports=[8000, 8001, 8002, 8003, 8004, 8005, 8006, 8007, 8008, 8009]
  Fix: Confirm the scan was authorized. Block or rate-limit the scanning host and review its other traffic.
```

This run exits with code `1`. With `--min-severity critical` the same capture reports `0 findings` and exits `0`.

### Example: DNS tunneling pattern

```
$ python -m pcapscope analyze examples/dns-tunnel.pcap
pcapscope 1.0.0: analyzed examples/dns-tunnel.pcap: 12 packets, 1,380 bytes, 1.100 s, 1 finding (critical 0, high 1, medium 0, low 0; min severity medium)

Protocol mix: TCP 0, UDP 12, ICMP 0, other 0
Top talkers:
  10.0.0.77 -> 10.0.0.1  12 packets, 1,380 bytes
Top destination ports:
  53  (12 packets)
DNS queries (12):
  00aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.t00.tunnel.example.net
  01aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.t01.tunnel.example.net
  ...
  ... and 2 more

[HIGH] PCS-007 Long DNS query names (tunneling heuristic) - examples/dns-tunnel.pcap
  Observed 12 DNS queries with names longer than 50 characters (longest 55); long labels can hide data in DNS tunnels.
```

### JSON output

```
$ python -m pcapscope analyze examples/port-scan.pcap --format json
{
  "tool": "pcapscope",
  "version": "1.0.0",
  "file": "examples/port-scan.pcap",
  "min_severity": "medium",
  "capture": {
    "packets": 40,
    "bytes": 2160,
    "duration_seconds": 3.9,
    "protocol_mix": {
      "TCP": 40,
      "UDP": 0,
      "ICMP": 0,
      "OTHER": 0
    },
    "top_talkers": [
      {"src": "10.0.0.66", "dst": "10.0.0.5", "packets": 40, "bytes": 2160}
    ],
    "top_destination_ports": [
      {"port": 8000, "packets": 1},
      ...
    ],
    "dns_query_count": 0,
    "dns_queries": []
  },
  "summary": {"total": 1, "critical": 0, "high": 1, "medium": 0, "low": 0},
  "findings": [...]
}
```

(Text shortened with `...` here; the command prints complete JSON.) Use `-o report.json` to write the report to a file. The JSON capture block keeps up to 5 top talkers, 5 top destination ports and 20 DNS queries, and always reports the total `dns_query_count`.

### Bundled examples

The three captures are generated by `examples/generate_examples.py` from scratch (no real traffic):

| File | What it contains | Packets | Findings (default threshold) |
| --- | --- | --- | --- |
| `examples/clean-web.pcap` | DNS lookup, two HTTPS flows, one ICMP echo pair | 11 | 0 |
| `examples/port-scan.pcap` | one host sends SYN to 40 ports (8000-8039) | 40 | 1 high (`PCS-005`) |
| `examples/dns-tunnel.pcap` | 12 DNS queries with 55-character names | 12 | 1 high (`PCS-007`) |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Capture analyzed, no finding at or above `--min-severity` |
| `1` | Capture analyzed and at least one finding is at or above `--min-severity` |
| `2` | Usage, I/O or parse error (missing path, directory, not a classic pcap, unsupported link type, truncated file) |

## Rules

| ID | Severity | Detects |
| --- | --- | --- |
| PCS-001 | critical | Telnet traffic (TCP port 23) |
| PCS-002 | high | FTP traffic (TCP ports 20 and 21) |
| PCS-003 | high | Unencrypted HTTP traffic (TCP port 80) |
| PCS-004 | medium | Cleartext mail traffic (TCP ports 25, 110 and 143) |
| PCS-005 | high | Port scan heuristic: one source contacts 15 or more distinct TCP/UDP destination ports |
| PCS-006 | medium | ICMP host sweep: one source sends echo requests (type 8) to 10 or more distinct hosts |
| PCS-007 | high | Long DNS query names (tunneling heuristic): names longer than 50 characters |
| PCS-008 | medium | Host contacting 20 or more distinct destinations |
| PCS-009 | medium | Large outbound transfer: 1,000,000 or more wire bytes from one source to one destination |
| PCS-010 | low | High packet volume from one source: 500 or more packets |
| PCS-011 | medium | DNS query flood: one source sends 50 or more DNS queries |
| PCS-012 | medium | TCP SYN storm: 50 or more bare SYN packets (SYN set, ACK clear) to one destination port |
| PCS-013 | medium | ICMP redirect observed (type 5) |

Every finding carries the rule ID, severity, file, plain detail, evidence (counts, sources, samples) and a concrete fix. Each rule fires at most once per capture and reports the worst source, pair or flow.

## Project layout

```
pcapscope/
  __init__.py    version
  __main__.py    python -m pcapscope entry point
  models.py      Rule, Packet, Capture, Finding, ScanResult, PcapError
  pcap.py        pcap header/packet parsing, Ethernet/IPv4/TCP/UDP/ICMP/DNS decoding
  rules.py       rule catalog and capture evaluation
  engine.py      file loading and severity filtering
  formats.py     text and JSON renderers
  cli.py         argparse CLI and exit codes
tests/           unittest suite (180 tests)
examples/        three synthetic captures and their generator script
```

## Tests

```
python -m unittest discover -s tests -v
```

The suite has 180 tests and covers all four pcap magics, endianness and timestamp variants, VLAN and QinQ tags, IPv4 options and fragments, TCP/UDP/ICMP decoding, DNS name parsing edge cases, every rule positive and negative at its threshold, finding order, both output formats, and CLI exit codes and error paths. CI runs the same tests and demo commands on Python 3.10, 3.11 and 3.12.

## Limitations

- Classic pcap only (microsecond or nanosecond). pcapng is not supported; convert it first (`editcap -F pcap in.pcapng out.pcap`).
- Ethernet link type (1) only. Linux cooked captures, raw IP and 802.11 radiotap are rejected with a clear error.
- IPv4 only. IPv6, ARP and other non-IPv4 frames are counted as `OTHER` and are not decoded.
- DNS parsing reads the first question of UDP destination-port-53 queries only. DNS over TCP, mDNS and responses are not parsed as queries.
- No TCP stream reassembly and no payload inspection: cleartext rules match ports, not content.
- `wire_len` comes from the original length field in each packet record (it can exceed the captured bytes when snaplen truncation was used).
- Detection is heuristic. A port scan, sweep, long DNS name or large transfer can be legitimate activity; confirm each finding before you act on it.

## License

MIT. See [LICENSE](LICENSE).
