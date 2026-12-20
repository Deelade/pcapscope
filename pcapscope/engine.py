"""Capture loading and scanning."""

from __future__ import annotations

from pathlib import Path

from .models import PcapError, SEVERITY_RANK, ScanResult
from .pcap import parse_pcap
from .rules import evaluate_capture


def load_capture(path: str | Path):
    """Read and decode one pcap file, raising PcapError on any problem."""
    root = Path(path)
    if not root.exists():
        raise PcapError(f"{root.as_posix()}: no such file or directory")
    if root.is_dir():
        raise PcapError(f"{root.as_posix()}: is a directory, not a pcap file")
    try:
        data = root.read_bytes()
    except OSError as exc:
        raise PcapError(f"{root.as_posix()}: cannot read file: {exc.strerror or exc}") from exc
    return parse_pcap(data, label=root.as_posix())


def scan_path(path: str | Path, min_severity: str = "medium") -> ScanResult:
    """Analyze one pcap file and keep findings at or above ``min_severity``."""
    root = Path(path)
    capture = load_capture(root)
    findings = evaluate_capture(capture, root.as_posix())
    threshold = SEVERITY_RANK[min_severity]
    kept = tuple(f for f in findings if SEVERITY_RANK[f.severity] >= threshold)
    return ScanResult(
        file=root.as_posix(),
        capture=capture,
        min_severity=min_severity,
        findings=kept,
    )
