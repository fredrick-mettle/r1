"""Offline parsers.

Every module here is pure standard library and takes a file path, so an
artifact directory can be analysed on a machine that has never seen the phone.
"""

from __future__ import annotations

from pathlib import Path

from . import backup, crashlog, pcap, profile, syslog, triage

__all__ = ["backup", "crashlog", "pcap", "profile", "syslog", "triage", "detect"]


def detect(path: Path) -> str:
    """Guess the artifact type from name, then magic bytes."""
    path = Path(path)
    name = path.name.lower()
    if path.is_dir():
        if (path / "Manifest.db").exists():
            return "backup"
        if (path / "backup").is_dir() and any(path.rglob("Manifest.db")):
            return "backup"
        return "unknown"
    if name.endswith((".ips", ".panic", ".crash")):
        return "crash"
    if name.endswith(".mobileconfig") or name.endswith(".profile"):
        return "profile"
    if name.endswith((".pcap", ".pcapng", ".cap")):
        return "pcap"
    if name == "manifest.db":
        return "backup"
    if name.endswith(".jsonl"):
        return "syslog"

    try:
        head = path.open("rb").read(8)
    except OSError:
        return "unknown"
    if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        return "pcap"
    if head == b"\x0a\x0d\x0d\x0a":
        return "pcap"
    if head[:6] == b"SQLite":
        return "backup"
    if head[:1] in (b"{", b"b") or head[:6] == b"bplist":
        return "crash"
    return "unknown"
