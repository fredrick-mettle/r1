"""Synthetic artifacts and a complete demo run.

Two jobs:

* it generates wire-format-correct fixtures (Ethernet/IP/UDP/TCP, DNS, TLS
  ClientHello, ``.ips`` crash reports, ``Manifest.db`` backups, ``.mobileconfig``
  profiles) so the analysers can be exercised without a phone;
* ``ioslab demo`` assembles those into a normal run directory with real analysis
  output, so the report can be inspected before any hardware is involved.
"""

from __future__ import annotations

import json
import plistlib
import sqlite3
import struct
from pathlib import Path

from . import report
from .analyze import backup as backup_analysis
from .analyze import crashlog
from .analyze import pcap as pcap_analysis
from .analyze import profile as profile_analysis
from .analyze import syslog as syslog_analysis
from .artifacts import Run, new_run


# ----------------------------------------------------------------------
# wire formats
# ----------------------------------------------------------------------
def ipv4(src: str, dst: str, protocol: int, payload: bytes) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(payload),
        0x1234,
        0,
        64,
        protocol,
        0,
        bytes(int(part) for part in src.split(".")),
        bytes(int(part) for part in dst.split(".")),
    )
    return header + payload


def udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def tcp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x18, 8192, 0, 0) + payload


def dns_query(name: str, *, qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    question = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    question += b"\x00" + struct.pack("!HH", qtype, 1)
    return header + question


def tls_client_hello(sni: str) -> bytes:
    name = sni.encode()
    server_name = struct.pack("!H", len(name) + 3) + b"\x00" + struct.pack("!H", len(name)) + name
    extension = struct.pack("!HH", 0x0000, len(server_name)) + server_name
    extensions = struct.pack("!H", len(extension)) + extension
    cipher_suites = struct.pack("!H", 2) + b"\x13\x01"
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + cipher_suites + b"\x01\x00" + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


def ethernet(payload: bytes, *, ethertype: int = 0x0800) -> bytes:
    return b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", ethertype) + payload


def dns_frame(src: str = "192.168.1.20", dst: str = "192.168.1.1", name: str = "example.com") -> bytes:
    return ethernet(ipv4(src, dst, 17, udp(53211, 53, dns_query(name))))


def tls_frame(src: str = "192.168.1.20", dst: str = "93.184.216.34", sni: str = "example.com") -> bytes:
    return ethernet(ipv4(src, dst, 6, tcp(50123, 443, tls_client_hello(sni))))


def pcap_bytes(frames: list[bytes], *, linktype: int = 1, ts_base: float = 1_700_000_000.0) -> bytes:
    """Classic little-endian microsecond pcap."""
    out = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for index, frame in enumerate(frames):
        stamp = ts_base + index
        seconds = int(stamp)
        micros = int(round((stamp - seconds) * 1_000_000))
        out += struct.pack("<IIII", seconds, micros, len(frame), len(frame)) + frame
    return out


# ----------------------------------------------------------------------
# crash reports
# ----------------------------------------------------------------------
def crash_body(
    *,
    proc: str = "WebContent",
    pid: int = 4242,
    exc_type: str = "EXC_BAD_ACCESS",
    codes: str = "KERN_INVALID_ADDRESS at 0x0000000000000010",
    signal: int = 11,
    symbols: tuple[str, ...] = (
        "WebKit::WebPageProxy::didReceiveEvent",
        "WebCore::EventHandler::dispatchEvent",
        "libsystem_kernel.dylib`mach_msg2_trap",
    ),
    image: str = "WebKit",
    image_path: str = "/System/Library/Frameworks/WebKit.framework/WebKit",
    termination: dict | None = None,
) -> dict:
    images = [
        {"name": image, "path": image_path, "base": 0x1A0000000, "arch": "arm64e"},
        {"name": "libsystem_kernel.dylib", "path": "/usr/lib/system/libsystem_kernel.dylib"},
    ]
    frames = [
        {
            "imageIndex": 1 if "libsystem" in symbol else 0,
            "imageOffset": 0x100 + index,
            "symbol": symbol,
        }
        for index, symbol in enumerate(symbols)
    ]
    return {
        "bug_type": "309",
        "procName": proc,
        "pid": pid,
        "exception": {"type": exc_type, "codes": codes, "signal": signal},
        "termination": termination or {"namespace": "SIGNAL", "code": 11, "indicator": "Segmentation fault: 11"},
        "faultingThread": 0,
        "threads": [{"triggered": True, "id": 0, "name": "com.apple.main-thread", "frames": frames}],
        "usedImages": images,
        "os_version": "iPhone OS 18.7.2 (22H124)",
        "product": "iPhone17,1",
        "incident": "5F3A9C1E-1111-2222-3333-444455556666",
        "timestamp": "2026-11-30 08:15:02.00 +0000",
    }


def ips_bytes(body: dict, header: dict | None = None) -> bytes:
    header = header or {
        "bug_type": body.get("bug_type", "309"),
        "timestamp": body.get("timestamp", "2026-11-30 08:15:02.00 +0000"),
        "os_version": body.get("os_version", "iPhone OS 18.7.2 (22H124)"),
        "incident_id": body.get("incident", ""),
    }
    return (json.dumps(header) + "\n" + json.dumps(body)).encode()


# ----------------------------------------------------------------------
# backups
# ----------------------------------------------------------------------
DEFAULT_BACKUP_ROWS = [
    ("11" * 20, "HomeDomain", "Library/SMS/sms.db", 1, b"S" * 64),
    ("22" * 20, "HomeDomain", "Library/SMS/Attachments/aa/bb/file.jpg", 1, None),
    ("33" * 20, "HomeDomain", "Library/Safari/History.db", 1, b"H" * 32),
    ("44" * 20, "CameraRollDomain", "Media/DCIM/100APPLE/IMG_0001.JPG", 1, b"J" * 128),
    ("55" * 20, "HomeDomain", "Library/Preferences/com.apple.mobilephone.plist", 1, b"P" * 8),
    ("66" * 20, "AppDomain-com.example.app", "Documents/state.json", 1, None),
    ("77" * 20, "MediaDomain", "Media/Recordings/rec.m4a", 1, b"R" * 16),
]


def make_backup(
    root: Path,
    *,
    rows: list[tuple] | None = None,
    encrypted: bool = False,
    ios_version: str = "18.7.2",
    product_type: str = "iPhone17,1",
    keychain: bool = False,
) -> Path:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(root / "Manifest.db")
    connection.execute(
        "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)"
    )
    connection.executemany("INSERT INTO Files VALUES (?,?,?,?,?)", rows or DEFAULT_BACKUP_ROWS)
    connection.commit()
    connection.close()

    with (root / "Info.plist").open("wb") as handle:
        plistlib.dump(
            {
                "Device Name": "research iPhone",
                "Product Type": product_type,
                "Product Version": ios_version,
                "Serial Number": "F2LXXXXXXXXX",
                "Last Backup Date": "2026-11-30T09:00:00Z",
            },
            handle,
        )
    with (root / "Manifest.plist").open("wb") as handle:
        plistlib.dump({"IsEncrypted": encrypted, "Version": "10.0"}, handle)
    if keychain:
        (root / "Keychains").mkdir(exist_ok=True)
        (root / "Keychains" / "KeychainBackup.plist").write_bytes(b"encrypted-blob")
    return root


# ----------------------------------------------------------------------
# configuration profiles
# ----------------------------------------------------------------------
def mobileconfig(*, with_root_ca: bool = True, with_mdm: bool = False, removal_disallowed: bool = False) -> bytes:
    payloads: list[dict] = []
    if with_root_ca:
        payloads.append(
            {
                "PayloadType": "com.apple.security.root",
                "PayloadIdentifier": "com.example.ca",
                "PayloadUUID": "11111111-1111-1111-1111-111111111111",
                "PayloadDisplayName": "Corporate root CA",
                "PayloadContent": b"DER-CERT-PLACEHOLDER",
            }
        )
    if with_mdm:
        payloads.append(
            {
                "PayloadType": "com.apple.mdm",
                "PayloadIdentifier": "com.example.mdm",
                "PayloadUUID": "22222222-2222-2222-2222-222222222222",
                "PayloadDisplayName": "MDM",
                "ServerURL": "https://mdm.example.com/checkin",
                "CheckInURL": "https://mdm.example.com/checkin",
                "Topic": "com.apple.mgmt.External.abc",
            }
        )
    return plistlib.dumps(
        {
            "PayloadType": "Configuration",
            "PayloadIdentifier": "com.example.profile",
            "PayloadUUID": "33333333-3333-3333-3333-333333333333",
            "PayloadDisplayName": "Example profile",
            "PayloadOrganization": "Example Org",
            "PayloadRemovalDisallowed": removal_disallowed,
            "PayloadVersion": 1,
            "PayloadContent": payloads,
        }
    )


# ----------------------------------------------------------------------
# demo run
# ----------------------------------------------------------------------
DEMO_LOGS = [
    "2026-11-30 08:14:58.001+0000 iPhone amfid[74]: code signature invalid for pid 900 (cdhash 3fa9)",
    "2026-11-30 08:14:58.240+0000 iPhone sandboxd[118]: deny(1) file-read-data /private/etc/hosts",
    "2026-11-30 08:14:59.010+0000 iPhone WebContent[4242]: [com.apple.WebKit:Process] GPU process ready",
    "2026-11-30 08:15:01.500+0000 iPhone securityd[96]: keychain item access denied for task 4242",
    "2026-11-30 08:15:02.000+0000 iPhone kernel[0]: EXC_BAD_ACCESS (SIGSEGV) in WebContent",
    "2026-11-30 08:15:02.100+0000 iPhone ReportCrash[4310]: saved crash report for WebContent",
    "2026-11-30 08:15:03.000+0000 iPhone mDNSResponder[102]: query example.com",
]


def build_demo_run(base: Path) -> Run:
    """Create a run directory that looks like a short real session."""
    run = new_run(base, "demo")
    run.set_device(
        {
            "device_tag": "dev-0123456789",
            "name": "research iPhone",
            "product_type": "iPhone17,1",
            "hardware_model": "D93AP",
            "ios_version": "18.7.2",
            "build": "22H124",
            "developer_mode": True,
            "transport": "usbmux",
        }
    )

    # crash report
    crash_path = run.path("crashes/WebContent-2026-11-30-081502.ips")
    crash_path.write_bytes(ips_bytes(crash_body()))
    run.record("crashes", str(crash_path.relative_to(run.root)), reports=1)
    run.write_json("analysis/crashes.json", crashlog.analyze_paths([crash_path]))

    # logs
    log_path = run.append_jsonl("logs/syslog.jsonl", [syslog_analysis.parse_line(line) for line in DEMO_LOGS])
    run.record("syslog", str(log_path.relative_to(run.root)), lines=len(DEMO_LOGS))
    run.write_json("analysis/syslog.json", syslog_analysis.analyze(DEMO_LOGS))

    # packets
    frames = [
        (1_700_000_000.0, 1, dns_frame(name="example.com")),
        (1_700_000_000.4, 1, tls_frame(sni="example.com")),
        (1_700_000_001.1, 1, dns_frame(name="telemetry.example.net")),
        (1_700_000_001.6, 1, tls_frame(sni="telemetry.example.net", dst="203.0.113.7")),
    ]
    capture_path = run.path("capture/capture.pcapng")
    pcap_analysis.write_pcapng(capture_path, frames)
    attribution = [
        {"i": 1, "comm": "mDNSResponder", "pid": 102},
        {"i": 2, "comm": "Safari", "pid": 300},
        {"i": 3, "comm": "mDNSResponder", "pid": 102},
        {"i": 4, "comm": "ExampleApp", "pid": 512},
    ]
    run.append_jsonl("capture/packets.jsonl", attribution)
    run.record("pcap", str(capture_path.relative_to(run.root)), packets=len(frames))
    run.write_json("analysis/pcap.json", pcap_analysis.analyze(capture_path, attribution=attribution))

    # backup
    backup_root = make_backup(run.root / "backup", encrypted=True, keychain=True)
    run.record("backup", "backup/Manifest.db", encrypted=True)
    run.write_json("analysis/backup.json", backup_analysis.audit(backup_root))

    # profile
    profile_path = run.path("profiles/example.mobileconfig")
    profile_path.write_bytes(mobileconfig(with_root_ca=True, with_mdm=True))
    audited_profile = profile_analysis.audit(profile_analysis.load(profile_path), name=profile_path.name)
    run.record("profiles", str(profile_path.relative_to(run.root)), count=1)
    run.write_json(
        "analysis/profiles.json",
        {
            "count": 1,
            "severity": audited_profile["severity"],
            "has_mdm": True,
            "profiles": [
                {
                    "identifier": audited_profile["identifier"],
                    "name": audited_profile["display_name"],
                    "organization": audited_profile["organization"],
                    "types": [payload["type"] for payload in audited_profile["payloads"]],
                    "removal_disallowed": audited_profile["removal_disallowed"],
                    "severity": audited_profile["severity"],
                    "reasons": audited_profile["summary"],
                }
            ],
        },
    )

    # one illustrative finding, so the report shows the whole shape
    run.write_json(
        "findings.json",
        [
            {
                "id": "F1",
                "title": "Root CA from example profile is trusted by Safari",
                "severity": "low",
                "status": "open",
                "surface": "TLS trust store / configuration profiles",
                "summary": (
                    "The example profile installs a root CA (com.example.ca). Any certificate "
                    "signed by it is accepted by Safari and by apps using the system trust store."
                ),
                "impact": "Whoever holds the CA key can read and modify TLS traffic from this device.",
                "repro": [
                    "Install profiles/example.mobileconfig",
                    "Confirm the profile is listed with PayloadType com.apple.security.root",
                    "Point a TLS site at a certificate signed by the CA",
                ],
                "evidence": ["analysis/profiles.json"],
                "next": "Decide whether the CA should be trusted; remove it if not.",
            }
        ],
    )

    report.write(run, title="iOS research run: demo")
    return run


def summarize(run: Run) -> str:
    return f"demo run at {run.root}\nreport: {run.root / 'report.md'}"
