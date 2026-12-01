from __future__ import annotations

import plistlib

import pytest

from ioslab.analyze import crashlog
from tests.builders import crash_body, ips_bytes


def test_parses_modern_ips():
    report = crashlog.parse_blob("a.ips", ips_bytes(crash_body()))

    assert report.kind == "crash"
    assert report.process == "WebContent"
    assert report.pid == 4242
    assert report.exception_type == "EXC_BAD_ACCESS"
    assert report.signal == "11"
    assert report.os_version.startswith("iPhone OS 18.7.2")
    assert report.frames[0].image == "WebKit"
    assert report.frames[0].is_system is True
    assert "SIGNAL" in report.termination


def test_scores_system_memory_corruption_high():
    report = crashlog.parse_blob("a.ips", ips_bytes(crash_body()))
    assessment = report.assess()

    assert assessment.score >= 7
    assert assessment.priority == "P1"
    assert any("memory access" in reason for reason in assessment.reasons)
    assert any("parser framework" in reason for reason in assessment.reasons)


def test_deprioritises_deliberate_abort():
    body = crash_body(
        proc="MyApp",
        exc_type="EXC_CRASH",
        codes="0x0000000000000000",
        symbols=("__pthread_kill", "abort", "main"),
        image="libsystem_pthread.dylib",
        image_path="/usr/lib/system/libsystem_pthread.dylib",
    )
    report = crashlog.parse_blob("a.ips", ips_bytes(body))
    assessment = report.assess()

    assert assessment.score <= 2
    assert assessment.priority == "P4"
    assert any("assertion" in reason or "abort" in reason for reason in assessment.reasons)


def test_flags_third_party_faulting_frame():
    body = crash_body(
        proc="MyApp",
        symbols=("-[ViewController crash]", "main"),
        image="MyApp",
        image_path="/private/var/containers/Bundle/Application/ABC/MyApp.app/MyApp",
    )
    report = crashlog.parse_blob("a.ips", ips_bytes(body))

    assert report.frames[0].is_system is False
    assert report.system_frames == 0


def test_kernel_panic_is_scored_as_privileged():
    body = {
        "bug_type": "210",
        "panicString": "panic(cpu 0 caller 0xfffffff012345678): Kernel data abort",
        "product": "iPhone17,1",
        "os_version": "iPhone OS 18.7.2 (22H124)",
        "timestamp": "2026-11-30 08:15:02.00 +0000",
    }
    report = crashlog.parse_blob("panic.ips", ips_bytes(body))

    assert report.kind == "panic"
    assert report.process == "kernel"
    assert report.assess().score >= 5
    assert "Kernel data abort" in report.panic


def test_clusters_identical_reports(tmp_path):
    paths = []
    for index in range(3):
        path = tmp_path / f"WebContent-2026-11-30-{index}.ips"
        path.write_bytes(ips_bytes(crash_body()))
        paths.append(path)

    payload = crashlog.analyze_paths(paths)

    assert payload["summary"]["reports"] == 3
    assert payload["summary"]["clusters"] == 1
    assert payload["clusters"][0]["count"] == 3
    assert payload["clusters"][0]["priority"] == "P1"


def test_analyze_paths_reports_unparseable(tmp_path):
    good = tmp_path / "good.ips"
    good.write_bytes(ips_bytes(crash_body()))
    bad = tmp_path / "bad.ips"
    bad.write_text("this is not a crash report")

    payload = crashlog.analyze_paths([good, bad])

    assert payload["summary"]["reports"] == 1
    assert payload["summary"]["parse_errors"] == 1
    assert payload["errors"][0]["source"].endswith("bad.ips")


def test_legacy_plist_frames():
    legacy = {
        "Process": "LegacyApp",
        "PID": 99,
        "Exception Type": "EXC_BAD_ACCESS (SIGSEGV)",
        "Exception Codes": "KERN_INVALID_ADDRESS at 0x0000000000000008",
        "Faulting Thread": 0,
        "Threads": [
            {
                "Frames": [
                    "0   libsystem_kernel.dylib        0x00000001a2b3c4d0 __pthread_kill + 8",
                    "1   LegacyApp                     0x0000000104a5b6c0 main + 32",
                ]
            }
        ],
        "Binary Images": ["0x104a50000 - 0x104a6ffff LegacyApp arm64e"],
    }
    report = crashlog.parse_blob("legacy.crash", plistlib.dumps(legacy))

    assert report.process == "LegacyApp"
    assert report.frames[0].image == "libsystem_kernel.dylib"
    assert report.frames[0].symbol == "__pthread_kill + 8"
    assert report.frames[0].offset == 0x1A2B3C4D0


def test_rejects_garbage():
    with pytest.raises(crashlog.CrashParseError):
        crashlog.parse_blob("x.ips", b"not a crash log at all")


def test_text_panic_log_is_parsed():
    text = b"""panic(cpu 2 caller 0xfffffff01a2b3c4d): Kernel data abort. at pc 0xfffffff01a2b3c4d
Debugger message: panic
OS version: 22H124
Kernel version: Darwin Kernel Version 24.0.0
Panicked task 0xffffffe0a1b2c3d4: 412 pages, 3 threads: pid 412: WebContent
"""

    report = crashlog.parse_blob("panic-full-2026-11-30.panic", text)

    assert report.kind == "panic"
    assert report.exception_type == "PANIC"
    assert report.assess().score >= 5
    assert "Kernel data abort" in report.panic
