from __future__ import annotations

import pytest

from ioslab.analyze import pcap
from ioslab.artifacts import new_run
from ioslab.cli import build_parser, main
from tests.builders import crash_body, dns_frame, ips_bytes, make_backup


def test_parser_has_expected_commands():
    parser = build_parser()
    actions = [action for action in parser._actions if action.dest == "command"]
    commands = set(actions[0].choices)

    assert {
        "doctor",
        "inventory",
        "logs",
        "crashes",
        "sysdiagnose",
        "netcapture",
        "backup",
        "profiles",
        "analyze",
        "report",
        "runs",
        "findings",
    } <= commands


def test_doctor_runs_offline(capsys):
    code = main(["doctor"])

    captured = capsys.readouterr()
    assert code in (0, 1)
    assert "usbmuxd" in captured.out


def test_runs_on_empty_dir(tmp_path, capsys):
    code = main(["--runs-dir", str(tmp_path / "runs"), "runs"])

    assert code == 0
    assert "no runs" in capsys.readouterr().out


def test_analyze_crash_file(tmp_path, capsys):
    path = tmp_path / "WebContent.ips"
    path.write_bytes(ips_bytes(crash_body()))

    code = main(["analyze", str(path)])

    out = capsys.readouterr().out
    assert code == 0
    assert "1 reports" in out
    assert "P1" in out


def test_analyze_pcap_file(tmp_path, capsys):
    path = tmp_path / "capture.pcapng"
    pcap.write_pcapng(path, [(1.0, 1, dns_frame())])

    code = main(["analyze", str(path)])

    out = capsys.readouterr().out
    assert code == 0
    assert "1 packets" in out


def test_analyze_backup_directory(tmp_path, capsys):
    root = make_backup(tmp_path / "backup")

    code = main(["analyze", str(root)])

    out = capsys.readouterr().out
    assert code == 0
    assert "SMS / iMessage" in out


def test_analyze_unknown_file(tmp_path, capsys):
    path = tmp_path / "mystery.bin"
    path.write_bytes(b"\x00\x01\x02\x03\x04\x05\x06\x07")

    code = main(["analyze", str(path)])

    assert code == 2
    assert "cannot tell" in capsys.readouterr().err


def test_analyze_missing_file(tmp_path, capsys):
    code = main(["analyze", str(tmp_path / "nope.ips")])

    assert code == 2
    assert "no such file" in capsys.readouterr().err


def test_findings_init_and_report(tmp_path, capsys):
    base = tmp_path / "runs"
    run = new_run(base, "cli-test")
    run.set_device({"device_tag": "dev-abc", "product_type": "iPhone17,1", "ios_version": "18.7.2"})
    run.write_json("analysis/syslog.json", {"lines": 1, "errors": 0, "keyword_hits": []})

    assert main(["--runs-dir", str(base), "findings", "--init"]) == 0
    assert (run.root / "findings.json").exists()

    # second init refuses to clobber
    assert main(["--runs-dir", str(base), "findings", "--init"]) == 1

    capsys.readouterr()
    assert main(["--runs-dir", str(base), "report"]) == 0
    assert (run.root / "report.md").exists()
    text = (run.root / "report.md").read_text(encoding="utf-8")
    assert "F1 - short, specific title" in text


def test_report_without_runs_exits(tmp_path):
    with pytest.raises(SystemExit):
        main(["--runs-dir", str(tmp_path / "empty"), "report"])


def test_version_flag_exits():
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])

    assert excinfo.value.code == 0


def test_demo_builds_a_full_run(tmp_path, capsys):
    base = tmp_path / "runs"

    code = main(["--runs-dir", str(base), "demo"])

    out = capsys.readouterr().out
    assert code == 0
    assert "demo run" in out
    reports = list(base.glob("*/report.md"))
    assert len(reports) == 1
    text = reports[0].read_text(encoding="utf-8")
    for heading in ("## Triage", "## Crashes", "## Network", "## Backup", "## Findings"):
        assert heading in text
    assert (reports[0].parent / "backup" / "Manifest.db").exists()
