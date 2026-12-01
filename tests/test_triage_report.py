from __future__ import annotations

from ioslab import report
from ioslab.analyze import backup as backup_analysis
from ioslab.analyze import crashlog, triage
from ioslab.analyze import syslog as syslog_analysis
from ioslab.artifacts import new_run
from tests.builders import crash_body, ips_bytes, make_backup


def _build_run(tmp_path):
    run = new_run(tmp_path / "runs", "test")
    run.set_device(
        {
            "device_tag": "dev-0123456789",
            "product_type": "iPhone17,1",
            "ios_version": "18.7.2",
            "build": "22H124",
            "transport": "usbmux",
        }
    )

    crash_file = tmp_path / "WebContent.ips"
    crash_file.write_bytes(ips_bytes(crash_body()))
    run.write_json("analysis/crashes.json", crashlog.analyze_paths([crash_file]))
    run.record("crashes", "crashes/WebContent.ips", reports=1)

    run.write_json(
        "analysis/syslog.json",
        syslog_analysis.analyze(
            [
                "2026-11-30 08:15:02+0000 iPhone amfid[74]: code signature invalid for pid 900",
                "2026-11-30 08:15:02+0000 iPhone sandboxd[118]: deny(1) file-read-data /private/etc",
            ]
        ),
    )
    run.record("syslog", "logs/syslog.jsonl", lines=2)

    backup_payload = backup_analysis.audit(make_backup(tmp_path / "backup", encrypted=True, keychain=True))
    run.write_json("analysis/backup.json", backup_payload)

    run.write_json(
        "analysis/profiles.json",
        {
            "count": 1,
            "severity": "critical",
            "has_mdm": True,
            "profiles": [
                {
                    "identifier": "com.example.mdm",
                    "name": "Fleet MDM",
                    "organization": "Example Org",
                    "types": ["com.apple.mdm"],
                    "severity": "critical",
                    "reasons": ["com.apple.mdm: MDM enrolment"],
                }
            ],
        },
    )
    return run


def test_triage_ranks_across_artifacts(tmp_path):
    run = _build_run(tmp_path)

    candidates = triage.build(run)

    assert candidates
    kinds = {candidate["kind"] for candidate in candidates}
    assert {"crash", "log", "backup", "profile"} <= kinds
    scores = [candidate["score"] for candidate in candidates]
    assert scores == sorted(scores, reverse=True)
    assert candidates[0]["priority"] == "P1"
    assert "profile" in {candidate["kind"] for candidate in candidates[:3]}
    assert triage.counts_by_kind(candidates)["crash"] >= 1


def test_report_contains_sections(tmp_path):
    run = _build_run(tmp_path)

    text = report.build(run)

    for heading in (
        "# iOS research run",
        "## Device",
        "## Artifacts",
        "## Triage",
        "## Findings",
        "## Crashes",
        "## Backup",
        "## Configuration profiles",
        "## Suggested next steps",
    ):
        assert heading in text
    assert "iPhone17,1" in text
    assert "dev-0123456789" in text
    assert "Fleet MDM" in text


def test_report_renders_recorded_findings(tmp_path):
    run = _build_run(tmp_path)
    run.write_json(
        "findings.json",
        [
            {
                "id": "F1",
                "title": "Profile CA reachable from Safari",
                "severity": "low",
                "status": "open",
                "surface": "TLS trust store",
                "summary": "A root CA installed by profile com.example.ca is trusted by Safari.",
                "repro": ["Install profile", "Open a TLS site signed by the CA"],
                "evidence": ["analysis/profiles.json"],
            }
        ],
    )

    text = report.build(run)

    assert "### F1 - Profile CA reachable from Safari (low, open)" in text
    assert "**Surface.** TLS trust store" in text
    assert "- Install profile" in text


def test_report_writes_file(tmp_path):
    run = _build_run(tmp_path)

    target = report.write(run)

    assert target.exists()
    assert target.read_text(encoding="utf-8").startswith("# iOS research run")


def test_triage_is_empty_without_analysis(tmp_path):
    run = new_run(tmp_path / "runs", "empty")

    assert triage.build(run) == []
    assert report.build(run).count("## Triage") == 1
