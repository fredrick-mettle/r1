from __future__ import annotations

from ioslab.analyze import syslog


def test_parses_iso_line():
    record = syslog.parse_line(
        "2026-11-30 08:15:02.123456+0000 iPhone sandboxd[118] <Error>: deny(1) file-read-data /private/etc"
    )

    assert record["ts"].startswith("2026-11-30 08:15:02")
    assert record["process"] == "sandboxd"
    assert record["pid"] == 118
    assert record["level"] == "Error"
    assert record["message"].startswith("deny(1)")


def test_parses_bsd_line():
    record = syslog.parse_line("Nov 30 08:15:02 iPhone amfid[74]: failing to verify cdhash")

    assert record["process"] == "amfid"
    assert record["pid"] == 74
    assert "cdhash" in record["message"]


def test_parses_subsystem_prefix():
    record = syslog.parse_line(
        "2026-11-30 08:15:02.5+0000 iPhone launchd[1]: [com.apple.xpc:launch] service lookup failed"
    )

    assert record["subsystem"] == "com.apple.xpc"
    assert record["category"] == "launch"


def test_unparseable_line_is_kept_whole():
    record = syslog.parse_line("a line that matches nothing")

    assert record["message"] == "a line that matches nothing"
    assert record["process"] == ""


def test_filters():
    record = syslog.parse_line("2026-11-30 08:15:02+0000 iPhone amfid[74]: code signature invalid")

    assert syslog.matches(record, processes=["amfi"])
    assert not syslog.matches(record, processes=["sandbox"])
    assert syslog.matches(record, grep="signature")
    assert syslog.matches(record, grep="SIGNATURE")
    assert not syslog.matches(record, grep="keychain")


def test_analyze_counts_and_hits():
    lines = [
        "2026-11-30 08:15:02+0000 iPhone amfid[74]: code signature invalid for pid 900",
        "2026-11-30 08:15:02+0000 iPhone sandboxd[118]: deny(1) file-read-data /private/etc/hosts",
        "2026-11-30 08:15:03+0000 iPhone amfid[74]: code signature invalid for pid 901",
        "2026-11-30 08:15:03+0000 iPhone kernel[0]: EXC_BAD_ACCESS in WebContent",
        "2026-11-30 08:15:04+0000 iPhone SpringBoard[55]: nothing interesting happened",
    ]

    payload = syslog.analyze(lines)

    assert payload["lines"] == 5
    assert payload["by_process"][0]["process"] in {"amfid", "sandboxd", "kernel", "SpringBoard"}
    names = {hit["name"]: hit["count"] for hit in payload["keyword_hits"]}
    assert names["code signing / trust cache"] == 2
    assert names["sandbox denial"] == 1
    assert names["memory fault / corruption"] >= 1
    assert payload["errors"] >= 1


def test_analyze_accepts_dicts_and_reports_timeline():
    records = [
        {"ts": "2026-11-30 08:15:02+0000", "process": "a", "message": "first"},
        {"ts": "2026-11-30 08:15:22+0000", "process": "b", "message": "second"},
    ]

    payload = syslog.analyze(records, bucket_seconds=10)

    assert payload["lines"] == 2
    assert len(payload["timeline"]) == 2
    assert payload["first_ts"].startswith("2026-11-30")
    assert payload["last_ts"].startswith("2026-11-30")
