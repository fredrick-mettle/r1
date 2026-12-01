"""Render a run directory into a markdown report."""

from __future__ import annotations

import time
from pathlib import Path

from . import __version__
from .analyze import triage
from .artifacts import Run, human_bytes


def _table(headers: list[str], rows: list[list[str]]) -> str:
    if not rows:
        return "_none_\n"
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        cells = [str(cell).replace("|", "\\|").replace("\n", " ") for cell in row]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def _device_section(run: Run) -> str:
    info = run.device()
    if not info:
        return "## Device\n\n_no inventory recorded - run `ioslab inventory`_\n"
    rows = [[key.replace("_", " "), str(value)] for key, value in info.items() if value not in (None, "", [], {})]
    return "## Device\n\n" + _table(["field", "value"], rows)


def _artifact_section(run: Run) -> str:
    rows = []
    for entry in run.artifacts():
        meta = entry.get("meta") or {}
        meta_text = ", ".join(f"{key}={value}" for key, value in meta.items() if value not in (None, [], ""))
        rows.append(
            [
                str(entry.get("kind", "")),
                f"`{entry.get('path', '')}`",
                human_bytes(entry.get("bytes")),
                meta_text,
            ]
        )
    return "## Artifacts\n\n" + _table(["kind", "path", "size", "detail"], rows)


def _triage_section(candidates: list[dict]) -> str:
    if not candidates:
        return "## Triage\n\n_nothing scored above zero - collect more, or look at the raw artifacts_\n"
    rows = [
        [
            candidate["priority"],
            str(candidate["score"]),
            candidate["kind"],
            candidate["title"],
            candidate["detail"],
        ]
        for candidate in candidates[:30]
    ]
    return "## Triage\n\n" + _table(["priority", "score", "kind", "candidate", "why"], rows)


def _crash_section(run: Run) -> str:
    payload = run.read_json("analysis/crashes.json")
    if not payload:
        return ""
    summary = payload.get("summary", {})
    clusters = payload.get("clusters", [])[:15]
    rows = [
        [
            cluster.get("priority", ""),
            str(cluster.get("score", "")),
            str(cluster.get("count", "")),
            cluster.get("process", ""),
            cluster.get("top_frame", ""),
        ]
        for cluster in clusters
    ]
    head = (
        f"## Crashes\n\n"
        f"{summary.get('reports', 0)} parsed, {summary.get('clusters', 0)} distinct signatures, "
        f"{summary.get('p1', 0)} P1 / {summary.get('p2', 0)} P2.\n\n"
    )
    return head + _table(["priority", "score", "count", "process", "top frame"], rows)


def _log_section(run: Run) -> str:
    payload = run.read_json("analysis/syslog.json")
    if not payload:
        return ""
    rows = [
        [
            hit.get("name", ""),
            str(hit.get("count", "")),
            ", ".join(f"{name}({count})" for name, count in (hit.get("top_processes") or [])[:3]),
        ]
        for hit in payload.get("keyword_hits", [])[:15]
    ]
    head = (
        f"## Log highlights\n\n{payload.get('lines', 0)} lines, {payload.get('errors', 0)} error-ish, "
        f"{payload.get('first_ts', '?')} to {payload.get('last_ts', '?')}.\n\n"
    )
    return head + _table(["pattern", "matches", "top processes"], rows)


def _network_section(run: Run) -> str:
    payload = run.read_json("analysis/pcap.json")
    if not payload:
        return ""
    hosts = []
    for entry in payload.get("hosts", [])[:15]:
        names = entry.get("sni") or entry.get("dns") or []
        hosts.append(
            [
                entry.get("host", ""),
                ", ".join(names[:3]) or "-",
                str(entry.get("packets", "")),
                human_bytes(entry.get("bytes")),
                ", ".join(entry.get("processes") or []) or "-",
            ]
        )
    cleartext = [
        [
            entry.get("protocol", ""),
            entry.get("dst", ""),
            str(entry.get("port", "")),
            human_bytes(entry.get("bytes")),
            ", ".join(entry.get("processes") or []) or "-",
        ]
        for entry in payload.get("cleartext", [])[:10]
    ]
    head = (
        f"## Network\n\n{payload.get('packets', 0)} packets, "
        f"{human_bytes(payload.get('bytes'))}, "
        f"{len(payload.get('tls_names') or [])} TLS names seen.\n\n"
    )
    text = head + "**Top destinations**\n\n" + _table(["host", "names", "packets", "bytes", "processes"], hosts)
    if cleartext:
        text += "\n**Cleartext protocols**\n\n" + _table(["protocol", "dst", "port", "bytes", "processes"], cleartext)
    return text


def _backup_section(run: Run) -> str:
    payload = run.read_json("analysis/backup.json")
    if not payload:
        return ""
    device = payload.get("device", {})
    rows = [
        [
            hit.get("label", ""),
            f"{hit.get('domain')}/{hit.get('prefix')}",
            str(hit.get("files", "")),
            str(hit.get("extractable", "")),
            hit.get("why", ""),
        ]
        for hit in payload.get("sensitive", [])[:20]
    ]
    head = (
        f"## Backup\n\n"
        f"{device.get('product_type', '?')} iOS {device.get('ios_version', '?')}, "
        f"{'encrypted' if payload.get('encrypted') else 'unencrypted'}, "
        f"{payload.get('files', 0)} entries in {payload.get('domains', 0)} domains, "
        f"{payload.get('extractable', 0)} with content.\n\n"
    )
    notes = "\n".join(f"- {note}" for note in payload.get("notes", []))
    return (
        head
        + _table(["item", "domain/path", "entries", "extractable", "why"], rows)
        + ("\n" + notes + "\n" if notes else "")
    )


def _profile_section(run: Run) -> str:
    payload = run.read_json("analysis/profiles.json")
    if not payload:
        return ""
    rows = [
        [
            row.get("severity", ""),
            row.get("name", "") or row.get("identifier", ""),
            row.get("organization", ""),
            ", ".join(row.get("types", [])),
        ]
        for row in payload.get("profiles", [])
    ]
    return (
        f"## Configuration profiles\n\n{payload.get('count', 0)} installed"
        f"{', MDM enrolment present' if payload.get('has_mdm') else ''}.\n\n"
        + _table(["severity", "profile", "organisation", "payloads"], rows)
    )


def _findings_section(run: Run) -> str:
    findings = run.read_json("findings.json") or []
    if not isinstance(findings, list) or not findings:
        return (
            "## Findings\n\n"
            "_none recorded._ Write one with `docs/finding-template.md`, then save it as "
            "`findings.json` in this run (a list of objects) and re-run `ioslab report`.\n"
        )
    blocks = []
    for finding in findings:
        title = finding.get("title", "untitled")
        severity = finding.get("severity", "?")
        status = finding.get("status", "open")
        blocks.append(f"### {finding.get('id', 'F?')} - {title} ({severity}, {status})\n")
        for key, label in (
            ("surface", "Surface"),
            ("summary", "Summary"),
            ("impact", "Impact"),
            ("repro", "Reproduction"),
            ("evidence", "Evidence"),
            ("next", "Next step"),
        ):
            value = finding.get(key)
            if not value:
                continue
            if isinstance(value, list):
                value = "\n".join(f"- {item}" for item in value)
            blocks.append(f"**{label}.** {value}\n")
    return "## Findings\n\n" + "\n".join(blocks)


def _next_steps(run: Run, candidates: list[dict]) -> str:
    steps: list[str] = []
    kinds = set(triage.counts_by_kind(candidates))
    if "crash" in kinds:
        steps.append(
            "Pick the highest-scoring crash and reproduce it with a minimised input "
            "(see `docs/research-plan.md`, stage 3)."
        )
    if "log" in kinds:
        steps.append(
            "Re-capture the log with `--process` narrowed to the daemon of interest and "
            "`--grep` set to the pattern that fired."
        )
    if "network" in kinds:
        steps.append("Re-run `netcapture` while driving only the suspect app, to attribute flows.")
    if "backup" in kinds:
        steps.append(
            "Decide, per sensitive item, whether it *should* be in a backup of this device. "
            "Anything that should not is a finding about backup scope, not a bug in iOS."
        )
    if "profile" in kinds:
        steps.append("Remove unknown profiles (Settings > General > VPN & Device Management) and re-run.")
    if not steps:
        steps.append("Collect more: `ioslab logs`, `ioslab crashes --analyze`, `ioslab netcapture`.")
    numbered = "\n".join(f"{index}. {step}" for index, step in enumerate(steps, start=1))
    return "## Suggested next steps\n\n" + numbered + "\n"


def build(run: Run, *, title: str | None = None) -> str:
    candidates = triage.build(run)
    header = (
        f"# {title or 'iOS research run: ' + run.label}\n\n"
        f"Generated {time.strftime('%Y-%m-%d %H:%M:%SZ', time.gmtime())} by ioslab {__version__}  \n"
        f"Run directory: `{run.root}`\n\n"
        "> Collected from hardware I own or am authorised to test. Device identifiers are "
        "hashed; refresh `run.json` before sharing if that is not enough.\n"
    )
    sections = [
        header,
        _device_section(run),
        _artifact_section(run),
        _triage_section(candidates),
        _findings_section(run),
        _crash_section(run),
        _log_section(run),
        _network_section(run),
        _backup_section(run),
        _profile_section(run),
        _next_steps(run, candidates),
    ]
    return "\n".join(section for section in sections if section).strip() + "\n"


def write(run: Run, path: Path | None = None, *, title: str | None = None) -> Path:
    target = Path(path) if path else run.root / "report.md"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(build(run, title=title), encoding="utf-8")
    run.record("report", str(target.relative_to(run.root)) if target.is_relative_to(run.root) else str(target))
    return target
