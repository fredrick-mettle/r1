"""Cross-artifact triage.

Takes the per-artifact analysis JSON produced during a run and turns it into
one ranked list: "read these first".  Scores are comparable within a kind, not
across kinds - they exist to order a reading queue, not to grade severity.
"""

from __future__ import annotations

from pathlib import Path

from ..artifacts import Run
from .crashlog import priority_for

SYSLOG_WEIGHTS: dict[str, int] = {
    "memory fault / corruption": 6,
    "code signing / trust cache": 5,
    "sandbox denial": 4,
    "keychain / SEP / biometrics": 4,
    "TCC / privacy": 3,
    "jailbreak / instrumentation": 3,
    "entitlements": 3,
    "watchdog / hang": 2,
    "network policy": 2,
    "process launch": 1,
}

PROFILE_WEIGHTS = {"critical": 8, "high": 6, "medium": 4, "low": 2, "info": 1}


def _count(value: int, singular: str, plural: str | None = None) -> str:
    if value == 1:
        return f"1 {singular}"
    return f"{value} {plural or singular + 's'}"


def _candidate(
    *,
    score: int,
    kind: str,
    title: str,
    detail: str,
    artifact: str,
    evidence: list | None = None,
) -> dict:
    score = max(0, min(10, score))
    return {
        "score": score,
        "priority": priority_for(score),
        "kind": kind,
        "title": title,
        "detail": detail,
        "artifact": artifact,
        "evidence": evidence or [],
    }


def from_crashes(payload: dict | None, artifact: str = "analysis/crashes.json") -> list[dict]:
    if not payload:
        return []
    candidates = []
    for cluster in payload.get("clusters", [])[:25]:
        score = int(cluster.get("score", 0))
        if score <= 0:
            continue
        candidates.append(
            _candidate(
                score=score,
                kind="crash",
                title=f"{cluster.get('process') or '?'} crash: {cluster.get('top_frame') or cluster.get('signature')}",
                detail=f"{cluster.get('count')}x in this run, score {score} ({cluster.get('priority')})",
                artifact=artifact,
                evidence=[cluster.get("sample", "")],
            )
        )
    return candidates


def from_syslog(payload: dict | None, artifact: str = "analysis/syslog.json") -> list[dict]:
    if not payload:
        return []
    candidates = []
    for hit in payload.get("keyword_hits", []):
        weight = SYSLOG_WEIGHTS.get(hit.get("name", ""), 2)
        count = int(hit.get("count", 0))
        score = weight + (1 if count >= 1000 else 0)
        top = ", ".join(f"{name}({n})" for name, n in (hit.get("top_processes") or [])[:3])
        candidates.append(
            _candidate(
                score=score,
                kind="log",
                title=f"{hit.get('name')}: {_count(count, 'matching line')}",
                detail=f"top processes: {top or 'n/a'}",
                artifact=artifact,
                evidence=[sample.get("message", "") for sample in hit.get("samples", [])[:2]],
            )
        )
    return candidates


def from_pcap(payload: dict | None, artifact: str = "analysis/pcap.json") -> list[dict]:
    if not payload:
        return []
    candidates = []
    for entry in payload.get("cleartext", [])[:10]:
        if int(entry.get("bytes", 0)) < 512:
            continue
        processes = ", ".join(entry.get("processes") or []) or "unattributed"
        hosts = ", ".join(entry.get("hosts") or []) or entry.get("dst", "")
        candidates.append(
            _candidate(
                score=4,
                kind="network",
                title=f"cleartext {entry.get('protocol')} to {hosts}",
                detail=f"{entry.get('bytes')} bytes, ports {entry.get('port')}, processes: {processes}",
                artifact=artifact,
                evidence=[entry.get("dst", "")],
            )
        )
    dns_names = payload.get("dns_names") or []
    if len(dns_names) >= 5:
        candidates.append(
            _candidate(
                score=2,
                kind="network",
                title="DNS queries visible in the clear",
                detail=f"{len(dns_names)} hostnames, e.g. {', '.join(dns_names[:5])}",
                artifact=artifact,
                evidence=dns_names[:5],
            )
        )
    return candidates


def from_backup(payload: dict | None, artifact: str = "analysis/backup.json") -> list[dict]:
    if not payload:
        return []
    candidates = []
    encrypted = bool(payload.get("encrypted"))
    for hit in payload.get("sensitive", []):
        if not hit.get("extractable"):
            continue
        score = 5 if encrypted else 3
        if hit.get("label") in {"Health", "SMS / iMessage", "Safari history"}:
            score += 1
        candidates.append(
            _candidate(
                score=score,
                kind="backup",
                title=f"backup contains {hit.get('label')}",
                detail=(f"{hit.get('extractable')} extractable files ({hit.get('files')} entries) - {hit.get('why')}"),
                artifact=artifact,
                evidence=hit.get("samples", [])[:2],
            )
        )
    return candidates


def from_profiles(payload: dict | None, artifact: str = "analysis/profiles.json") -> list[dict]:
    if not payload:
        return []
    candidates = []
    for row in payload.get("profiles", []):
        score = PROFILE_WEIGHTS.get(row.get("severity", "info"), 1)
        if score < 3:
            continue
        candidates.append(
            _candidate(
                score=score,
                kind="profile",
                title=f"configuration profile: {row.get('name') or row.get('identifier')}",
                detail="; ".join(row.get("reasons") or []) or "review payloads",
                artifact=artifact,
                evidence=row.get("types", []),
            )
        )
    return candidates


def build(run: Run) -> list[dict]:
    """Merge every ``analysis/*.json`` in the run into one ranked list."""
    candidates: list[dict] = []
    candidates += from_profiles(run.read_json("analysis/profiles.json"))
    candidates += from_backup(run.read_json("analysis/backup.json"))
    candidates += from_crashes(run.read_json("analysis/crashes.json"))
    candidates += from_syslog(run.read_json("analysis/syslog.json"))
    candidates += from_pcap(run.read_json("analysis/pcap.json"))
    candidates.sort(key=lambda item: (-item["score"], item["kind"], item["title"]))
    return candidates


def top(candidates: list[dict], limit: int = 20) -> list[dict]:
    return candidates[:limit]


def counts_by_kind(candidates: list[dict]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in candidates:
        counts[item["kind"]] = counts.get(item["kind"], 0) + 1
    return counts


def empty(run_path: Path) -> bool:
    return not any(Path(run_path).glob("analysis/*.json"))
