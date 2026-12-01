"""Unified-log (syslog relay) parsing and triage.

The relay hands us plain text lines; the filters and patterns here exist to
surface the handful of lines that say something about a security boundary
(code signing, sandbox, entitlements, TCC, keychain, memory faults) instead of
the tens of thousands of lines that do not.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from datetime import datetime
from typing import Any

ISO_TS_RE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+")
BSD_TS_RE = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+")
PROC_PID_RE = re.compile(r"(?P<proc>[A-Za-z0-9_.\-+/@]{1,96})\[(?P<pid>\d+)\]")
LEVEL_TAG_RE = re.compile(r"<(?P<level>Notice|Info|Debug|Error|Fault|Warning|Critical)>")
LEVEL_WORDS_RE = re.compile(r"\b(?P<level>Error|Fault|Critical|Warning)\b")
SUBSYSTEM_RE = re.compile(r"^\[(?P<subsystem>[A-Za-z0-9_.\-]+):(?P<category>[A-Za-z0-9_.\-]+)\]")

#: name -> regex.  Keep these broad: a false positive costs one line of reading.
SECURITY_PATTERNS: dict[str, str] = {
    "code signing / trust cache": (
        r"cs_invalid|amfi|AMFI|trust ?cache|taskgated|invalid signature|code signature|"
        r"CSSM|SecStaticCode|cdhash"
    ),
    "sandbox denial": r"sandbox.{0,40}deny|deny\(\d+\)|Sandbox: .{0,60}deny|sandboxd",
    "entitlements": r"entitlement|SecTaskCopyValueForEntitlement|missing entitlement",
    "TCC / privacy": r"\bTCC\b|kTCCService|privacy.{0,20}deny|access.{0,10}denied",
    "keychain / SEP / biometrics": (r"keychain|SecItem|Secure Enclave|\bSEP\b|biometric|passcode|LocalAuthentication"),
    "memory fault / corruption": (
        r"EXC_BAD_ACCESS|EXC_GUARD|KERN_INVALID|panic|zone_require|kasan|GuardMalloc|"
        r"corrupt|use.after.free"
    ),
    "watchdog / hang": r"watchdog|0x8badf00d|hang detection|spindump|spin report",
    "jailbreak / instrumentation": r"jailbreak|/var/jb|Substrate|Cydia|frida|ellekit|Substitute",
    "network policy": r"NESecureAgent|NetworkExtension|proxy.{0,20}fail|DNS.{0,20}fail|VPN",
    "process launch": r"posix_spawn|launch.{0,10}denied|proc_launch|execve",
}


def parse_line(line: str) -> dict:
    """Best-effort structured view of one relay line.

    Formats differ across iOS versions, so every field is optional and the raw
    line is always preserved.
    """
    text = line.rstrip("\r\n")
    record: dict[str, Any] = {
        "ts": "",
        "process": "",
        "pid": None,
        "level": "",
        "subsystem": "",
        "category": "",
        "message": text,
        "raw": text,
    }
    rest = text

    match = ISO_TS_RE.match(rest) or BSD_TS_RE.match(rest)
    if match:
        record["ts"] = match.group("ts")
        rest = rest[match.end() :]

    proc = PROC_PID_RE.search(rest)
    if proc:
        record["process"] = proc.group("proc")
        record["pid"] = int(proc.group("pid"))
        rest = rest[proc.end() :]
        rest = rest.lstrip(": ")

    subsystem = SUBSYSTEM_RE.match(rest)
    if subsystem:
        record["subsystem"] = subsystem.group("subsystem")
        record["category"] = subsystem.group("category")
        rest = rest[subsystem.end() :].lstrip(": ")

    level = LEVEL_TAG_RE.search(rest[:64])
    if level:
        record["level"] = level.group("level")
        rest = rest[level.end() :].lstrip(": ")
    else:
        word = LEVEL_WORDS_RE.search(rest[:120])
        if word:
            record["level"] = word.group("level")

    record["message"] = rest.strip() or text
    return record


def matches(
    record: dict,
    *,
    processes: Iterable[str] = (),
    subsystems: Iterable[str] = (),
    grep: str | None = None,
) -> bool:
    """Apply the CLI filters to a parsed record."""
    processes = [item.lower() for item in processes if item]
    subsystems = [item.lower() for item in subsystems if item]

    if processes:
        process = str(record.get("process", "")).lower()
        if not any(wanted in process for wanted in processes):
            return False
    if subsystems:
        bucket = f"{record.get('subsystem', '')}:{record.get('category', '')}".lower()
        haystack = f"{bucket} {str(record.get('message', '')).lower()}"
        if not any(wanted in haystack for wanted in subsystems):
            return False
    if grep:
        haystack = f"{record.get('process', '')} {record.get('message', '')}"
        try:
            return re.search(grep, haystack, re.IGNORECASE) is not None
        except re.error:
            return grep.lower() in haystack.lower()
    return True


def _epoch(text: str) -> float | None:
    if not text:
        return None
    candidate = text.replace("T", " ").replace("Z", "+00:00")
    candidate = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", candidate)
    try:
        return datetime.fromisoformat(candidate).timestamp()
    except ValueError:
        return None


def _is_errorish(record: dict) -> bool:
    level = str(record.get("level", "")).lower()
    if level in {"error", "fault", "critical"}:
        return True
    message = str(record.get("message", ""))
    return bool(
        re.search(
            r"\b(error|failed|failure|denied|deny|refused|invalid|panic|crash|abort|fault)\b",
            message,
            re.IGNORECASE,
        )
    )


def analyze(
    records: Iterable[dict | str],
    *,
    patterns: dict[str, str] | None = None,
    bucket_seconds: int = 10,
    max_samples: int = 4,
    top_processes: int = 25,
) -> dict:
    """Bucket a capture by process, level and security-relevant pattern."""
    patterns = patterns or SECURITY_PATTERNS
    compiled = {name: re.compile(regex, re.IGNORECASE) for name, regex in patterns.items()}

    total = 0
    errors = 0
    by_process: Counter[str] = Counter()
    by_process_errors: Counter[str] = Counter()
    by_level: Counter[str] = Counter()
    hits: dict[str, dict] = {
        name: {"name": name, "count": 0, "samples": [], "processes": Counter()} for name in compiled
    }
    timeline: Counter[int] = Counter()
    first_ts = ""
    last_ts = ""
    error_samples: list[dict] = []
    base_epoch: float | None = None

    for item in records:
        record = parse_line(item) if isinstance(item, str) else item
        total += 1
        process = str(record.get("process", "") or "?")
        by_process[process] += 1
        level = str(record.get("level", "") or "unknown")
        by_level[level] += 1
        errorish = _is_errorish(record)
        if errorish:
            errors += 1
            by_process_errors[process] += 1
            if len(error_samples) < 25:
                error_samples.append(
                    {
                        "ts": record.get("ts", ""),
                        "process": process,
                        "message": str(record.get("message", ""))[:400],
                    }
                )

        ts = str(record.get("ts", ""))
        if ts and not first_ts:
            first_ts = ts
        if ts:
            last_ts = ts
        epoch = _epoch(ts)
        if epoch is not None:
            if base_epoch is None:
                base_epoch = epoch
            timeline[int((epoch - base_epoch) // max(1, bucket_seconds))] += 1
        elif total % 1000 == 0:
            timeline[total // 1000] += 1

        haystack = f"{process} {record.get('message', '')}"
        for name, pattern in compiled.items():
            if pattern.search(haystack):
                bucket = hits[name]
                bucket["count"] += 1
                bucket["processes"][process] += 1
                if len(bucket["samples"]) < max_samples:
                    bucket["samples"].append(
                        {
                            "ts": ts,
                            "process": process,
                            "message": str(record.get("message", ""))[:300],
                        }
                    )

    keyword_hits = []
    for bucket in hits.values():
        if not bucket["count"]:
            continue
        keyword_hits.append(
            {
                "name": bucket["name"],
                "count": bucket["count"],
                "top_processes": bucket["processes"].most_common(5),
                "samples": bucket["samples"],
            }
        )
    keyword_hits.sort(key=lambda hit: -hit["count"])

    return {
        "lines": total,
        "errors": errors,
        "first_ts": first_ts,
        "last_ts": last_ts,
        "by_process": [
            {"process": process, "count": count, "errors": by_process_errors.get(process, 0)}
            for process, count in by_process.most_common(top_processes)
        ],
        "by_level": dict(by_level.most_common()),
        "keyword_hits": keyword_hits,
        "timeline": [
            {"bucket": bucket, "start_seconds": bucket * bucket_seconds, "count": count}
            for bucket, count in sorted(timeline.items())
        ],
        "error_samples": error_samples,
    }
