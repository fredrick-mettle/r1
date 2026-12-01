"""Crash report parsing and triage scoring.

Supports the modern ``.ips`` format (a JSON header line followed by a JSON
body), legacy plist ``.crash`` files, and kernel panics (``bug_type`` 210),
which share the ``.ips`` container.

The score is a triage aid, not a verdict.  It answers "which of these 300
crashes should I read first", nothing more.  The weights are documented in
``docs/methodology.md`` and deliberately favour memory-corruption reports that
fault inside system frameworks, because those are the ones that can be
attacked from a distance (parsers, WebKit, networking) rather than the ones
that are just an app asserting on bad input.
"""

from __future__ import annotations

import json
import plistlib
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Exception types that usually mean "the process touched memory it does not own".
MEMORY_EXCEPTIONS = {
    "EXC_BAD_ACCESS",
    "EXC_BAD_INSTRUCTION",
    "EXC_GUARD",
    "EXC_CRASH",
    "EXC_BREAKPOINT",
}

# Frameworks where a memory-safety bug is reachable with attacker-supplied data.
PARSER_IMAGES = (
    "ImageIO",
    "CoreGraphics",
    "CoreText",
    "FontParser",
    "MediaToolbox",
    "VideoToolbox",
    "AudioToolbox",
    "CoreAudio",
    "CoreMedia",
    "AVFoundation",
    "WebKit",
    "WebCore",
    "JavaScriptCore",
    "libxml2",
    "libarchive",
    "libcompression",
    "libsqlite3",
    "SQLite3",
    "CFNetwork",
    "Network",
    "Security",
    "CoreFoundation",
    "UIKitCore",
    "PhotosLibrary",
    "QuickLook",
    "CoreImage",
    "Metal",
    "IOKit",
    "libxpc",
    "Foundation",
)

# Symbols that mean the crash is a deliberate abort, not memory corruption.
ASSERTION_SYMBOLS = (
    "__pthread_kill",
    "abort",
    "abort_with_payload",
    "__assert_rtn",
    "fatalError",
    "preconditionFailure",
    "swift_reportFatalError",
    "unexpectedlyFoundNil",
    "swift_dynamicCast",
    "UITableViewAlertForLayoutOutsideViewHierarchy",
)

APP_PATH_MARKERS = (
    "/private/var/containers/Bundle/Application/",
    "/var/containers/Bundle/Application/",
    "/private/var/mobile/Containers/Bundle/Application/",
)
SYSTEM_PATH_MARKERS = ("/System/", "/usr/lib/", "/usr/frameworks/")


class CrashParseError(ValueError):
    """The file is not a crash report we understand."""


@dataclass
class Frame:
    image: str
    symbol: str
    offset: int | None = None
    is_system: bool = False

    def label(self) -> str:
        if self.offset is None:
            return f"{self.image}: {self.symbol}"
        return f"{self.image}: {self.symbol} + {self.offset}"

    def to_dict(self) -> dict:
        return {
            "image": self.image,
            "symbol": self.symbol,
            "offset": self.offset,
            "is_system": self.is_system,
        }


@dataclass
class Assessment:
    score: int
    priority: str
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"score": self.score, "priority": self.priority, "reasons": self.reasons}


@dataclass
class CrashReport:
    source: str
    kind: str = "crash"
    incident_id: str = ""
    timestamp: str = ""
    os_version: str = ""
    product: str = ""
    process: str = ""
    pid: int | None = None
    exception_type: str = ""
    exception_codes: str = ""
    signal: str = ""
    termination: str = ""
    thread: str = ""
    frames: list[Frame] = field(default_factory=list)
    panic: str = ""

    # -- derived -------------------------------------------------------
    @property
    def top_frame(self) -> Frame | None:
        return self.frames[0] if self.frames else None

    @property
    def signature(self) -> str:
        top = self.top_frame
        symbol = top.symbol if top else "unknown"
        image = top.image if top else "unknown"
        return f"{self.process or '?'}:{self.exception_type or '?'}:{image}:{symbol}"

    @property
    def system_frames(self) -> int:
        return sum(1 for frame in self.frames if frame.is_system)

    def describe(self) -> str:
        top = self.top_frame
        where = f" -> {top.label()}" if top else ""
        return f"{self.process or '?'} [{self.exception_type or '?'}]{where}"

    def assess(self) -> Assessment:
        score = 0
        reasons: list[str] = []
        blob = " ".join([self.exception_type, self.exception_codes, self.termination, self.panic]).upper()

        if self.kind == "panic":
            score += 5
            reasons.append("kernel panic (privileged, whole-device impact)")
        if self.exception_type in MEMORY_EXCEPTIONS:
            score += 3
            reasons.append(f"{self.exception_type}: memory access fault")
        if "KERN_INVALID_ADDRESS" in blob or self.signal == "SIGSEGV":
            score += 1
            reasons.append("invalid address / SIGSEGV")
        if "STACK_OVERFLOW" in blob or "GUARD" in blob:
            score += 2
            reasons.append("stack overflow or guard-page hit (possible recursion control)")
        if "0X8BADF00D" in blob or "WATCHDOG" in blob.upper():
            score += 1
            reasons.append("watchdog termination (hang, not memory safety)")

        top_six = self.frames[:6]
        if top_six and any(frame.image in PARSER_IMAGES for frame in top_six):
            hit = next(frame.image for frame in top_six if frame.image in PARSER_IMAGES)
            score += 2
            reasons.append(f"faulting stack passes through parser framework {hit}")
        if self.frames and all(frame.is_system for frame in self.frames[:5]) and self.frames:
            score += 2
            reasons.append("entire faulting stack is system code (not a 3rd-party app bug)")

        top_symbol = self.frames[0].symbol if self.frames else ""
        if any(marker in top_symbol for marker in ASSERTION_SYMBOLS):
            score -= 3
            reasons.append(f"deliberate abort/assertion at {top_symbol} (usually bad input, not corruption)")
        if self.process in {"SpringBoard", "backboardd", "launchd", "watchdogd"}:
            score += 1
            reasons.append(f"crash of a core system daemon ({self.process})")

        score = max(0, min(10, score))
        return Assessment(score=score, priority=priority_for(score), reasons=reasons)

    def to_dict(self) -> dict:
        assessment = self.assess()
        return {
            "source": self.source,
            "kind": self.kind,
            "signature": self.signature,
            "incident_id": self.incident_id,
            "timestamp": self.timestamp,
            "os_version": self.os_version,
            "product": self.product,
            "process": self.process,
            "pid": self.pid,
            "exception_type": self.exception_type,
            "exception_codes": self.exception_codes,
            "signal": self.signal,
            "termination": self.termination,
            "thread": self.thread,
            "top_frame": self.top_frame.label() if self.top_frame else "",
            "frames": [frame.to_dict() for frame in self.frames],
            "panic": self.panic[:4000],
            "assessment": assessment.to_dict(),
        }


def priority_for(score: int) -> str:
    if score >= 7:
        return "P1"
    if score >= 5:
        return "P2"
    if score >= 3:
        return "P3"
    return "P4"


# ----------------------------------------------------------------------
# parsing
# ----------------------------------------------------------------------
def _text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, (list, tuple)):
        return ", ".join(_text(item) for item in value)
    if isinstance(value, dict):
        return json.dumps(value, default=str)
    return str(value)


def _first(mapping: dict, *keys: str, default: Any = None) -> Any:
    for key in keys:
        if key in mapping and mapping[key] not in (None, ""):
            return mapping[key]
    return default


def parse_file(path: str | Path) -> CrashReport:
    path = Path(path)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise CrashParseError(f"{path}: {exc}") from exc
    return parse_blob(path.name, data, source=str(path))


def parse_blob(name: str, data: bytes, source: str | None = None) -> CrashReport:
    """Parse ``.ips`` (JSON header + JSON body) or plist crash data."""
    source = source or name
    stripped = data.lstrip()

    if stripped.startswith(b"{"):
        header, body = _split_ips(data)
        return _from_json(header, body, source=source, name=name)

    if stripped.startswith(b"bplist") or stripped.startswith(b"<?xml"):
        try:
            obj = plistlib.loads(data)
        except Exception as exc:  # noqa: BLE001
            raise CrashParseError(f"{name}: invalid plist ({exc})") from exc
        if not isinstance(obj, dict):
            raise CrashParseError(f"{name}: plist root is not a dictionary")
        return _from_plist(obj, source=source, name=name)

    # Text panic logs (``.panic`` inside a sysdiagnose) have no structure we can
    # trust, but the panic string itself is the most useful line in the file.
    text = data[:8192].decode("utf-8", "replace")
    if "panic(" in text or "panicString" in text:
        return CrashReport(
            source=source,
            kind="panic",
            process="kernel",
            exception_type="PANIC",
            panic=text.strip(),
        )

    raise CrashParseError(f"{name}: not an .ips JSON or plist crash report")


def _split_ips(data: bytes) -> tuple[dict, dict]:
    lines = data.splitlines()
    if not lines:
        raise CrashParseError("empty .ips file")
    try:
        header = json.loads(lines[0])
    except json.JSONDecodeError as exc:
        raise CrashParseError(f"invalid .ips header line: {exc}") from exc
    if len(lines) < 2:
        return header, {}
    try:
        body = json.loads(b"\n".join(lines[1:]))
    except json.JSONDecodeError:
        body = {}
    if not isinstance(header, dict):
        raise CrashParseError("invalid .ips header")
    if not isinstance(body, dict):
        body = {}
    return header, body


def _from_json(header: dict, body: dict, *, source: str, name: str) -> CrashReport:
    bug_type = _text(_first(body, "bug_type", default=_first(header, "bug_type")))
    kind = "crash"
    if bug_type in {"210", "211"} or "panicString" in body:
        kind = "panic"
    elif "spindump" in name.lower() or bug_type in {"288"}:
        kind = "spindump"

    report = CrashReport(
        source=source,
        kind=kind,
        incident_id=_text(_first(body, "incident", "incident_id", default=_first(header, "incident_id"))),
        timestamp=_text(_first(body, "timestamp", default=_first(header, "timestamp"))),
        os_version=_text(_first(body, "os_version", default=_first(header, "os_version"))),
        product=_text(_first(body, "product", default=_first(header, "product"))),
        process=_text(_first(body, "procName", "process", default="kernel" if kind == "panic" else "")),
        pid=_as_int(_first(body, "pid")),
        panic=_text(_first(body, "panicString")),
    )

    exception = body.get("exception") or {}
    if isinstance(exception, dict):
        report.exception_type = _text(_first(exception, "type", "exception"))
        report.exception_codes = _text(_first(exception, "codes", "subtype"))
    report.signal = _text(_first(body, "signal", default=(exception or {}).get("signal")))

    termination = body.get("termination") or {}
    if isinstance(termination, dict):
        parts = [
            _text(_first(termination, "namespace")),
            _text(_first(termination, "code")),
            _text(_first(termination, "indicator")),
        ]
        reasons = termination.get("reasons") or []
        if isinstance(reasons, list) and reasons:
            parts.append("; ".join(_text(r) for r in reasons))
        report.termination = " ".join(part for part in parts if part)

    images = body.get("usedImages") or []
    threads = body.get("threads") or []
    faulting_index = _as_int(_first(body, "faultingThread"))
    thread = _select_thread(threads, faulting_index)
    if thread:
        report.thread = _text(_first(thread, "name", "queue", default=""))
        report.frames = _frames_from(thread.get("frames") or [], images)
    if not report.frames:
        report.frames = _frames_from(body.get("lastExceptionBacktrace") or [], images)

    if kind == "panic" and not report.exception_type:
        report.exception_type = "PANIC"
    return report


def _select_thread(threads: list, faulting_index: int | None) -> dict | None:
    if not isinstance(threads, list) or not threads:
        return None
    if faulting_index is not None and 0 <= faulting_index < len(threads):
        candidate = threads[faulting_index]
        if isinstance(candidate, dict):
            return candidate
    if faulting_index is not None:
        for thread in threads:
            if isinstance(thread, dict) and _as_int(thread.get("id")) == faulting_index:
                return thread
    for thread in threads:
        if isinstance(thread, dict) and thread.get("triggered"):
            return thread
    return threads[0] if isinstance(threads[0], dict) else None


def _frames_from(raw_frames: Iterable[Any], images: list) -> list[Frame]:
    frames: list[Frame] = []
    for raw in list(raw_frames)[:64]:
        if not isinstance(raw, dict):
            continue
        index = _as_int(_first(raw, "imageIndex", "imageOffsetIndex"))
        image_name, image_path = _image(images, index)
        symbol = _text(_first(raw, "symbol", "function", default="<unknown>"))
        frames.append(
            Frame(
                image=image_name,
                symbol=symbol,
                offset=_as_int(_first(raw, "imageOffset", "symbolLocation", "offset")),
                is_system=_is_system(image_path, image_name),
            )
        )
    return frames


def _image(images: list, index: int | None) -> tuple[str, str]:
    if index is None or not isinstance(images, list) or not (0 <= index < len(images)):
        return ("unknown", "")
    entry = images[index]
    if isinstance(entry, dict):
        name = _text(_first(entry, "name", "path", default="unknown"))
        return (name.rsplit("/", 1)[-1] or name, _text(_first(entry, "path")))
    return (str(entry), "")


def _is_system(path: str, name: str) -> bool:
    lowered = path or ""
    if any(marker in lowered for marker in APP_PATH_MARKERS):
        return False
    if any(marker in lowered for marker in SYSTEM_PATH_MARKERS):
        return True
    # No path: fall back to the image name. dyld_shared_cache images are system.
    return bool(name) and name not in {"unknown"} and not name.startswith("MyApp")


def _from_plist(obj: dict, *, source: str, name: str) -> CrashReport:
    report = CrashReport(
        source=source,
        kind="crash",
        incident_id=_text(_first(obj, "Incident Identifier", "incident")),
        timestamp=_text(_first(obj, "Capture Time", "Date/Time")),
        os_version=_text(_first(obj, "OS Version")),
        product=_text(_first(obj, "Hardware Model", "Product")),
        process=_text(_first(obj, "Process")),
        pid=_as_int(_first(obj, "PID")),
        exception_type=_text(_first(obj, "Exception Type")),
        exception_codes=_text(_first(obj, "Exception Codes", "Exception Subtype")),
        termination=_text(_first(obj, "Termination Reason")),
        signal=_text(_first(obj, "Signal")),
    )
    thread = obj.get("Faulting Thread")
    threads = obj.get("Threads") or []
    if isinstance(threads, list) and isinstance(thread, int) and 0 <= thread < len(threads):
        frames = threads[thread].get("Frames") or threads[thread]
        report.frames = _frames_from_plist(frames, obj.get("Binary Images") or [])
    if not report.frames:
        frames = obj.get("Last Exception Backtrace") or []
        report.frames = _frames_from_plist(frames, obj.get("Binary Images") or [])
    return report


_PLIST_FRAME_RE = re.compile(r"^\s*\d+\s+(?P<image>\S+)\s+(?P<addr>0x[0-9a-fA-F]+)\s+(?P<symbol>.+?)\s*$")


def _frames_from_plist(frames: Any, images: list) -> list[Frame]:
    if not isinstance(frames, list):
        return []
    parsed: list[Frame] = []
    for raw in frames[:64]:
        if isinstance(raw, str):
            match = _PLIST_FRAME_RE.match(raw)
            if match:
                image = _image_name(match.group("image"), images)
                parsed.append(
                    Frame(
                        image=image,
                        symbol=match.group("symbol"),
                        offset=int(match.group("addr"), 16),
                        is_system=_is_system("", image),
                    )
                )
            elif raw.strip():
                parsed.append(Frame(image=_image_name(raw.strip(), images), symbol="<unknown>"))
        elif isinstance(raw, dict):
            parsed.append(
                Frame(
                    image=_text(_first(raw, "image", "imageName", default="unknown")),
                    symbol=_text(_first(raw, "symbol", "function", default="<unknown>")),
                    offset=_as_int(_first(raw, "offset", "imageOffset")),
                    is_system=bool(raw.get("system")),
                )
            )
    return parsed


def _image_name(text: str, images: list) -> str:
    for entry in images:
        if isinstance(entry, str) and entry.startswith(text):
            return entry.split("/")[-1]
        if isinstance(entry, dict) and text in _text(entry.get("name")):
            return _text(entry.get("name")).split("/")[-1]
    return text


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return 0 if str(value).isdigit() else None


# ----------------------------------------------------------------------
# aggregation
# ----------------------------------------------------------------------
def analyze_paths(paths: Iterable[str | Path]) -> dict:
    """Parse every crash file, score it, and cluster by signature."""
    reports: list[CrashReport] = []
    errors: list[dict] = []
    for path in paths:
        try:
            reports.append(parse_file(path))
        except CrashParseError as exc:
            errors.append({"source": str(path), "error": str(exc)})

    reports.sort(key=lambda report: (-report.assess().score, report.process))
    clusters: dict[str, dict] = {}
    for report in reports:
        entry = clusters.setdefault(
            report.signature,
            {
                "signature": report.signature,
                "count": 0,
                "score": report.assess().score,
                "priority": report.assess().priority,
                "process": report.process,
                "top_frame": report.top_frame.label() if report.top_frame else "",
                "sample": report.source,
            },
        )
        entry["count"] += 1

    ordered = sorted(clusters.values(), key=lambda item: (-item["score"], -item["count"]))
    return {
        "reports": [report.to_dict() for report in reports],
        "clusters": ordered,
        "errors": errors,
        "summary": {
            "reports": len(reports),
            "clusters": len(ordered),
            "p1": sum(1 for report in reports if report.assess().priority == "P1"),
            "p2": sum(1 for report in reports if report.assess().priority == "P2"),
            "parse_errors": len(errors),
        },
    }
