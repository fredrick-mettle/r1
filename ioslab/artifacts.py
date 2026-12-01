"""Run directories.

Every collection session gets one folder that holds the raw artifacts plus a
``run.json`` manifest.  The folder is self-describing: ``ioslab report`` can
render it later, on a different machine, without the phone attached.
"""

from __future__ import annotations

import json
import os
import re
import socket
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1

_LABEL_RE = re.compile(r"[^a-z0-9._-]+")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def timestamp(moment: datetime | None = None) -> str:
    return (moment or utcnow()).strftime("%Y%m%dT%H%M%SZ")


def slug(text: str, *, fallback: str = "run") -> str:
    cleaned = _LABEL_RE.sub("-", text.strip().lower()).strip("-.")
    return cleaned or fallback


class RunError(RuntimeError):
    """Raised when a run directory is missing or malformed."""


@dataclass
class Run:
    """A collection session rooted at ``root``."""

    root: Path
    label: str = "run"

    # -- paths ---------------------------------------------------------
    @property
    def manifest_path(self) -> Path:
        return self.root / "run.json"

    def path(self, *parts: str) -> Path:
        """Return ``root/parts...`` and create the parent directory."""
        target = self.root.joinpath(*parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        return target

    # -- json helpers --------------------------------------------------
    def write_json(self, relpath: str, obj: Any) -> Path:
        target = self.path(relpath)
        target.write_text(json.dumps(obj, indent=2, default=str) + "\n", encoding="utf-8")
        return target

    def read_json(self, relpath: str, default: Any = None) -> Any:
        target = self.root / relpath
        if not target.exists():
            return default
        try:
            return json.loads(target.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return default

    def append_jsonl(self, relpath: str, records: Iterable[dict]) -> Path:
        target = self.path(relpath)
        with target.open("a", encoding="utf-8") as handle:
            for record in records:
                handle.write(json.dumps(record, default=str) + "\n")
        return target

    def read_jsonl(self, relpath: str) -> Iterator[dict]:
        target = self.root / relpath
        if not target.exists():
            return
        with target.open(encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue

    # -- manifest ------------------------------------------------------
    def manifest(self) -> dict:
        data = self.read_json("run.json")
        if not isinstance(data, dict):
            data = {
                "schema": SCHEMA_VERSION,
                "run": {
                    "label": self.label,
                    "started": utcnow().isoformat(timespec="seconds"),
                    "host": socket.gethostname(),
                },
                "artifacts": [],
            }
        data.setdefault("artifacts", [])
        return data

    def _save_manifest(self, data: dict) -> None:
        self.manifest_path.write_text(json.dumps(data, indent=2, default=str) + "\n", encoding="utf-8")

    def record(self, kind: str, relpath: str, **meta: Any) -> dict:
        """Register an artifact in the manifest and return the entry."""
        target = self.root / relpath
        entry = {
            "kind": kind,
            "path": relpath,
            "created": utcnow().isoformat(timespec="seconds"),
            "bytes": target.stat().st_size if target.is_file() else None,
        }
        if meta:
            entry["meta"] = meta
        data = self.manifest()
        data["artifacts"] = [a for a in data["artifacts"] if a.get("path") != relpath]
        data["artifacts"].append(entry)
        self._save_manifest(data)
        return entry

    def artifacts(self, kind: str | None = None) -> list[dict]:
        entries = self.manifest()["artifacts"]
        if kind is None:
            return list(entries)
        return [entry for entry in entries if entry.get("kind") == kind]

    def set_device(self, info: dict) -> None:
        data = self.manifest()
        data["device"] = info
        self._save_manifest(data)

    def device(self) -> dict:
        return self.manifest().get("device", {})


def new_run(base: Path, label: str = "run") -> Run:
    """Create ``base/<timestamp>-<label>`` and return the handle."""
    base = Path(base)
    root = base / f"{timestamp()}-{slug(label)}"
    suffix = 1
    while root.exists():
        suffix += 1
        root = base / f"{timestamp()}-{slug(label)}-{suffix}"
    root.mkdir(parents=True, exist_ok=False)
    run = Run(root=root, label=label)
    run._save_manifest(run.manifest())
    return run


def open_run(path: Path) -> Run:
    path = Path(path)
    if not path.is_dir():
        raise RunError(f"not a run directory: {path}")
    if not (path / "run.json").exists():
        raise RunError(f"{path} has no run.json manifest")
    return Run(root=path, label=path.name)


def list_runs(base: Path) -> list[Run]:
    base = Path(base)
    if not base.is_dir():
        return []
    runs = [Run(root=p, label=p.name) for p in sorted(base.iterdir()) if (p / "run.json").exists()]
    return runs


def latest_run(base: Path) -> Run | None:
    runs = list_runs(base)
    return runs[-1] if runs else None


def human_bytes(count: int | float | None) -> str:
    if count is None:
        return "-"
    size = float(count)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(size) < 1024 or unit == "TiB":
            return f"{size:.0f}{unit}" if unit == "B" else f"{size:.1f}{unit}"
        size /= 1024
    return f"{size:.1f}TiB"


def read_jsonl_file(path: Path) -> Iterator[dict]:
    """Read a JSONL file directly, tolerating blank/garbage lines."""
    with Path(path).open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def which_quiet(binary: str) -> str | None:
    """`shutil.which` without importing shutil at module import time."""
    from shutil import which

    return which(binary)


def env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}
