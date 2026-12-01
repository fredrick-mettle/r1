"""Local-backup inspection.

A backup is the least glamorous and most productive way to look at your own
device: ``Manifest.db`` lists every domain and path iOS was willing to copy,
and the presence or absence of the per-file blob tells you what an attacker
with the backup password would actually get.

Nothing here decrypts anything.  An unencrypted backup can be read directly;
an encrypted one needs the password and a decryption step (``pymobiledevice3
backup2 unback``), which this module deliberately does not reimplement.
"""

from __future__ import annotations

import plistlib
import sqlite3
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

#: (label, domain, path prefix, why it matters).  Heuristic: a wrong guess
#: simply reports "not present" for that device/iOS version.
SENSITIVE: tuple[tuple[str, str, str, str], ...] = (
    ("SMS / iMessage", "HomeDomain", "Library/SMS/", "message history"),
    ("Call history", "HomeDomain", "Library/CallHistoryDB/", "who called, when"),
    ("Contacts", "HomeDomain", "Library/AddressBook/", "address book"),
    ("Calendar", "HomeDomain", "Library/Calendar/", "events and attendees"),
    ("Reminders", "HomeDomain", "Library/Reminders/", "reminders"),
    ("Notes", "HomeDomain", "Library/Notes/", "note bodies"),
    ("Mail", "HomeDomain", "Library/Mail/", "cached mail"),
    ("Safari history", "HomeDomain", "Library/Safari/", "history, tabs, bookmarks, autofill"),
    ("Keyboard cache", "HomeDomain", "Library/Keyboard/", "learned / typed words"),
    ("Wi-Fi networks", "HomeDomain", "Library/Preferences/com.apple.wifi", "known networks"),
    ("Accounts", "HomeDomain", "Library/Accounts/", "account identifiers"),
    ("Significant locations", "HomeDomain", "Library/Caches/com.apple.routined/", "location history"),
    ("Health", "HealthDomain", "Health/", "health records (encrypted backups only)"),
    ("Photos", "CameraRollDomain", "Media/DCIM/", "photos and videos"),
    ("Safari app data", "AppDomain-com.apple.mobilesafari", "Library/", "app-local browsing state"),
    ("Maps", "AppDomain-com.apple.Maps", "Library/", "searches and routes"),
    ("Shortcuts", "AppDomain-is.workflow", "Library/", "automation definitions"),
)

MAX_SAMPLES = 5


class BackupError(RuntimeError):
    """The directory is not a readable backup."""


def find_manifest(root: str | Path) -> Path:
    root = Path(root)
    if root.is_file() and root.name == "Manifest.db":
        return root
    direct = root / "Manifest.db"
    if direct.exists():
        return direct
    for candidate in sorted(root.rglob("Manifest.db")):
        return candidate
    raise BackupError(f"no Manifest.db under {root}")


def _read_plist(path: Path) -> dict:
    try:
        with path.open("rb") as handle:
            data = plistlib.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, plistlib.InvalidFileException, ValueError):
        return {}


def _connect(manifest: Path) -> sqlite3.Connection:
    uri = f"file:{manifest}?mode=ro&immutable=1"
    try:
        return sqlite3.connect(uri, uri=True, timeout=5)
    except sqlite3.Error as exc:
        raise BackupError(f"cannot open {manifest}: {exc}") from exc


def audit(root: str | Path, *, include_apps: bool = True) -> dict:
    """Summarise what a backup contains, flagging sensitive domains."""
    manifest = find_manifest(root)
    base = manifest.parent
    info = _read_plist(base / "Info.plist") or _read_plist(Path(root) / "Info.plist")
    manifest_plist = _read_plist(base / "Manifest.plist")

    connection = _connect(manifest)
    try:
        cursor = connection.execute("SELECT fileID, domain, relativePath, flags, file FROM Files")
        total = 0
        extractable = 0
        by_domain: Counter[str] = Counter()
        domain_extractable: Counter[str] = Counter()
        sensitive_hits: dict[str, dict] = {
            label: {
                "label": label,
                "domain": domain,
                "prefix": prefix,
                "why": why,
                "files": 0,
                "extractable": 0,
                "samples": [],
            }
            for label, domain, prefix, why in SENSITIVE
        }
        flags_histogram: Counter[int] = Counter()

        for _file_id, domain, relative_path, flags, blob in cursor:
            total += 1
            by_domain[domain or "?"] += 1
            flags_histogram[int(flags or 0)] += 1
            has_blob = blob is not None and len(blob) > 0
            if has_blob:
                extractable += 1
                domain_extractable[domain or "?"] += 1
            for label, target_domain, prefix, _why in SENSITIVE:
                if domain == target_domain and str(relative_path or "").startswith(prefix):
                    hit = sensitive_hits[label]
                    hit["files"] += 1
                    if has_blob:
                        hit["extractable"] += 1
                    if len(hit["samples"]) < MAX_SAMPLES:
                        hit["samples"].append(str(relative_path))
    except sqlite3.Error as exc:
        raise BackupError(f"cannot read Files table: {exc}") from exc
    finally:
        connection.close()

    app_domains = [domain for domain in by_domain if domain.startswith("AppDomain-")]
    keychain_dir = base / "Keychains"
    keychain_files = sorted(p.name for p in keychain_dir.glob("*")) if keychain_dir.is_dir() else []

    reported = [hit for hit in sensitive_hits.values() if hit["files"] or hit["extractable"]]
    reported.sort(key=lambda hit: (-hit["extractable"], -hit["files"]))

    encrypted = bool(manifest_plist.get("IsEncrypted"))
    payload = {
        "manifest": str(manifest),
        "device": {
            "name": info.get("Device Name", ""),
            "product_type": info.get("Product Type", ""),
            "ios_version": info.get("Product Version", ""),
            "serial_suffix": str(info.get("Serial Number", ""))[-4:],
            "last_backup": str(info.get("Last Backup Date", "")),
        },
        "encrypted": encrypted,
        "files": total,
        "extractable": extractable,
        "domains": len(by_domain),
        "app_domains": len(app_domains) if include_apps else None,
        "top_domains": [
            {
                "domain": domain,
                "files": count,
                "extractable": domain_extractable.get(domain, 0),
            }
            for domain, count in by_domain.most_common(20)
        ],
        "sensitive": reported,
        "keychain": {
            "present": bool(keychain_files),
            "files": keychain_files,
            "note": (
                "KeychainBackup.plist is encrypted with the backup password"
                if keychain_files
                else "no Keychains directory in this backup"
            ),
        },
        "flags_histogram": [{"flags": flags, "files": count} for flags, count in flags_histogram.most_common(10)],
        "notes": _notes(encrypted, total, extractable),
    }
    return payload


def _notes(encrypted: bool, total: int, extractable: int) -> list[str]:
    notes: list[str] = []
    if encrypted:
        notes.append("encrypted backup: Health and Keychain items are included and readable with the password")
    else:
        notes.append(
            "unencrypted backup: iOS omits Health and Keychain items; everything else here is "
            "readable by any process that can open the folder"
        )
    if total and not extractable:
        notes.append("no file blobs were present - this looks like a metadata-only backup")
    if extractable and total:
        share = 100 * extractable / total
        notes.append(f"{share:.1f}% of entries carry content ({extractable}/{total})")
    return notes


def find_sensitive(payload: dict, *, only_extractable: bool = True) -> Iterable[dict]:
    for hit in payload.get("sensitive", []):
        if only_extractable and not hit.get("extractable"):
            continue
        yield hit
