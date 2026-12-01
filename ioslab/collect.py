"""Collection drivers.

Each function talks to the device, writes raw artifacts into a :class:`Run`,
and returns a small summary dict.  Analysis lives in :mod:`ioslab.analyze` so
that a copied run directory can be re-examined without the phone.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from . import ui
from .artifacts import Run, human_bytes
from .device import Device, DeviceError

MAX_SYSLOG_LINES = 200_000


# ----------------------------------------------------------------------
# inventory
# ----------------------------------------------------------------------
def inventory(device: Device, run: Run, *, reveal: bool = False) -> dict:
    """Device identity plus the installed-app list (App Store + system + dev)."""
    info = device.info.public(reveal=reveal)
    run.set_device(info)

    apps = device.apps()
    rows = []
    for bundle_id, meta in sorted(apps.items()):
        rows.append(
            {
                "bundle_id": bundle_id,
                "name": meta.get("CFBundleDisplayName") or meta.get("CFBundleName") or "",
                "version": meta.get("CFBundleShortVersionString") or "",
                "build": meta.get("CFBundleVersion") or "",
                "type": meta.get("ApplicationType") or "",
                "signer": meta.get("SignerIdentity") or "",
                "entitlements_keys": sorted((meta.get("Entitlements") or {}).keys()),
                "path": meta.get("Path") or "",
                "container": meta.get("Container") or "",
                "executable": meta.get("CFBundleExecutable") or "",
                "minimum_os": meta.get("MinimumOSVersion") or "",
                "sdk": meta.get("DTSDKName") or "",
            }
        )
    payload = {"device": info, "collected": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "apps": rows}
    run.write_json("inventory/inventory.json", payload)
    run.record("inventory", "inventory/inventory.json", apps=len(rows))
    return payload


def installed_apps(device: Device, run: Run) -> dict:
    payload = inventory(device, run)
    return payload


# ----------------------------------------------------------------------
# syslog
# ----------------------------------------------------------------------
def capture_logs(
    device: Device,
    run: Run,
    *,
    seconds: float = 30.0,
    processes: list[str] | None = None,
    subsystems: list[str] | None = None,
    grep: str | None = None,
    max_lines: int = MAX_SYSLOG_LINES,
) -> dict:
    """Stream the unified log relay for ``seconds`` and store it as JSONL."""
    from pymobiledevice3.services.syslog import SyslogService

    from .analyze.syslog import matches, parse_line

    processes = processes or []
    subsystems = subsystems or []

    async def _collect() -> list[dict]:
        kept: list[dict] = []
        deadline = time.monotonic() + seconds
        async with SyslogService(device.client) as service:
            async for raw in service.watch():
                record = parse_line(raw if isinstance(raw, str) else raw.decode("utf-8", "replace"))
                if matches(record, processes=processes, subsystems=subsystems, grep=grep):
                    kept.append(record)
                if len(kept) >= max_lines or time.monotonic() >= deadline:
                    break
        return kept

    try:
        records = device.run(_collect())
    except Exception as exc:  # noqa: BLE001
        raise DeviceError(f"syslog capture failed: {exc}") from exc

    target = run.append_jsonl("logs/syslog.jsonl", records)
    run.record(
        "syslog",
        "logs/syslog.jsonl",
        lines=len(records),
        seconds=seconds,
        processes=processes,
        subsystems=subsystems,
        grep=grep,
    )
    return {"lines": len(records), "path": str(target), "seconds": seconds}


# ----------------------------------------------------------------------
# crash reports
# ----------------------------------------------------------------------
def pull_crashes(device: Device, run: Run, *, erase: bool = False) -> list[Path]:
    """Copy the device crash reports (``/var/mobile/Library/Logs/CrashReporter``)."""
    from pymobiledevice3.services.crash_reports import CrashReportsManager

    destination = run.path("crashes/.keep").parent

    async def _pull() -> None:
        async with CrashReportsManager(device.client) as manager:
            await manager.pull(str(destination), erase=erase, progress_bar=False)

    try:
        device.run(_pull())
    except Exception as exc:  # noqa: BLE001
        raise DeviceError(f"crash report pull failed: {exc}") from exc

    reports = sorted(
        path
        for path in destination.rglob("*")
        if path.is_file() and path.suffix.lower() in {".ips", ".crash", ".panic"}
    )
    total = sum(path.stat().st_size for path in reports)
    run.record("crashes", "crashes", reports=len(reports), bytes=total)
    return reports


def make_sysdiagnose(device: Device, run: Run, *, timeout: float = 900.0, extract: bool = True) -> dict:
    """Trigger a sysdiagnose, pull the tarball, optionally unpack it."""
    import tarfile

    from pymobiledevice3.services.crash_reports import CrashReportsManager

    target = run.path("sysdiagnose/sysdiagnose.tar.gz")

    async def _grab() -> None:
        async with CrashReportsManager(device.client) as manager:
            await manager.get_new_sysdiagnose(str(target), erase=False, timeout=timeout)

    try:
        device.run(_grab())
    except Exception as exc:  # noqa: BLE001
        raise DeviceError(
            f"sysdiagnose failed ({exc}). It can take several minutes on device; "
            "raise --timeout and keep the phone unlocked."
        ) from exc

    run.record("sysdiagnose", "sysdiagnose/sysdiagnose.tar.gz", bytes=target.stat().st_size)
    summary: dict[str, Any] = {"archive": str(target), "bytes": target.stat().st_size}
    if extract:
        out = run.path("sysdiagnose/extracted/.keep").parent
        try:
            with tarfile.open(target) as archive:
                archive.extractall(out, filter="data")
        except (tarfile.TarError, OSError) as exc:
            summary["extract_error"] = str(exc)
        else:
            files = [p for p in out.rglob("*") if p.is_file()]
            summary["files"] = len(files)
            summary["bytes"] = sum(p.stat().st_size for p in files)
            summary["crashes"] = len([p for p in files if p.suffix.lower() in {".ips", ".panic", ".crash"}])
    return summary


# ----------------------------------------------------------------------
# packet capture
# ----------------------------------------------------------------------
def capture_packets(
    device: Device,
    run: Run,
    *,
    seconds: float = 15.0,
    process: str | None = None,
    max_packets: int = 500_000,
) -> dict:
    """Capture device traffic with pcapd, writing a pcapng plus a process index."""
    from pymobiledevice3.services.pcapd import PcapdService

    from .analyze.pcap import write_pcapng

    captured: list[tuple[float, int, bytes]] = []
    index: list[dict] = []

    async def _capture() -> None:
        deadline = time.monotonic() + seconds
        async with PcapdService(device.client) as service:
            async for packet in service.watch(process=process):
                data = packet.data or b""
                linktype = _linktype_for(data)
                stamp = float(packet.seconds or 0) + (packet.microseconds or 0) / 1_000_000
                if not stamp:
                    stamp = time.time()
                captured.append((stamp, linktype, data))
                index.append(
                    {
                        "i": len(index),
                        "ts": round(stamp, 6),
                        "len": len(data),
                        "pid": packet.pid,
                        "comm": packet.comm,
                        "epid": packet.epid,
                        "ecomm": packet.ecomm,
                        "iface": f"{packet.interface_name}{packet.unit}",
                    }
                )
                if len(captured) >= max_packets or time.monotonic() >= deadline:
                    break

    try:
        device.run(_capture())
    except Exception as exc:  # noqa: BLE001
        raise DeviceError(
            f"packet capture failed ({exc}). pcapd is a developer service: on iOS 17+ it needs "
            "`sudo pymobiledevice3 remote tunneld` and Developer Mode."
        ) from exc

    pcap_path = run.path("capture/capture.pcapng")
    write_pcapng(pcap_path, captured)
    run.append_jsonl("capture/packets.jsonl", index)
    run.record("pcap", "capture/capture.pcapng", packets=len(captured), process=process)
    run.record("pcap-index", "capture/packets.jsonl", packets=len(index))
    return {
        "packets": len(captured),
        "path": str(pcap_path),
        "seconds": seconds,
        "bytes": sum(len(data) for _, _, data in captured),
    }


def _linktype_for(frame: bytes) -> int:
    """pcapd hands back either Ethernet frames or bare IP packets."""
    if not frame:
        return 1
    if len(frame) >= 14:
        ethertype = int.from_bytes(frame[12:14], "big")
        if ethertype in (0x0800, 0x86DD) or ethertype == 0x8100:
            return 1
    first = frame[0] >> 4
    if first in (4, 6):
        return 101  # LINKTYPE_RAW
    return 1


# ----------------------------------------------------------------------
# backups
# ----------------------------------------------------------------------
def make_backup(
    device: Device,
    run: Run,
    *,
    password: str = "",
    full: bool = True,
) -> dict:
    """Run a local (optionally encrypted) iTunes-style backup into the run."""
    from pymobiledevice3.services.mobilebackup2 import Mobilebackup2Service

    destination = run.path("backup/.keep").parent
    progress: dict[str, float] = {"percent": 0.0}

    def _progress(info: Any) -> None:
        # mobilebackup2 reports either a percentage or a fully-formed status dict.
        value = getattr(info, "percent", None)
        if value is None and isinstance(info, dict):
            value = info.get("percent") or info.get("PercentComplete")
        if isinstance(value, (int, float)):
            progress["percent"] = float(value)

    async def _backup() -> None:
        async with Mobilebackup2Service(device.client) as service:
            await service.backup(
                full=full,
                backup_directory=str(destination),
                password=password,
                progress_callback=_progress,
            )

    try:
        device.run(_backup())
    except Exception as exc:  # noqa: BLE001
        raise DeviceError(
            f"backup failed ({exc}). Check that the phone is unlocked, has free space, and that "
            "the password (if any) matches the existing backup encryption password."
        ) from exc

    manifests = sorted(destination.rglob("Manifest.db"))
    if not manifests:
        raise DeviceError(f"backup finished but no Manifest.db under {destination}")
    manifest = manifests[0]
    run.record(
        "backup",
        str(manifest.relative_to(run.root)),
        encrypted=bool(password),
        full=full,
        bytes=sum(p.stat().st_size for p in destination.rglob("*") if p.is_file()),
    )
    return {
        "path": str(destination),
        "manifest": str(manifest),
        "encrypted": bool(password),
        "bytes": sum(p.stat().st_size for p in destination.rglob("*") if p.is_file()),
    }


# ----------------------------------------------------------------------
# configuration profiles
# ----------------------------------------------------------------------
def list_profiles(device: Device, run: Run) -> dict:
    """Installed configuration profiles / MDM enrolment, as the device sees them."""
    from pymobiledevice3.services.mobile_config import MobileConfigService

    async def _fetch() -> dict:
        async with MobileConfigService(device.client) as service:
            return await service.get_profile_list()

    try:
        payload = device.run(_fetch())
    except Exception as exc:  # noqa: BLE001
        raise DeviceError(f"profile list failed: {exc}") from exc

    run.write_json("profiles/installed.json", payload)
    run.record("profiles", "profiles/installed.json", count=len(payload.get("ProfileMetadata") or {}))
    return payload


def describe_backup(result: dict) -> str:
    return (
        f"{result.get('path')} ({human_bytes(result.get('bytes'))}, "
        f"{'encrypted' if result.get('encrypted') else 'unencrypted'})"
    )


def progress_line(label: str, percent: float) -> str:
    return f"{label} {ui.bar(int(percent), 100)} {percent:5.1f}%"
