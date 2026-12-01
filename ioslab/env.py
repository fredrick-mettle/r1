"""Environment checks: answer "can this machine talk to the phone, and how".

Nothing here mutates the device.  Every check is read-only and degrades to a
warning when an optional tool is absent.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import os
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from . import ui

OK = "ok"
WARN = "warn"
FAIL = "fail"
INFO = "info"


@dataclass
class Check:
    name: str
    status: str
    detail: str
    hint: str = ""

    @property
    def ok(self) -> bool:
        return self.status in {OK, INFO}


def _connect_host_port(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _connect_unix(path: str, timeout: float = 0.5) -> bool:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(path)
            return True
    except OSError:
        return False


def check_python() -> Check:
    version = ".".join(str(part) for part in sys.version_info[:3])
    minimum = (3, 10)
    if tuple(sys.version_info[:2]) >= minimum:
        return Check("python", OK, version)
    return Check("python", FAIL, version, "ioslab needs Python 3.10 or newer")


def check_pymobiledevice3() -> Check:
    try:
        from importlib.metadata import version

        dist_version = version("pymobiledevice3")
    except Exception:  # noqa: BLE001 - any import/metadata failure means "not usable"
        return Check(
            "pymobiledevice3",
            FAIL,
            "not installed",
            "pip install 'ioslab[device]'  (or: pip install pymobiledevice3)",
        )

    try:
        import pymobiledevice3  # noqa: F401
    except Exception as exc:  # noqa: BLE001
        return Check("pymobiledevice3", FAIL, f"{dist_version} (import failed: {exc})")
    return Check("pymobiledevice3", OK, dist_version)


def check_usbmuxd() -> Check:
    """usbmuxd is the daemon that multiplexes USB connections to iOS devices."""
    unix_socket = os.environ.get("USBMUXD_SOCKET_ADDRESS", "/var/run/usbmuxd")
    if unix_socket.startswith("/") and Path(unix_socket).exists():
        return Check("usbmuxd", OK if _connect_unix(unix_socket) else WARN, unix_socket)
    if _connect_host_port("127.0.0.1", 27015):
        return Check("usbmuxd", OK, "tcp 127.0.0.1:27015")
    hint = (
        "Linux: install and start usbmuxd (`sudo systemctl enable --now usbmuxd`). "
        "macOS ships it, check `launchctl list | grep usbmuxd`."
    )
    return Check("usbmuxd", FAIL, "not reachable", hint)


def list_devices() -> list[dict]:
    """Return usbmux device records; empty list when the library is absent."""
    try:
        from pymobiledevice3.usbmux import list_devices as pmd3_list_devices
    except Exception:  # noqa: BLE001
        return []
    try:
        result = pmd3_list_devices()
        if inspect.isawaitable(result):
            result = asyncio.run(result)
        return list(result or [])
    except Exception:  # noqa: BLE001
        return []


def _pick(devices: list[dict], udid: str | None) -> dict | None:
    if not devices:
        return None
    if udid:
        for device in devices:
            if device.get("SerialNumber") == udid or device.get("UniqueDeviceID") == udid:
                return device
        return None
    return devices[0]


def check_device(udid: str | None = None) -> tuple[Check, dict | None]:
    devices = list_devices()
    if not devices:
        return (
            Check(
                "device",
                FAIL,
                "none attached",
                "connect the iPhone by cable, unlock it, tap Trust. "
                "iOS 16+ also needs Settings > Privacy & Security > Developer Mode.",
            ),
            None,
        )
    if udid:
        device = _pick(devices, udid)
        if device is None:
            found = ", ".join(d.get("SerialNumber", "?") for d in devices)
            return Check("device", FAIL, f"{udid} not found (seen: {found})"), None
        return Check("device", OK, f"{device.get('SerialNumber')} via usbmux"), device
    if len(devices) > 1:
        found = ", ".join(d.get("SerialNumber", "?") for d in devices)
        return Check("device", WARN, f"{len(devices)} attached, using first ({found})"), devices[0]
    return Check("device", OK, f"{devices[0].get('SerialNumber')} via usbmux"), devices[0]


async def _probe_lockdown(udid: str | None) -> tuple[dict, bool | None]:
    from pymobiledevice3.lockdown import create_using_usbmux

    client = await create_using_usbmux(serial=udid, autopair=False)
    try:
        values = await client.get_value()
        if not isinstance(values, dict):
            values = {}
        try:
            developer_mode = bool(await client.get_developer_mode_status())
        except Exception:  # noqa: BLE001
            developer_mode = None
        return values, developer_mode
    finally:
        with contextlib.suppress(Exception):
            await client.close()


def check_pairing(udid: str | None = None) -> tuple[Check, Check]:
    """Pairing plus developer-mode status, from a single lockdown session."""
    try:
        from pymobiledevice3.lockdown import create_using_usbmux  # noqa: F401
    except Exception:  # noqa: BLE001
        skipped = Check("pairing", WARN, "skipped (pymobiledevice3 missing)")
        return skipped, Check("developer mode", WARN, "skipped (pymobiledevice3 missing)")

    try:
        values, developer_mode = asyncio.run(_probe_lockdown(udid))
    except Exception as exc:  # noqa: BLE001
        pairing = Check(
            "pairing",
            FAIL,
            f"{type(exc).__name__}: {exc}",
            "unlock the phone and tap Trust; if it still fails: `pymobiledevice3 lockdown pair`",
        )
        return pairing, Check("developer mode", WARN, "unknown until pairing works")

    version = values.get("ProductVersion", "?")
    product = values.get("ProductType", "?")
    build = values.get("BuildVersion", "?")
    pairing = Check("pairing", OK, f"{product} iOS {version} ({build})")

    if developer_mode is True:
        return pairing, Check("developer mode", OK, "enabled")
    if developer_mode is False:
        return pairing, Check(
            "developer mode",
            WARN,
            "disabled",
            "Settings > Privacy & Security > Developer Mode - needed for dvt/debugserver, "
            "not for syslog, crash reports or backups",
        )
    return pairing, Check("developer mode", WARN, "unknown")


def check_tunneld() -> Check:
    """iOS 17+ developer services need the tunneld daemon."""
    address = os.environ.get("IOSLAB_TUNNELD", "127.0.0.1:49151")
    host, _, port_text = address.partition(":")
    try:
        port = int(port_text or "49151")
    except ValueError:
        return Check("tunneld", WARN, f"bad IOSLAB_TUNNELD={address!r}")
    if _connect_host_port(host, port):
        return Check("tunneld", OK, address)
    return Check(
        "tunneld",
        WARN,
        f"not listening on {address}",
        "`sudo pymobiledevice3 remote tunneld` in a second terminal - required for dvt, "
        "webinspector and process-attributed packet capture on iOS 17+",
    )


def check_helpers() -> Check:
    wanted = ["xcrun", "ideviceinfo", "idevicecrashreport", "tshark", "openssl"]
    found = {binary: shutil.which(binary) for binary in wanted}
    present = [name for name, path in found.items() if path]
    if not present:
        return Check("host tools", WARN, "none of " + ", ".join(wanted))
    return Check("host tools", INFO, ", ".join(present))


def check_workspace(runs_dir: Path) -> Check:
    target = Path(runs_dir)
    try:
        target.mkdir(parents=True, exist_ok=True)
        probe = target / ".ioslab-write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
    except OSError as exc:
        return Check("runs dir", FAIL, f"{target}: {exc}", "pass --runs-dir to a writable path")
    usage = shutil.disk_usage(target)
    free_gib = usage.free / 1024**3
    status = OK if free_gib >= 1 else WARN
    return Check("runs dir", status, f"{target.resolve()} ({free_gib:.1f} GiB free)")


def doctor(udid: str | None = None, runs_dir: Path = Path("runs")) -> list[Check]:
    checks = [check_python(), check_pymobiledevice3(), check_usbmuxd()]
    device_check, device = check_device(udid)
    checks.append(device_check)
    if device is not None:
        checks.extend([*check_pairing(udid), check_tunneld()])
    checks.extend([check_helpers(), check_workspace(runs_dir)])
    return checks


def render(checks: list[Check]) -> str:
    rows = [(ui.STATUS_GLYPH.get(check.status, check.status), check.name, check.detail) for check in checks]
    text = ui.table(["", "check", "detail"], rows)
    hints = [check for check in checks if check.hint and check.status in {WARN, FAIL}]
    if hints:
        text += "\n\nnext steps:\n"
        text += "\n".join(f"  - {check.name}: {check.hint}" for check in hints)
    return text


def exit_code(checks: list[Check]) -> int:
    return 1 if any(check.status == FAIL for check in checks) else 0


def run(cmd: list[str], *, timeout: float = 5.0) -> tuple[int, str]:
    """Run a host binary, returning (exit code, combined output)."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
