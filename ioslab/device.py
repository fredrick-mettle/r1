"""Device connection layer.

Only this module (and :mod:`ioslab.collect`) import ``pymobiledevice3``.  It is
an optional dependency: everything that analyses files works without it, and
imports here are lazy so the CLI still starts on a laptop with no USB stack.

Transports:

``usbmux``
    Lockdown over USB (or Wi-Fi, if the device is paired for it).  Enough for
    syslog, crash reports, sysdiagnose, backups and profiles.

``tunnel``
    The iOS 17+ developer tunnel.  Required for services behind the
    developer-mode trust boundary (DVT, web inspector, process-attributed
    packet capture).  Needs ``sudo pymobiledevice3 remote tunneld`` running.

pymobiledevice3 11.x is asyncio-native, so this module owns one private event
loop per connection and exposes a small synchronous surface to the rest of the
tool.  The loop must outlive the client: its sockets are bound to it.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
from collections.abc import Coroutine
from dataclasses import dataclass, field
from typing import Any, TypeVar

T = TypeVar("T")

INSTALL_HINT = "pip install 'ioslab[device]'"


class DeviceError(RuntimeError):
    """Any device-side failure, with an actionable message."""


class DeviceUnavailable(DeviceError):
    """No usable device / pairing / tunnel."""


def _require_pmd3() -> Any:
    try:
        import pymobiledevice3
    except Exception as exc:  # noqa: BLE001
        raise DeviceUnavailable(f"pymobiledevice3 is not importable ({exc}). {INSTALL_HINT}") from exc
    return pymobiledevice3


def short_udid(udid: str | None) -> str:
    """Stable, non-reversible device tag so reports can be shared."""
    if not udid:
        return "unknown"
    return "dev-" + hashlib.sha256(udid.encode()).hexdigest()[:10]


@dataclass
class DeviceInfo:
    udid: str
    name: str = ""
    product_type: str = ""
    hardware_model: str = ""
    ios_version: str = ""
    build: str = ""
    developer_mode: bool | None = None
    transport: str = "usbmux"
    extra: dict = field(default_factory=dict)

    def public(self, reveal: bool = False) -> dict:
        """Serialisable form; the UDID is hashed unless ``reveal`` is set."""
        data: dict[str, Any] = {
            "device_tag": short_udid(self.udid),
            "name": self.name,
            "product_type": self.product_type,
            "hardware_model": self.hardware_model,
            "ios_version": self.ios_version,
            "build": self.build,
            "developer_mode": self.developer_mode,
            "transport": self.transport,
        }
        if reveal:
            data["udid"] = self.udid
        return data

    def describe(self) -> str:
        bits = [self.product_type or "?", f"iOS {self.ios_version or '?'}"]
        if self.build:
            bits.append(f"({self.build})")
        if self.name:
            bits.append(f'"{self.name}"')
        return " ".join(bits)


class Device:
    """A connected device: a pmd3 client plus the loop that owns its sockets."""

    def __init__(self, client: Any, udid: str, transport: str = "usbmux", loop: Any = None) -> None:
        self.client = client
        self.udid = udid
        self.transport = transport
        self.loop = loop or asyncio.new_event_loop()
        self._info: DeviceInfo | None = None

    # -- event loop plumbing -------------------------------------------
    def run(self, coro: Coroutine[Any, Any, T]) -> T:
        """Run a coroutine on this device's private loop."""
        if self.loop.is_closed():
            raise DeviceError("device connection is closed")
        try:
            return self.loop.run_until_complete(coro)
        except asyncio.CancelledError as exc:  # pragma: no cover - device vanished
            raise DeviceUnavailable(f"connection cancelled: {exc}") from exc

    # -- construction --------------------------------------------------
    @classmethod
    def connect(cls, udid: str | None = None, *, tunnel: bool = False) -> Device:
        _require_pmd3()
        loop = asyncio.new_event_loop()
        try:
            if tunnel:
                client, resolved = cls._open_tunnel(loop, udid)
                return cls(client, resolved, transport="tunnel", loop=loop)
            client, resolved = cls._open_usbmux(loop, udid)
            return cls(client, resolved, transport="usbmux", loop=loop)
        except Exception:
            loop.close()
            raise

    @staticmethod
    def _open_usbmux(loop: Any, udid: str | None) -> tuple[Any, str]:
        from pymobiledevice3.lockdown import create_using_usbmux

        async def _connect() -> Any:
            return await create_using_usbmux(serial=udid, autopair=True)

        try:
            client = loop.run_until_complete(_connect())
        except Exception as exc:  # noqa: BLE001
            raise DeviceUnavailable(_explain(exc)) from exc
        resolved = getattr(client, "identifier", None) or udid or ""
        return client, str(resolved)

    @staticmethod
    def _open_tunnel(loop: Any, udid: str | None) -> tuple[Any, str]:
        from pymobiledevice3.tunneld.api import get_tunneld_device_by_udid

        if not udid:
            raise DeviceUnavailable("--tunnel needs an explicit --udid (there is no interactive picker)")
        try:
            rsd = loop.run_until_complete(get_tunneld_device_by_udid(udid))
        except Exception as exc:  # noqa: BLE001
            raise DeviceUnavailable(
                f"tunnel lookup failed ({_explain(exc)}). Is `sudo pymobiledevice3 remote tunneld` running?"
            ) from exc
        if rsd is None:
            raise DeviceUnavailable(f"tunneld has no tunnel for {udid} (device asleep or unplugged?)")
        return rsd, udid

    # -- metadata ------------------------------------------------------
    @property
    def info(self) -> DeviceInfo:
        if self._info is None:
            self._info = self.run(self._read_info())
        return self._info

    async def _read_info(self) -> DeviceInfo:
        values: dict = {}
        try:
            fetched = await self.client.get_value()
            if isinstance(fetched, dict):
                values = fetched
        except Exception:  # noqa: BLE001 - fall back to per-key reads
            for key in ("DeviceName", "ProductType", "ProductVersion", "BuildVersion", "HardwareModel"):
                try:
                    values[key] = await self.client.get_value(key=key)
                except Exception:  # noqa: BLE001
                    continue

        info = DeviceInfo(
            udid=self.udid or str(values.get("UniqueDeviceID", "")),
            name=str(values.get("DeviceName", "") or ""),
            product_type=str(values.get("ProductType", "") or ""),
            hardware_model=str(values.get("HardwareModel", "") or ""),
            ios_version=str(values.get("ProductVersion", "") or ""),
            build=str(values.get("BuildVersion", "") or ""),
            transport=self.transport,
            extra={
                key: values.get(key)
                for key in ("CPUArchitecture", "ModelNumber", "RegionInfo", "TimeZone")
                if values.get(key) is not None
            },
        )
        info.developer_mode = await self._developer_mode()
        return info

    async def _developer_mode(self) -> bool | None:
        try:
            return bool(await self.client.get_developer_mode_status())
        except Exception:  # noqa: BLE001
            return None

    # -- apps ----------------------------------------------------------
    def apps(self) -> dict[str, dict]:
        try:
            return self.run(self._apps()) or {}
        except DeviceError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise DeviceError(f"app inventory failed: {_explain(exc)}") from exc

    async def _apps(self) -> dict[str, dict]:
        from pymobiledevice3.services.installation_proxy import InstallationProxyService

        async with InstallationProxyService(self.client) as proxy:
            return await proxy.get_apps(application_type="Any")

    # -- lifecycle -----------------------------------------------------
    def close(self) -> None:
        if not self.loop.is_closed():
            with contextlib.suppress(Exception):
                self.loop.run_until_complete(self.client.close())
            self.loop.close()

    def __enter__(self) -> Device:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Device(udid={short_udid(self.udid)}, transport={self.transport})"


def _explain(exc: Exception) -> str:
    text = str(exc)
    name = type(exc).__name__
    lowered = text.lower()
    if "notpaired" in lowered or ("pair" in lowered and "record" in lowered):
        return (
            f"{name}: device is not paired with this computer. Unlock it, tap Trust, "
            "then retry (or `pymobiledevice3 lockdown pair`)."
        )
    if "nodevice" in lowered or "no device" in lowered or "usbmux" in lowered:
        return f"{name}: {text} - is the phone plugged in, unlocked and trusted? Is usbmuxd up?"
    return f"{name}: {text}"


def backup_password(password_env: str | None = None) -> str:
    """Read the backup password from the environment, never from argv."""
    return os.environ.get(password_env or "IOSLAB_BACKUP_PASSWORD", "")


def runs_dir_from(path: str | os.PathLike) -> Any:
    from pathlib import Path

    return Path(path).expanduser()
