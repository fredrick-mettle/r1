"""Configuration-profile inspection.

A profile is where an iPhone's trust is genuinely transferable: a root CA, an
MDM enrolment, a VPN or a global proxy all let whoever signed the profile see
or change traffic.  Auditing them is cheap and worth doing on any device you
carry.
"""

from __future__ import annotations

import plistlib
from pathlib import Path
from typing import Any

#: payload type -> (severity, explanation)
RISK_RULES: dict[str, tuple[str, str]] = {
    "com.apple.security.root": (
        "critical",
        "installs a root certificate authority: its holder can impersonate any TLS site",
    ),
    "com.apple.security.pkcs12": (
        "high",
        "installs an identity including a private key",
    ),
    "com.apple.mdm": (
        "critical",
        "MDM enrolment: remote configuration, app installation, queries, remote wipe",
    ),
    "com.apple.mdm.bootstraptoken": ("high", "MDM bootstrap token escrow"),
    "com.apple.mdm.DeviceLock": ("info", "passcode/lock policy"),
    "com.apple.security.FDERecoveryKeyEscrow": ("high", "escrows the device recovery key"),
    "com.apple.vpn.managed": ("high", "VPN configuration: traffic can be redirected"),
    "com.apple.proxy.http.global": ("high", "global HTTP proxy: all traffic can be intercepted"),
    "com.apple.dnsSettings.managed": ("medium", "DNS settings: name resolution can be redirected"),
    "com.apple.wifi.managed": ("medium", "Wi-Fi config incl. proxies and trusted certificates"),
    "com.apple.applicationaccess": ("info", "restriction policy"),
    "com.apple.safari.proxy": ("medium", "Safari proxy settings"),
    "com.apple.Safari": ("low", "Safari preferences (autofill, CA trust)"),
    "com.apple.webClip.managed": ("low", "installs a home-screen web app"),
    "com.apple.airplay.security": ("medium", "AirPlay trust settings"),
    "com.apple.MDM.HardwareBound": ("info", "hardware-bound MDM key"),
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class ProfileError(ValueError):
    """The profile cannot be parsed without an extra step."""


def load(path: str | Path) -> dict:
    path = Path(path)
    data = path.read_bytes()
    stripped = data.lstrip()
    if stripped.startswith(b"bplist") or stripped.startswith(b"<?xml") or stripped.startswith(b"<plist"):
        try:
            obj = plistlib.loads(data)
        except Exception as exc:  # noqa: BLE001
            raise ProfileError(f"{path.name}: invalid plist ({exc})") from exc
        if not isinstance(obj, dict):
            raise ProfileError(f"{path.name}: profile root is not a dictionary")
        return obj
    if stripped.startswith(b"-----BEGIN") or stripped.startswith(b"0"):
        raise ProfileError(
            f"{path.name}: CMS/PKCS#7-signed profile. Extract the payload first:\n"
            f"  openssl smime -verify -noverify -inform der -in {path.name} -out payload.plist"
        )
    raise ProfileError(f"{path.name}: not a property list")


def _label(payload: dict) -> str:
    return str(
        payload.get("PayloadDisplayName") or payload.get("PayloadIdentifier") or payload.get("PayloadType") or "payload"
    )


def _walk(payloads: Any, out: list[dict], depth: int = 0) -> None:
    if not isinstance(payloads, list):
        return
    for payload in payloads:
        if not isinstance(payload, dict):
            continue
        payload_type = str(payload.get("PayloadType", ""))
        rule = RISK_RULES.get(payload_type)
        entry = {
            "type": payload_type,
            "identifier": str(payload.get("PayloadIdentifier", "")),
            "label": _label(payload),
            "severity": rule[0] if rule else "info",
            "risk": rule[1] if rule else "",
            "details": {
                key: value
                for key, value in payload.items()
                if key
                in {
                    "ServerURL",
                    "CheckInURL",
                    "Topic",
                    "PayloadOrganization",
                    "ProxyPACURL",
                    "ProxyServer",
                    "ProxyServerPort",
                    "DNSName",
                    "SSID_STR",
                    "HIDDEN_NETWORK",
                    "EncryptionType",
                    "UserName",
                }
            },
            "depth": depth,
        }
        if payload_type == "com.apple.security.root":
            entry["details"]["has_certificate"] = bool(payload.get("PayloadContent"))
        out.append(entry)
        _walk(payload.get("PayloadContent"), out, depth + 1)


def audit(data: dict, *, name: str = "profile") -> dict:
    payloads: list[dict] = []
    _walk(data.get("PayloadContent"), payloads)

    severities = [entry["severity"] for entry in payloads] or ["info"]
    worst = min(severities, key=lambda severity: SEVERITY_ORDER.get(severity, 9))
    risky = [entry for entry in payloads if entry["severity"] in {"critical", "high", "medium"}]
    risky.sort(key=lambda entry: SEVERITY_ORDER.get(entry["severity"], 9))

    return {
        "name": name,
        "identifier": str(data.get("PayloadIdentifier", "")),
        "display_name": str(data.get("PayloadDisplayName", "") or data.get("PayloadDescription", "")),
        "organization": str(data.get("PayloadOrganization", "")),
        "uuid": str(data.get("PayloadUUID", "")),
        "removal_disallowed": bool(data.get("PayloadRemovalDisallowed", False)),
        "expires": str(data.get("PayloadExpirationDate", "")),
        "scope": str(data.get("PayloadScope", "")),
        "severity": worst,
        "payloads": payloads,
        "risks": risky,
        "summary": _summary(payloads, data),
    }


def _summary(payloads: list[dict], data: dict) -> list[str]:
    lines: list[str] = []
    if data.get("PayloadRemovalDisallowed"):
        lines.append("profile cannot be removed from Settings (supervised or forced enrolment)")
    for entry in payloads:
        if entry["severity"] in {"critical", "high"}:
            lines.append(f"{entry['type']}: {entry['risk']}")
    if not lines:
        lines.append("no high-impact payloads found")
    return lines


def audit_installed(profile_list: dict) -> dict:
    """Audit the ``GetProfileList`` response from com.apple.mobile.MCInstall."""
    metadata = profile_list.get("ProfileMetadata") or {}
    rows = []
    highest = "info"
    for identifier, meta in sorted(metadata.items()):
        if not isinstance(meta, dict):
            continue
        types = meta.get("PayloadTypes") or meta.get("PayloadType") or []
        if isinstance(types, str):
            types = [types]
        severity = "info"
        reasons = []
        for payload_type in types:
            rule = RISK_RULES.get(str(payload_type))
            if rule:
                reasons.append(f"{payload_type}: {rule[1]}")
                if SEVERITY_ORDER[rule[0]] < SEVERITY_ORDER[severity]:
                    severity = rule[0]
        rows.append(
            {
                "identifier": identifier,
                "name": str(meta.get("PayloadDisplayName", "") or meta.get("PayloadDescription", "")),
                "organization": str(meta.get("PayloadOrganization", "")),
                "types": [str(item) for item in types],
                "removal_disallowed": bool(meta.get("PayloadRemovalDisallowed", False)),
                "install_date": str(meta.get("InstallDate", "")),
                "severity": severity,
                "reasons": reasons,
            }
        )
        if SEVERITY_ORDER[severity] < SEVERITY_ORDER[highest]:
            highest = severity
    rows.sort(key=lambda row: SEVERITY_ORDER.get(row["severity"], 9))
    return {
        "count": len(rows),
        "severity": highest,
        "profiles": rows,
        "has_mdm": any("com.apple.mdm" in row["types"] for row in rows),
    }
