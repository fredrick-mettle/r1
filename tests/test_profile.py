from __future__ import annotations

import pytest

from ioslab.analyze import profile
from tests.builders import mobileconfig


def test_root_ca_is_critical(tmp_path):
    path = tmp_path / "profile.mobileconfig"
    path.write_bytes(mobileconfig(with_root_ca=True, with_mdm=False))

    audited = profile.audit(profile.load(path), name=path.name)

    assert audited["severity"] == "critical"
    assert audited["payloads"][0]["type"] == "com.apple.security.root"
    assert any("root certificate authority" in line for line in audited["summary"])


def test_mdm_payload_is_critical(tmp_path):
    path = tmp_path / "mdm.mobileconfig"
    path.write_bytes(mobileconfig(with_root_ca=False, with_mdm=True))

    audited = profile.audit(profile.load(path))

    assert audited["severity"] == "critical"
    assert audited["payloads"][0]["details"]["ServerURL"] == "https://mdm.example.com/checkin"


def test_removal_disallowed_is_reported(tmp_path):
    path = tmp_path / "locked.mobileconfig"
    path.write_bytes(mobileconfig(with_root_ca=False, removal_disallowed=True))

    audited = profile.audit(profile.load(path))

    assert audited["removal_disallowed"] is True
    assert any("cannot be removed" in line for line in audited["summary"])


def test_benign_profile_is_not_alarming(tmp_path):
    path = tmp_path / "benign.mobileconfig"
    path.write_bytes(mobileconfig(with_root_ca=False, with_mdm=False))

    audited = profile.audit(profile.load(path))

    assert audited["severity"] == "info"
    assert audited["summary"] == ["no high-impact payloads found"]


def test_signed_profile_explains_how_to_extract(tmp_path):
    path = tmp_path / "signed.mobileconfig"
    path.write_bytes(b"\x30\x82\x01\x00" + b"\x00" * 32)

    with pytest.raises(profile.ProfileError) as excinfo:
        profile.load(path)

    assert "openssl smime-verify" in str(excinfo.value) or "openssl smime" in str(excinfo.value)


def test_audit_installed_metadata():
    payload = {
        "ProfileMetadata": {
            "com.example.mdm": {
                "PayloadDisplayName": "Fleet MDM",
                "PayloadOrganization": "Example Org",
                "PayloadTypes": ["com.apple.mdm"],
                "PayloadRemovalDisallowed": True,
            },
            "com.example.wifi": {
                "PayloadDisplayName": "Guest Wi-Fi",
                "PayloadTypes": ["com.apple.wifi.managed"],
            },
        },
        "Status": "Acknowledged",
    }

    audited = profile.audit_installed(payload)

    assert audited["count"] == 2
    assert audited["has_mdm"] is True
    assert audited["severity"] == "critical"
    assert audited["profiles"][0]["identifier"] == "com.example.mdm"
