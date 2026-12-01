from __future__ import annotations

import pytest

from ioslab.analyze import backup
from tests.builders import make_backup


def test_audit_finds_sensitive_extractable_items(tmp_path):
    root = make_backup(tmp_path / "backup")

    payload = backup.audit(root)

    labels = {hit["label"]: hit for hit in payload["sensitive"]}
    assert "SMS / iMessage" in labels
    assert labels["SMS / iMessage"]["files"] == 2
    assert labels["SMS / iMessage"]["extractable"] == 1
    assert "Safari history" in labels
    assert "Photos" in labels
    assert payload["files"] == 7
    assert payload["extractable"] == 5
    assert payload["device"]["product_type"] == "iPhone17,1"
    assert payload["device"]["serial_suffix"] == "XXXX"


def test_unencrypted_note_explains_omissions(tmp_path):
    payload = backup.audit(make_backup(tmp_path / "backup", encrypted=False))

    assert payload["encrypted"] is False
    assert any("omits Health and Keychain" in note for note in payload["notes"])


def test_encrypted_backup_note(tmp_path):
    payload = backup.audit(make_backup(tmp_path / "backup", encrypted=True))

    assert payload["encrypted"] is True
    assert any("Keychain items are included" in note for note in payload["notes"])


def test_keychain_directory_detected(tmp_path):
    payload = backup.audit(make_backup(tmp_path / "backup", keychain=True))

    assert payload["keychain"]["present"] is True
    assert "KeychainBackup.plist" in payload["keychain"]["files"]


def test_top_domains_and_flags(tmp_path):
    payload = backup.audit(make_backup(tmp_path / "backup"))

    domains = {row["domain"] for row in payload["top_domains"]}
    assert "HomeDomain" in domains
    assert "AppDomain-com.example.app" in domains
    assert payload["flags_histogram"]


def test_accepts_manifest_db_path_directly(tmp_path):
    root = make_backup(tmp_path / "backup")

    payload = backup.audit(root / "Manifest.db")

    assert payload["files"] == 7


def test_missing_manifest_raises(tmp_path):
    (tmp_path / "empty").mkdir()

    with pytest.raises(backup.BackupError):
        backup.audit(tmp_path / "empty")


def test_find_sensitive_filters(tmp_path):
    payload = backup.audit(make_backup(tmp_path / "backup"))

    extractable = list(backup.find_sensitive(payload))
    everything = list(backup.find_sensitive(payload, only_extractable=False))

    assert extractable
    assert len(everything) >= len(extractable)
