from __future__ import annotations

import pytest

from ioslab.device import Device, DeviceError, DeviceInfo, DeviceUnavailable, short_udid


def test_short_udid_is_stable_and_not_the_udid():
    udid = "00008110-000A1B2C3D4E5F6G"

    tag = short_udid(udid)

    assert tag == short_udid(udid)
    assert tag.startswith("dev-")
    assert udid not in tag
    assert tag != short_udid("00008110-000A1B2C3D4E5F6H")


def test_short_udid_handles_missing():
    assert short_udid(None) == "unknown"


def test_device_info_hides_udid_unless_revealed():
    info = DeviceInfo(udid="abc-123", product_type="iPhone17,1", ios_version="18.7.2", build="22H124")

    public = info.public()
    revealed = info.public(reveal=True)

    assert "udid" not in public
    assert public["device_tag"] == short_udid("abc-123")
    assert revealed["udid"] == "abc-123"
    assert info.describe() == "iPhone17,1 iOS 18.7.2 (22H124)"


def test_connect_without_a_device_fails_cleanly():
    # Works with or without the optional extra: both paths raise DeviceUnavailable.
    with pytest.raises(DeviceUnavailable):
        Device.connect("deadbeef-not-a-device")


def test_device_error_hierarchy_supports_the_cli():
    assert issubclass(DeviceUnavailable, DeviceError)
