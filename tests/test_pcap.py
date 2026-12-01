from __future__ import annotations

import pytest

from ioslab.analyze import pcap
from tests.builders import dns_frame, ipv4, pcap_bytes, tls_client_hello, tls_frame, udp


def test_pcapng_roundtrip_keeps_frames_and_linktypes(tmp_path):
    frames = [(1000.5, 1, dns_frame()), (1001.25, 101, ipv4("10.0.0.2", "10.0.0.1", 17, b"x" * 8))]

    path = tmp_path / "capture.pcapng"
    written = pcap.write_pcapng(path, frames)
    records = list(pcap.read_records(path))

    assert written == 2
    assert [record.linktype for record in records] == [1, 101]
    assert records[0].data == frames[0][2]
    assert records[0].ts == pytest.approx(1000.5, abs=1e-5)
    assert records[1].ts == pytest.approx(1001.25, abs=1e-5)


def test_decode_dns_query(tmp_path):
    path = tmp_path / "dns.pcapng"
    pcap.write_pcapng(path, [(1.0, 1, dns_frame(name="apple.com"))])

    decoded = pcap.decode(next(iter(pcap.read_records(path))))

    assert decoded is not None
    assert decoded.proto == "UDP"
    assert decoded.dport == 53
    assert decoded.dns == "apple.com"
    assert decoded.dst == "192.168.1.1"


def test_decode_tls_sni(tmp_path):
    path = tmp_path / "tls.pcapng"
    pcap.write_pcapng(path, [(1.0, 1, tls_frame(sni="gateway.icloud.com"))])

    decoded = pcap.decode(next(iter(pcap.read_records(path))))

    assert decoded is not None
    assert decoded.proto == "TCP"
    assert decoded.dport == 443
    assert decoded.sni == "gateway.icloud.com"


def test_tls_sni_handles_garbage():
    assert pcap.tls_sni(b"") is None
    assert pcap.tls_sni(b"\x16\x03\x01\x00\x05\x01junk") is None
    assert pcap.tls_sni(b"\x17\x03\x03\x00\x01\x00") is None


def test_analyze_attributes_processes_and_cleartext(tmp_path):
    path = tmp_path / "capture.pcapng"
    frames = [
        (1.0, 1, dns_frame(name="example.com")),
        (1.1, 1, tls_frame(sni="example.com")),
        (1.2, 1, dns_frame(name="telemetry.example.net", dst="192.168.1.1")),
    ]
    pcap.write_pcapng(path, frames)
    attribution = [
        {"i": 1, "comm": "mDNSResponder", "pid": 100},
        {"i": 2, "comm": "Safari", "pid": 200},
        {"i": 3, "comm": "mDNSResponder", "pid": 100},
    ]

    payload = pcap.analyze(path, attribution=attribution)

    assert payload["packets"] == 3
    assert "example.com" in payload["dns_names"]
    assert "example.com" in payload["tls_names"]
    assert payload["flows"][0]["processes"]
    assert any(entry["protocol"] == "dns" for entry in payload["cleartext"])
    hosts = {entry["host"]: entry for entry in payload["hosts"]}
    assert "mDNSResponder" in hosts["192.168.1.1"]["processes"]
    assert "telemetry.example.net" in hosts["192.168.1.1"]["dns"]


def test_reads_classic_pcap(tmp_path):
    path = tmp_path / "classic.pcap"
    path.write_bytes(pcap_bytes([dns_frame(), tls_frame()]))

    payload = pcap.analyze(path)

    assert payload["packets"] == 2
    assert payload["undecoded"] == 0
    assert payload["cleartext"]


def test_handles_vlan_and_raw_ip(tmp_path):
    vlan = (
        b"\xaa" * 6
        + b"\xbb" * 6
        + b"\x81\x00\x00\x64\x08\x00"
        + ipv4("10.0.0.2", "10.0.0.1", 17, udp(5353, 53, b"\x00" * 20))
    )
    path = tmp_path / "mixed.pcapng"
    pcap.write_pcapng(path, [(1.0, 1, vlan), (2.0, 101, ipv4("10.0.0.3", "10.0.0.1", 6, b"\x00" * 24))])

    payload = pcap.analyze(path)

    assert payload["packets"] == 2
    assert payload["undecoded"] == 0


def test_rejects_non_pcap(tmp_path):
    path = tmp_path / "not.pcap"
    path.write_bytes(b"hello world, not a capture")

    with pytest.raises(pcap.PcapError):
        list(pcap.read_records(path))


def test_tls_client_hello_builder_is_parseable():
    hello = tls_client_hello("sni.example.org")
    assert hello[0] == 0x16
    assert b"sni.example.org" in hello
