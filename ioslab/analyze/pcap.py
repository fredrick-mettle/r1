"""Packet capture reading, writing and flow summarisation.

Reads both classic ``.pcap`` and ``.pcapng`` (pcapd through pymobiledevice3
writes pcapng; ``rvictl`` and Wireshark produce either).  Writes pcapng so that
Ethernet and raw-IP frames can coexist in one capture.

The interesting output is not the byte stream but the question "which process
talked to which host, in the clear or not".  pcapd tags every packet with the
originating pid/process, and :func:`analyze` joins that back onto the flows.
"""

from __future__ import annotations

import struct
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}

SHB_TYPE = 0x0A0D0D0A
IDB_TYPE = 0x00000001
EPB_TYPE = 0x00000006
SPB_TYPE = 0x00000003
OPT_ENDOFOPT = 0
OPT_IF_NAME = 2
OPT_SHB_USERAPPL = 4

CLEARTEXT_PORTS = {
    21: "ftp",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    161: "snmp",
    1883: "mqtt",
    5060: "sip",
    8080: "http-alt",
}


class PcapError(ValueError):
    """The file is not a pcap/pcapng we understand."""


@dataclass
class Record:
    index: int
    ts: float
    linktype: int
    data: bytes


@dataclass
class Decoded:
    index: int
    ts: float
    proto: str
    src: str
    dst: str
    sport: int
    dport: int
    payload_len: int
    sni: str | None = None
    dns: str | None = None


# ----------------------------------------------------------------------
# writing
# ----------------------------------------------------------------------
def _pad4(data: bytes) -> bytes:
    return data + b"\x00" * (-len(data) % 4)


def _option(code: int, value: bytes) -> bytes:
    return _pad4(struct.pack("<HH", code, len(value)) + value)


def write_pcapng(path: str | Path, packets: Iterable[tuple[float, int, bytes]]) -> int:
    """Write ``(timestamp, linktype, frame)`` triples as pcapng. Returns count."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    written = 0
    interfaces: dict[int, int] = {}

    def block(block_type: int, body: bytes) -> bytes:
        total = len(body) + 12
        return struct.pack("<II", block_type, total) + body + struct.pack("<I", total)

    with path.open("wb") as handle:
        shb_body = (
            struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
            + _option(OPT_SHB_USERAPPL, b"ioslab")
            + _option(OPT_ENDOFOPT, b"")
        )
        handle.write(block(SHB_TYPE, shb_body))

        for ts, linktype, data in packets:
            if linktype not in interfaces:
                interfaces[linktype] = len(interfaces)
                idb_body = (
                    struct.pack("<HHI", linktype, 0, 262144)
                    + _option(OPT_IF_NAME, b"ioslab" + str(linktype).encode())
                    + _option(OPT_ENDOFOPT, b"")
                )
                handle.write(block(IDB_TYPE, idb_body))

            micros = max(0, int(round(ts * 1_000_000)))
            epb_body = struct.pack(
                "<IIIII",
                interfaces[linktype],
                (micros >> 32) & 0xFFFFFFFF,
                micros & 0xFFFFFFFF,
                len(data),
                len(data),
            ) + _pad4(data)
            handle.write(block(EPB_TYPE, epb_body))
            written += 1

    return written


# ----------------------------------------------------------------------
# reading
# ----------------------------------------------------------------------
def read_records(path: str | Path) -> Iterator[Record]:
    path = Path(path)
    with path.open("rb") as handle:
        head = handle.read(4)
        handle.seek(0)
        if head in _PCAP_MAGICS:
            yield from _read_pcap(handle)
        elif head == b"\x0a\x0d\x0d\x0a":
            yield from _read_pcapng(handle)
        else:
            raise PcapError(f"{path.name}: not a pcap or pcapng file")


def _read_pcap(handle) -> Iterator[Record]:
    header = handle.read(24)
    if len(header) < 24:
        raise PcapError("truncated pcap header")
    magic = header[:4]
    endian, scale = _PCAP_MAGICS[magic]
    linktype = struct.unpack(endian + "I", header[20:24])[0]
    snaplen_note = struct.unpack(endian + "I", header[16:20])[0]  # noqa: F841 - kept for clarity
    index = 0
    while True:
        record_header = handle.read(16)
        if len(record_header) < 16:
            return
        ts_sec, ts_frac, incl_len, _orig_len = struct.unpack(endian + "IIII", record_header)
        data = handle.read(incl_len)
        if len(data) < incl_len:
            return
        index += 1
        yield Record(index, ts_sec + ts_frac / scale, linktype, data)


def _read_pcapng(handle) -> Iterator[Record]:
    endian = "<"
    interfaces: list[int] = []
    index = 0
    while True:
        header = handle.read(8)
        if len(header) < 8:
            return
        raw_type = header[:4]
        if raw_type == b"\x0a\x0d\x0d\x0a":
            block_type = SHB_TYPE
            total = struct.unpack("<I", header[4:8])[0]
        else:
            block_type, total = struct.unpack(endian + "II", header)
        if total < 12 or total > 64 * 1024 * 1024:
            raise PcapError(f"implausible pcapng block length {total}")
        body = handle.read(total - 12)
        if len(body) < total - 12:
            return
        handle.read(4)  # trailing total length

        if block_type == SHB_TYPE:
            if body[:4] == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif body[:4] == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            interfaces = []
            continue

        if block_type == IDB_TYPE:
            linktype = struct.unpack(endian + "H", body[:2])[0]
            interfaces.append(linktype)
            continue

        if block_type == EPB_TYPE:
            iface_id, ts_high, ts_low, cap_len, _orig = struct.unpack(endian + "IIIII", body[:20])
            linktype = interfaces[iface_id] if iface_id < len(interfaces) else LINKTYPE_ETHERNET
            data = body[20 : 20 + cap_len]
            index += 1
            yield Record(index, ((ts_high << 32) | ts_low) / 1_000_000, linktype, data)
            continue

        if block_type == SPB_TYPE:
            orig_len = struct.unpack(endian + "I", body[:4])[0]
            linktype = interfaces[0] if interfaces else LINKTYPE_ETHERNET
            index += 1
            yield Record(index, 0.0, linktype, body[4 : 4 + orig_len])
            continue


# ----------------------------------------------------------------------
# decoding
# ----------------------------------------------------------------------
def _ip_payload(frame: bytes, linktype: int) -> bytes | None:
    if linktype == LINKTYPE_ETHERNET:
        if len(frame) < 14:
            return None
        ethertype = int.from_bytes(frame[12:14], "big")
        offset = 14
        while ethertype == 0x8100 and len(frame) >= offset + 4:  # VLAN tags
            ethertype = int.from_bytes(frame[offset + 2 : offset + 4], "big")
            offset += 4
        if ethertype not in (0x0800, 0x86DD):
            return None
        return frame[offset:]
    if linktype == LINKTYPE_RAW:
        return frame
    if linktype == LINKTYPE_NULL:
        return frame[4:] if len(frame) > 4 else None
    if linktype == LINKTYPE_LINUX_SLL:
        if len(frame) < 16:
            return None
        proto = int.from_bytes(frame[14:16], "big")
        if proto not in (0x0800, 0x86DD):
            return None
        return frame[16:]
    return None


def decode(record: Record) -> Decoded | None:
    """Decode one record into a flow key, extracting SNI and DNS names."""
    ip = _ip_payload(record.data, record.linktype)
    if not ip:
        return None
    version = ip[0] >> 4

    if version == 4:
        if len(ip) < 20:
            return None
        ihl = (ip[0] & 0x0F) * 4
        if ihl < 20 or len(ip) < ihl:
            return None
        protocol = ip[9]
        src = ".".join(str(byte) for byte in ip[12:16])
        dst = ".".join(str(byte) for byte in ip[16:20])
        total_len = int.from_bytes(ip[2:4], "big") or len(ip)
        payload = ip[ihl:total_len]
        fragment_offset = int.from_bytes(ip[6:8], "big") & 0x1FFF
        if fragment_offset:
            payload = b""
    elif version == 6:
        if len(ip) < 40:
            return None
        protocol = ip[6]
        src = _ipv6(ip[8:24])
        dst = _ipv6(ip[24:40])
        payload = ip[40:]
        # Walk a couple of extension headers, but do not go hunting.
        for _ in range(4):
            if protocol in (0, 43, 60) and len(payload) >= 8:
                protocol = payload[0]
                length = (payload[1] + 1) * 8
                payload = payload[length:]
            else:
                break
    else:
        return None

    sport = dport = 0
    proto = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}.get(protocol, f"IP/{protocol}")
    if protocol in (6, 17) and len(payload) >= 4:
        sport = int.from_bytes(payload[0:2], "big")
        dport = int.from_bytes(payload[2:4], "big")

    sni = dns = None
    if protocol == 6 and len(payload) >= 20:
        data_offset = (payload[12] >> 4) * 4
        if data_offset >= 20:
            segment = payload[data_offset:]
            if dport == 443 or sport == 443:
                sni = tls_sni(segment)
    elif protocol == 17 and len(payload) >= 8:
        datagram = payload[8:]
        if 53 in (sport, dport):
            dns = dns_qname(datagram)

    return Decoded(
        index=record.index,
        ts=record.ts,
        proto=proto,
        src=src,
        dst=dst,
        sport=sport,
        dport=dport,
        payload_len=len(payload),
        sni=sni,
        dns=dns,
    )


def _ipv6(raw: bytes) -> str:
    groups = [raw[i : i + 2].hex() for i in range(0, 16, 2)]
    text = ":".join(group.lstrip("0") or "0" for group in groups)
    return text


def tls_sni(payload: bytes) -> str | None:
    """Extract the SNI from a TLS ClientHello, or None (best effort, never raises)."""
    try:
        if len(payload) < 5 or payload[0] != 0x16:
            return None
        if payload[5] != 0x01:  # ClientHello
            return None
        pointer = 5 + 4  # record header + handshake header
        pointer += 2 + 32  # version + random
        session_id_len = payload[pointer]
        pointer += 1 + session_id_len
        cipher_len = int.from_bytes(payload[pointer : pointer + 2], "big")
        pointer += 2 + cipher_len
        compression_len = payload[pointer]
        pointer += 1 + compression_len
        if pointer + 2 > len(payload):
            return None
        extensions_len = int.from_bytes(payload[pointer : pointer + 2], "big")
        pointer += 2
        end = min(len(payload), pointer + extensions_len)
        while pointer + 4 <= end:
            ext_type = int.from_bytes(payload[pointer : pointer + 2], "big")
            ext_len = int.from_bytes(payload[pointer + 2 : pointer + 4], "big")
            pointer += 4
            if ext_type == 0x0000:
                name_len = int.from_bytes(payload[pointer + 3 : pointer + 5], "big")
                name = payload[pointer + 5 : pointer + 5 + name_len]
                return name.decode("ascii", "replace") if name else None
            pointer += ext_len
    except (IndexError, ValueError):
        return None
    return None


def dns_qname(payload: bytes) -> str | None:
    """Extract the first question name from a DNS query/response."""
    try:
        if len(payload) < 13:
            return None
        qdcount = int.from_bytes(payload[4:6], "big")
        if qdcount < 1:
            return None
        pointer = 12
        labels: list[str] = []
        while pointer < len(payload):
            length = payload[pointer]
            pointer += 1
            if length == 0:
                break
            if length & 0xC0:  # compression pointer: not valid in a question we care about
                return None
            labels.append(payload[pointer : pointer + length].decode("ascii", "replace"))
            pointer += length
            if len(labels) > 32:
                return None
        return ".".join(labels) or None
    except (IndexError, ValueError):
        return None


# ----------------------------------------------------------------------
# analysis
# ----------------------------------------------------------------------
@dataclass
class Flow:
    proto: str
    src: str
    sport: int
    dst: str
    dport: int
    packets: int = 0
    bytes: int = 0
    first: float = 0.0
    last: float = 0.0
    hosts: set[str] = None  # type: ignore[assignment]
    processes: set[str] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        self.hosts = set()
        self.processes = set()

    def key(self) -> tuple:
        return (self.proto, self.src, self.sport, self.dst, self.dport)

    def to_dict(self) -> dict:
        return {
            "proto": self.proto,
            "src": self.src,
            "sport": self.sport,
            "dst": self.dst,
            "dport": self.dport,
            "packets": self.packets,
            "bytes": self.bytes,
            "first": self.first,
            "last": self.last,
            "hosts": sorted(self.hosts),
            "processes": sorted(self.processes),
        }


def analyze(
    path: str | Path,
    *,
    attribution: Iterable[dict] | None = None,
    top: int = 40,
) -> dict:
    """Summarise a capture into flows, hosts, ports and cleartext findings."""
    process_by_packet: dict[int, str] = {}
    for entry in attribution or ():
        if not isinstance(entry, dict):
            continue
        index = entry.get("i")
        if isinstance(index, int):
            name = entry.get("comm") or entry.get("ecomm") or "?"
            process_by_packet[index] = str(name)

    flows: dict[tuple, Flow] = {}
    hosts: dict[str, dict] = {}
    port_counter: Counter[int] = Counter()
    sni_names: set[str] = set()
    dns_names: set[str] = set()
    total = 0
    total_bytes = 0
    undecoded = 0

    for record in read_records(path):
        total += 1
        total_bytes += len(record.data)
        decoded = decode(record)
        if decoded is None:
            undecoded += 1
            continue

        process = process_by_packet.get(record.index)
        key = (decoded.proto, decoded.src, decoded.sport, decoded.dst, decoded.dport)
        flow = flows.get(key)
        if flow is None:
            flow = Flow(decoded.proto, decoded.src, decoded.sport, decoded.dst, decoded.dport)
            flow.first = decoded.ts
            flows[key] = flow
        flow.packets += 1
        flow.bytes += decoded.payload_len
        flow.last = max(flow.last, decoded.ts)
        if process:
            flow.processes.add(process)

        host_entry = hosts.setdefault(
            decoded.dst, {"host": decoded.dst, "packets": 0, "bytes": 0, "sni": set(), "dns": set(), "processes": set()}
        )
        host_entry["packets"] += 1
        host_entry["bytes"] += decoded.payload_len
        if process:
            host_entry["processes"].add(process)
        if decoded.sni:
            host_entry["sni"].add(decoded.sni)
            sni_names.add(decoded.sni)
            flow.hosts.add(decoded.sni)
        if decoded.dns:
            host_entry["dns"].add(decoded.dns)
            dns_names.add(decoded.dns)
            flow.hosts.add(decoded.dns)

        if decoded.proto in {"TCP", "UDP"}:
            port_counter[decoded.dport] += 1

    ordered_flows = sorted(flows.values(), key=lambda flow: -flow.bytes)
    cleartext = []
    for flow in ordered_flows:
        label = CLEARTEXT_PORTS.get(flow.dport) or CLEARTEXT_PORTS.get(flow.sport)
        if label and flow.bytes:
            cleartext.append(
                {
                    "protocol": label,
                    "dst": flow.dst,
                    "port": flow.dport if flow.dport in CLEARTEXT_PORTS else flow.sport,
                    "bytes": flow.bytes,
                    "packets": flow.packets,
                    "hosts": sorted(flow.hosts),
                    "processes": sorted(flow.processes),
                }
            )

    host_rows = []
    for entry in sorted(hosts.values(), key=lambda item: -item["bytes"]):
        host_rows.append(
            {
                "host": entry["host"],
                "packets": entry["packets"],
                "bytes": entry["bytes"],
                "sni": sorted(entry["sni"]),
                "dns": sorted(entry["dns"]),
                "processes": sorted(entry["processes"]),
            }
        )

    return {
        "packets": total,
        "bytes": total_bytes,
        "undecoded": undecoded,
        "flows": [flow.to_dict() for flow in ordered_flows[:top]],
        "hosts": host_rows[:top],
        "ports": [{"port": port, "packets": count} for port, count in port_counter.most_common(top)],
        "cleartext": cleartext[:top],
        "tls_names": sorted(sni_names)[:200],
        "dns_names": sorted(dns_names)[:200],
    }


def summarize_by_protocol(path: str | Path) -> dict:
    """Cheap protocol histogram, handy for a one-line sanity check."""
    counter: Counter[str] = Counter()
    for record in read_records(path):
        decoded = decode(record)
        counter[decoded.proto if decoded else "unparsed"] += 1
    return dict(counter.most_common())


def merge_attribution(packets_jsonl: Iterable[dict]) -> dict[int, str]:
    """Build ``packet index -> process name`` from a packets index file."""
    merged: dict[int, str] = {}
    by_process: defaultdict[str, int] = defaultdict(int)
    for entry in packets_jsonl:
        index = entry.get("i")
        if not isinstance(index, int):
            continue
        name = str(entry.get("comm") or entry.get("ecomm") or "?")
        merged[index] = name
        by_process[name] += 1
    return merged
