"""Test fixtures.

The generators live in :mod:`ioslab.demo` so that the demo command and the
tests exercise exactly the same wire formats.
"""

from __future__ import annotations

from ioslab.demo import (
    DEFAULT_BACKUP_ROWS,
    crash_body,
    dns_frame,
    dns_query,
    ethernet,
    ips_bytes,
    ipv4,
    make_backup,
    mobileconfig,
    pcap_bytes,
    tcp,
    tls_client_hello,
    tls_frame,
    udp,
)

__all__ = [
    "DEFAULT_BACKUP_ROWS",
    "crash_body",
    "dns_frame",
    "dns_query",
    "ethernet",
    "ipv4",
    "ips_bytes",
    "make_backup",
    "mobileconfig",
    "pcap_bytes",
    "tcp",
    "tls_client_hello",
    "tls_frame",
    "udp",
]
