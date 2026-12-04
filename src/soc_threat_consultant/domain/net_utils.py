"""Shared network utility helpers for IP scope classification."""

from __future__ import annotations

import ipaddress

_INTERNAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
)


def is_external_ip(ip_str: str) -> bool:
    """Return True if ip_str is outside RFC1918/loopback/link-local internal networks."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not any(addr in net for net in _INTERNAL_NETS)
