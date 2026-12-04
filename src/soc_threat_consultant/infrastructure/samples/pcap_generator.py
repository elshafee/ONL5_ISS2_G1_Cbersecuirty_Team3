"""Deterministic pure-Python synthetic PCAP generator for SOC baseline & 5 attack scenarios."""

from __future__ import annotations

import ipaddress
import random
import struct
from pathlib import Path


def _eth_ip_tcp(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    flags: int = 0x18,
    payload: bytes = b"",
) -> bytes:
    """Construct raw Ethernet + IPv4 + TCP frame."""
    eth = b"\xaa\xbb\xcc\xdd\xee\x01\xaa\xbb\xcc\xdd\xee\x02\x08\x00"
    tcp_len = 20 + len(payload)
    total_len = 20 + tcp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        6,
        0,
        ipaddress.IPv4Address(src_ip).packed,
        ipaddress.IPv4Address(dst_ip).packed,
    )
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        1000,
        1000,
        5 << 4,
        flags,
        65535,
        0,
        0,
    )
    return eth + ip_hdr + tcp_hdr + payload


def _eth_ip_udp(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes = b"",
) -> bytes:
    """Construct raw Ethernet + IPv4 + UDP frame."""
    eth = b"\xaa\xbb\xcc\xdd\xee\x01\xaa\xbb\xcc\xdd\xee\x02\x08\x00"
    udp_len = 8 + len(payload)
    total_len = 20 + udp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        17,
        0,
        ipaddress.IPv4Address(src_ip).packed,
        ipaddress.IPv4Address(dst_ip).packed,
    )
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    return eth + ip_hdr + udp_hdr + payload


def _dns_query_payload(domain: str, qtype_code: int = 1) -> bytes:
    """Encode a DNS standard query payload."""
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii")
        for label in domain.strip(".").split(".")
        if label
    ) + b"\x00"
    question = qname + struct.pack("!HH", qtype_code, 1)
    return header + question


def _write_pcap(path: Path, packets: list[tuple[float, bytes]]) -> Path:
    """Write standard little-endian libpcap file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    global_hdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    chunks = [global_hdr]
    for ts, frame in sorted(packets, key=lambda p: p[0]):
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        chunks.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        chunks.append(frame)
    path.write_bytes(b"".join(chunks))
    return path


def generate_sample_pcaps(out_dir: Path) -> dict[str, Path]:
    """Generate baseline and 5-scenario mixed attack PCAPs for offline testing."""
    rng = random.Random(42)
    base_ts = 1760600000.0
    baseline_pkts: list[tuple[float, bytes]] = []

    # Benign baseline across all 6 target protocols: HTTP, DNS, SMB, TLS, SSH, RDP
    benign_domains = ["github.com", "ubuntu.com", "python.org", "cloudflare.com", "mitre.org"]
    for i, dom in enumerate(benign_domains):
        t = base_ts + i * 3.7 + rng.uniform(0.1, 1.5)
        baseline_pkts.append((t, _eth_ip_udp("10.0.10.20", "10.0.10.2", 50000 + i, 53, _dns_query_payload(dom))))
    for i in range(6):
        t = base_ts + i * rng.uniform(2.5, 14.0)
        http_req = f"GET /index.html HTTP/1.1\r\nHost: docs.python.org\r\nUser-Agent: Mozilla/5.0\r\n\r\n".encode()
        baseline_pkts.append((t, _eth_ip_tcp("10.0.10.20", "151.101.1.69", 51000 + i, 80, payload=http_req)))
    baseline_pkts.append((base_ts + 2.0, _eth_ip_tcp("10.0.10.21", "10.0.10.5", 52001, 445, payload=b"SMB2_READ_FILE")))
    baseline_pkts.append((base_ts + 4.0, _eth_ip_tcp("10.0.10.22", "140.82.121.4", 52002, 443, payload=b"\x16\x03\x01TLS_HELLO")))
    baseline_pkts.append((base_ts + 6.0, _eth_ip_tcp("10.0.10.23", "10.0.10.6", 52003, 22, payload=b"SSH-2.0-OpenSSH")))
    baseline_pkts.append((base_ts + 8.0, _eth_ip_tcp("10.0.10.24", "10.0.10.7", 52004, 3389, payload=b"RDP_CONNECT")))

    baseline_path = _write_pcap(out_dir / "benign_baseline.pcap", baseline_pkts)

    # Attack Scenarios combined with baseline
    mixed_pkts = list(baseline_pkts)

    # 1. Nmap SYN Port Scan (22 distinct ports, SYN flag only)
    for idx, port in enumerate(range(20, 42)):
        mixed_pkts.append((base_ts + 30.0 + idx * 0.05, _eth_ip_tcp("10.0.10.99", "10.0.10.50", 40000 + idx, port, flags=0x02)))

    # 2. Periodic HTTP C2 Beaconing (every 10.0s +/- 0.3s jitter to external C2 IP)
    for idx in range(12):
        jitter = rng.uniform(-0.3, 0.3)
        t = base_ts + 50.0 + idx * 10.0 + jitter
        beacon_req = b"POST /api/v1/beacon HTTP/1.1\r\nHost: 198.51.100.77\r\nUser-Agent: CobaltAgent/1.0\r\n\r\nid=host42"
        mixed_pkts.append((t, _eth_ip_tcp("10.0.10.42", "198.51.100.77", 55000 + idx, 80, payload=beacon_req)))

    # 3. DGA Domain & DNS Tunneling
    mixed_pkts.append((base_ts + 65.0, _eth_ip_udp("10.0.10.42", "10.0.10.2", 56001, 53, _dns_query_payload("xk9q7m2p8v4z1n6r.xyz", 1))))
    mixed_pkts.append((base_ts + 66.0, _eth_ip_udp("10.0.10.42", "10.0.10.2", 56002, 53, _dns_query_payload("a9f8c7d6e5b4a3f2e1d0c9b8a7f6e5d4.tunnel.badcorp.cc", 16))))

    # 4. Data Exfiltration (large asymmetric outbound TCP transfer to external IP)
    chunk = b"EXFIL_DATA_BLOCK_" * 3000  # ~51 KB per packet x 12 = ~612 KB
    for idx in range(12):
        mixed_pkts.append((base_ts + 80.0 + idx * 0.2, _eth_ip_tcp("10.0.10.42", "203.0.113.88", 57000, 4444, payload=chunk)))

    # 5. Web Shell + SMB IPC$ Discovery
    ws_req = b"GET /uploads/shell.php?cmd=whoami HTTP/1.1\r\nHost: 10.0.10.50\r\nUser-Agent: curl/8.0\r\n\r\n"
    mixed_pkts.append((base_ts + 90.0, _eth_ip_tcp("198.51.100.77", "10.0.10.50", 49100, 80, payload=ws_req)))
    mixed_pkts.append((base_ts + 92.0, _eth_ip_tcp("10.0.10.42", "10.0.10.50", 49101, 445, payload=b"SMB_TREE_CONNECT_\\\\10.0.10.50\\IPC$")))

    mixed_path = _write_pcap(out_dir / "mixed_soc_scenarios.pcap", mixed_pkts)
    return {"baseline": baseline_path, "mixed": mixed_path}
