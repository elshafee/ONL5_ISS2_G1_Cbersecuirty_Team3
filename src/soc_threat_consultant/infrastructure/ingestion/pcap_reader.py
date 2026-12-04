"""PCAP and Zeek log ingestion adapter with resilient error handling (FR1, Reliability NFR)."""

from __future__ import annotations

import ipaddress
import json
import logging
import shutil
import socket
import struct
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from ...domain.entities import (
    ConnectionFlow,
    DnsQueryEvent,
    HttpEvent,
    RawTrafficBundle,
)
from ...domain.enums import Protocol
from ...domain.ports import TrafficIngestorPort

logger = logging.getLogger(__name__)

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<",
    b"\xa1\xb2\x3c\x4d": ">",
}

_PORT_PROTOCOL_MAP: dict[int, Protocol] = {
    80: Protocol.HTTP,
    8080: Protocol.HTTP,
    8000: Protocol.HTTP,
    53: Protocol.DNS,
    445: Protocol.SMB,
    139: Protocol.SMB,
    443: Protocol.TLS,
    8443: Protocol.TLS,
    22: Protocol.SSH,
    3389: Protocol.RDP,
}

_DNS_QTYPE_MAP = {
    1: "A",
    2: "NS",
    5: "CNAME",
    15: "MX",
    16: "TXT",
    28: "AAAA",
}


def _classify_protocol(dst_port: int, src_port: int, ip_proto: int, payload: bytes) -> Protocol:
    """Infer application or transport protocol from ports and payload markers."""
    for port in (dst_port, src_port):
        if port in _PORT_PROTOCOL_MAP:
            return _PORT_PROTOCOL_MAP[port]
    if payload.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ", b"HTTP/")):
        return Protocol.HTTP
    if ip_proto == 6:
        return Protocol.TCP
    if ip_proto == 17:
        return Protocol.UDP
    if ip_proto == 1:
        return Protocol.ICMP
    return Protocol.OTHER


def _decode_dns_query(udp_payload: bytes) -> tuple[str, str] | None:
    """Extract (qname, qtype) from a raw DNS query packet."""
    if len(udp_payload) < 12:
        return None
    flags = struct.unpack("!H", udp_payload[2:4])[0]
    is_response = (flags >> 15) & 1
    qdcount = struct.unpack("!H", udp_payload[4:6])[0]
    if is_response or qdcount < 1:
        return None

    labels: list[str] = []
    idx = 12
    visited = 0
    while idx < len(udp_payload) and visited < 64:
        length = udp_payload[idx]
        idx += 1
        if length == 0:
            break
        if (length & 0xC0) == 0xC0 or idx + length > len(udp_payload):
            break
        labels.append(udp_payload[idx : idx + length].decode("ascii", errors="replace"))
        idx += length
        visited += 1

    if not labels or idx + 4 > len(udp_payload):
        return None
    qtype_code = struct.unpack("!H", udp_payload[idx : idx + 2])[0]
    qname = ".".join(labels).rstrip(".")
    return qname, _DNS_QTYPE_MAP.get(qtype_code, str(qtype_code))


def _decode_http_request(tcp_payload: bytes) -> tuple[str, str, str, str] | None:
    """Extract (method, uri, host, user_agent) from raw HTTP request bytes."""
    if not tcp_payload.startswith((b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ")):
        return None
    text = tcp_payload.decode("latin-1", errors="replace")
    lines = text.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) < 2:
        return None
    method, uri = parts[0], parts[1]
    host = ""
    user_agent = ""
    for line in lines[1:]:
        lower = line.lower()
        if lower.startswith("host:"):
            host = line.split(":", 1)[1].strip()
        elif lower.startswith("user-agent:"):
            user_agent = line.split(":", 1)[1].strip()
    return method, uri, host, user_agent


def _infer_tcp_conn_state(flags: int) -> str:
    """Map TCP flags bitmask to Zeek-compatible conn_state."""
    syn = bool(flags & 0x02)
    ack = bool(flags & 0x10)
    rst = bool(flags & 0x04)
    if syn and not ack:
        return "S0"
    if rst:
        return "REJ"
    return "SF"


class PcapAndZeekIngestor(TrafficIngestorPort):
    """Ingests PCAP files (pure Python + optional Zeek CLI) or Zeek log folders."""

    def __init__(self, use_zeek_cli_if_available: bool = True) -> None:
        self._use_zeek = use_zeek_cli_if_available

    def ingest(self, source_path: Path) -> RawTrafficBundle:
        """Ingest a PCAP file or Zeek log directory safely without crashing."""
        bundle = RawTrafficBundle(source_path=str(source_path))
        if not source_path.exists():
            msg = f"Input path does not exist: {source_path}"
            logger.error(msg)
            bundle.parse_errors.append(msg)
            return bundle

        if source_path.is_dir():
            return self._ingest_zeek_dir(source_path, bundle)

        if source_path.stat().st_size == 0:
            msg = f"Empty PCAP file: {source_path}"
            logger.warning(msg)
            bundle.parse_errors.append(msg)
            return bundle

        if self._use_zeek and shutil.which("zeek"):
            zeek_bundle = self._try_zeek_cli(source_path)
            if zeek_bundle is not None and not zeek_bundle.parse_errors:
                return zeek_bundle

        return self._parse_pcap_binary(source_path, bundle)

    def _try_zeek_cli(self, pcap_path: Path) -> RawTrafficBundle | None:
        """Invoke Zeek in an isolated temporary directory if Zeek binary is present."""
        bundle = RawTrafficBundle(source_path=str(pcap_path), used_external_zeek=True)
        try:
            with tempfile.TemporaryDirectory(prefix="soc_zeek_") as tmp_dir:
                proc = subprocess.run(
                    ["zeek", "-r", str(pcap_path.resolve()), "LogAscii::use_json=T"],
                    cwd=tmp_dir,
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
                if proc.returncode != 0:
                    logger.warning("Zeek CLI failed (%s); falling back to Python parser.", proc.stderr)
                    return None
                return self._ingest_zeek_dir(Path(tmp_dir), bundle)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Zeek CLI invocation failed (%s); falling back to Python parser.", exc)
            return None

    def _parse_pcap_binary(self, pcap_path: Path, bundle: RawTrafficBundle) -> RawTrafficBundle:
        """Pure-Python standard libpcap parser supporting IPv4 TCP/UDP/ICMP."""
        data = pcap_path.read_bytes()
        if len(data) < 24:
            msg = f"Malformed PCAP (file smaller than 24-byte global header): {pcap_path}"
            logger.error(msg)
            bundle.parse_errors.append(msg)
            return bundle

        magic = data[:4]
        endian = _PCAP_MAGICS.get(magic)
        if endian is None:
            msg = f"Unsupported or malformed PCAP magic header: {magic.hex()}"
            logger.error(msg)
            bundle.parse_errors.append(msg)
            return bundle

        _, _, _, _, _, _, linktype = struct.unpack(f"{endian}IHHIIII", data[:24])
        offset = 24
        proto_counter: Counter[str] = Counter()

        while offset + 16 <= len(data):
            ts_sec, ts_usec, incl_len, _ = struct.unpack(
                f"{endian}IIII", data[offset : offset + 16]
            )
            offset += 16
            if incl_len == 0 or offset + incl_len > len(data):
                bundle.parse_errors.append(
                    f"Truncated packet record at byte offset {offset - 16}; stopping cleanly."
                )
                break

            pkt = data[offset : offset + incl_len]
            offset += incl_len
            timestamp = float(ts_sec) + float(ts_usec) / 1_000_000.0
            self._decode_packet(pkt, linktype, timestamp, bundle, proto_counter)

        bundle.protocol_counts = dict(proto_counter)
        return bundle

    def _decode_packet(
        self,
        pkt: bytes,
        linktype: int,
        timestamp: float,
        bundle: RawTrafficBundle,
        proto_counter: Counter[str],
    ) -> None:
        """Decode Ethernet/Raw-IP/Loopback IPv4 packet into domain events."""
        ip_offset = 0
        if linktype == 1:  # LINKTYPE_ETHERNET
            if len(pkt) < 14:
                return
            eth_type = struct.unpack("!H", pkt[12:14])[0]
            if eth_type == 0x8100 and len(pkt) >= 18:
                eth_type = struct.unpack("!H", pkt[16:18])[0]
                ip_offset = 18
            elif eth_type == 0x0800:
                ip_offset = 14
            else:
                return
        elif linktype == 101:  # LINKTYPE_RAW
            ip_offset = 0
        elif linktype == 0:  # LINKTYPE_NULL
            ip_offset = 4
        else:
            return

        if len(pkt) < ip_offset + 20:
            return
        ver_ihl = pkt[ip_offset]
        if (ver_ihl >> 4) != 4:
            return
        ihl = (ver_ihl & 0x0F) * 4
        if ihl < 20 or len(pkt) < ip_offset + ihl:
            return

        total_len = struct.unpack("!H", pkt[ip_offset + 2 : ip_offset + 4])[0]
        ip_proto = pkt[ip_offset + 9]
        src_ip = str(ipaddress.IPv4Address(pkt[ip_offset + 12 : ip_offset + 16]))
        dst_ip = str(ipaddress.IPv4Address(pkt[ip_offset + 16 : ip_offset + 20]))

        l4_offset = ip_offset + ihl
        src_port = 0
        dst_port = 0
        tcp_flags = 0
        payload = b""

        if ip_proto == 6 and len(pkt) >= l4_offset + 20:  # TCP
            src_port, dst_port = struct.unpack("!HH", pkt[l4_offset : l4_offset + 4])
            tcp_hdr_len = ((pkt[l4_offset + 12] >> 4) & 0x0F) * 4
            tcp_flags = pkt[l4_offset + 13]
            payload_start = l4_offset + max(20, tcp_hdr_len)
            payload = pkt[payload_start:]
        elif ip_proto == 17 and len(pkt) >= l4_offset + 8:  # UDP
            src_port, dst_port = struct.unpack("!HH", pkt[l4_offset : l4_offset + 4])
            payload = pkt[l4_offset + 8 :]

        protocol = _classify_protocol(dst_port, src_port, ip_proto, payload)
        proto_counter[protocol.value] += 1

        payload_len = max(len(payload), max(0, total_len - ihl - (20 if ip_proto == 6 else 8)))
        conn_state = _infer_tcp_conn_state(tcp_flags) if ip_proto == 6 else "SF"

        bundle.flows.append(
            ConnectionFlow(
                timestamp=timestamp,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                orig_bytes=payload_len,
                resp_bytes=0,
                tcp_flags=tcp_flags,
                conn_state=conn_state,
                payload_preview=payload[:256].decode("latin-1", errors="replace"),
            )
        )

        if protocol == Protocol.DNS and payload:
            decoded_dns = _decode_dns_query(payload)
            if decoded_dns:
                qname, qtype = decoded_dns
                bundle.dns_queries.append(
                    DnsQueryEvent(
                        timestamp=timestamp,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        query=qname,
                        qtype=qtype,
                    )
                )

        if protocol == Protocol.HTTP and payload:
            decoded_http = _decode_http_request(payload)
            if decoded_http:
                method, uri, host, ua = decoded_http
                bundle.http_events.append(
                    HttpEvent(
                        timestamp=timestamp,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        method=method,
                        host=host or dst_ip,
                        uri=uri,
                        user_agent=ua,
                        orig_bytes=len(payload),
                    )
                )

    def _ingest_zeek_dir(self, zeek_dir: Path, bundle: RawTrafficBundle) -> RawTrafficBundle:
        """Parse Zeek conn.log, dns.log, and http.log (JSON or TSV)."""
        proto_counter: Counter[str] = Counter()
        for row in self._read_zeek_log(zeek_dir / "conn.log"):
            dst_port = int(row.get("id.resp_p", 0) or 0)
            src_port = int(row.get("id.orig_p", 0) or 0)
            service = str(row.get("service", "")).upper()
            proto_raw = str(row.get("proto", "tcp")).lower()
            ip_proto = 6 if proto_raw == "tcp" else 17 if proto_raw == "udp" else 1
            protocol = (
                Protocol(service)
                if service in Protocol._value2member_map_
                else _classify_protocol(dst_port, src_port, ip_proto, b"")
            )
            proto_counter[protocol.value] += 1
            bundle.flows.append(
                ConnectionFlow(
                    timestamp=float(row.get("ts", 0.0) or 0.0),
                    src_ip=str(row.get("id.orig_h", "")),
                    dst_ip=str(row.get("id.resp_h", "")),
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=protocol,
                    orig_bytes=int(row.get("orig_bytes", 0) or 0),
                    resp_bytes=int(row.get("resp_bytes", 0) or 0),
                    conn_state=str(row.get("conn_state", "SF")),
                    duration=float(row.get("duration", 0.0) or 0.0),
                )
            )

        for row in self._read_zeek_log(zeek_dir / "dns.log"):
            query = str(row.get("query", "")).strip()
            if query and query != "-":
                bundle.dns_queries.append(
                    DnsQueryEvent(
                        timestamp=float(row.get("ts", 0.0) or 0.0),
                        src_ip=str(row.get("id.orig_h", "")),
                        dst_ip=str(row.get("id.resp_h", "")),
                        query=query,
                        qtype=str(row.get("qtype_name", "A")),
                        rcode=str(row.get("rcode_name", "NOERROR")),
                    )
                )

        for row in self._read_zeek_log(zeek_dir / "http.log"):
            bundle.http_events.append(
                HttpEvent(
                    timestamp=float(row.get("ts", 0.0) or 0.0),
                    src_ip=str(row.get("id.orig_h", "")),
                    dst_ip=str(row.get("id.resp_h", "")),
                    dst_port=int(row.get("id.resp_p", 80) or 80),
                    method=str(row.get("method", "GET")),
                    host=str(row.get("host", "")),
                    uri=str(row.get("uri", "/")),
                    user_agent=str(row.get("user_agent", "")),
                    orig_bytes=int(row.get("request_body_len", 0) or 0),
                    resp_bytes=int(row.get("response_body_len", 0) or 0),
                    status_code=int(row.get("status_code", 200) or 200),
                )
            )

        bundle.protocol_counts = dict(proto_counter)
        return bundle

    @staticmethod
    def _read_zeek_log(log_path: Path) -> list[dict[str, object]]:
        """Read either JSON-lines or TSV Zeek log file."""
        if not log_path.exists():
            return []
        rows: list[dict[str, object]] = []
        fields: list[str] = []
        separator = "\t"
        for raw_line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("{"):
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
                continue
            if line.startswith("#fields"):
                fields = line.split(separator)[1:]
                continue
            if line.startswith("#"):
                continue
            if fields:
                values = raw_line.split(separator)
                rows.append({k: (None if v == "-" else v) for k, v in zip(fields, values)})
        return rows
