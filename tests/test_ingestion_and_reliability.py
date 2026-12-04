"""Unit tests for PCAP/Zeek ingestion and malformed input reliability."""

from pathlib import Path

from soc_threat_consultant.domain.enums import Protocol
from soc_threat_consultant.infrastructure.ingestion.pcap_reader import PcapAndZeekIngestor
from soc_threat_consultant.infrastructure.samples.pcap_generator import generate_sample_pcaps


def test_empty_pcap_does_not_crash(tmp_path: Path) -> None:
    empty_file = tmp_path / "empty.pcap"
    empty_file.write_bytes(b"")

    bundle = PcapAndZeekIngestor(use_zeek_cli_if_available=False).ingest(empty_file)
    assert bundle.flows == []
    assert any("Empty PCAP" in err for err in bundle.parse_errors)


def test_malformed_magic_pcap_handled_gracefully(tmp_path: Path) -> None:
    bad_file = tmp_path / "corrupt.pcap"
    bad_file.write_bytes(b"NOT_A_VALID_PCAP_HEADER_BYTES_123456")

    bundle = PcapAndZeekIngestor(use_zeek_cli_if_available=False).ingest(bad_file)
    assert bundle.flows == []
    assert any("Malformed" in err or "Unsupported" in err for err in bundle.parse_errors)


def test_baseline_pcap_covers_all_six_required_protocols(tmp_path: Path) -> None:
    paths = generate_sample_pcaps(tmp_path)
    bundle = PcapAndZeekIngestor(use_zeek_cli_if_available=False).ingest(paths["baseline"])

    seen = set(bundle.protocol_counts.keys())
    for required in (
        Protocol.HTTP.value,
        Protocol.DNS.value,
        Protocol.SMB.value,
        Protocol.TLS.value,
        Protocol.SSH.value,
        Protocol.RDP.value,
    ):
        assert required in seen, f"Missing protocol {required} in {seen}"
    assert len(bundle.dns_queries) >= 5
    assert len(bundle.http_events) >= 1


def test_zeek_json_directory_ingestion(tmp_path: Path) -> None:
    (tmp_path / "conn.log").write_text(
        '{"ts": 1000.0, "id.orig_h": "10.0.0.5", "id.orig_p": 50000, '
        '"id.resp_h": "198.51.100.1", "id.resp_p": 80, "proto": "tcp", '
        '"service": "http", "orig_bytes": 1200, "resp_bytes": 400, "conn_state": "SF"}\n',
        encoding="utf-8",
    )
    (tmp_path / "dns.log").write_text(
        '{"ts": 1001.0, "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.2", '
        '"query": "example.com", "qtype_name": "A", "rcode_name": "NOERROR"}\n',
        encoding="utf-8",
    )

    bundle = PcapAndZeekIngestor(use_zeek_cli_if_available=False).ingest(tmp_path)
    assert len(bundle.flows) == 1
    assert bundle.flows[0].protocol == Protocol.HTTP
    assert len(bundle.dns_queries) == 1
    assert bundle.dns_queries[0].query == "example.com"
