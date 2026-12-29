"""scan() validates arguments and reports a failed first connection."""

from __future__ import annotations

import importlib
import ssl
from pathlib import Path

import pytest

from lupaxa.tls_scanner import scan
from tests.tls_server import TlsServer

_FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_empty_host_raises() -> None:
    with pytest.raises(ValueError):
        scan("")


def test_bad_port_raises() -> None:
    with pytest.raises(ValueError):
        scan("localhost", port=0)


def test_bad_timeout_raises() -> None:
    with pytest.raises(ValueError):
        scan("localhost", timeout=0)


def test_unresolvable_host_raises() -> None:
    with pytest.raises(OSError):
        scan("tls-scanner-invalid.invalid", timeout=1)


def test_import_does_not_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("import opened a connection")

    monkeypatch.setattr("socket.create_connection", fail)
    importlib.reload(importlib.import_module("lupaxa.tls_scanner"))


def test_enabled_protocol_is_accepted() -> None:
    server = TlsServer(_FIXTURES / "localhost.crt", _FIXTURES / "localhost.key")
    server.start()
    try:
        result = scan("127.0.0.1", port=server.port, timeout=5)
    finally:
        server.stop()
    versions = {row["version"]: row["state"] for row in result["protocols"]}
    assert list(versions) == ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
    assert result["certificate_verified"] is False
    assert "accepted" in versions.values()


def test_disabled_protocol_is_rejected() -> None:
    import ssl

    server = TlsServer(
        _FIXTURES / "localhost.crt",
        _FIXTURES / "localhost.key",
        minimum_version=ssl.TLSVersion.TLSv1_2,
        maximum_version=ssl.TLSVersion.TLSv1_2,
    )
    server.start()
    try:
        result = scan("127.0.0.1", port=server.port, timeout=5)
    finally:
        server.stop()
    versions = {row["version"]: row["state"] for row in result["protocols"]}
    assert versions["TLSv1.2"] == "accepted"
    if versions["TLSv1.3"] != "unavailable":
        assert versions["TLSv1.3"] == "rejected"


def test_enabled_cipher_is_accepted_only_when_negotiated_name_matches() -> None:
    server = TlsServer(_FIXTURES / "localhost.crt", _FIXTURES / "localhost.key")
    server.start()
    try:
        result = scan("127.0.0.1", port=server.port, timeout=5)
    finally:
        server.stop()
    accepted = [row for row in result["ciphers"] if row["state"] == "accepted"]
    assert accepted
    for row in accepted:
        assert row["negotiated"] == row["name"]
    for row in result["ciphers"]:
        assert row["state"] in {"accepted", "rejected", "unavailable", "connection_error"}
        if row["state"] != "accepted":
            assert row["negotiated"] is None or row["negotiated"] != row["name"]


def test_server_cipher_list_rejects_other_suites() -> None:
    probe = TlsServer(_FIXTURES / "localhost.crt", _FIXTURES / "localhost.key")
    probe.start()
    try:
        baseline = scan("127.0.0.1", port=probe.port, timeout=5)
    finally:
        probe.stop()
    accepted = next(row for row in baseline["ciphers"] if row["state"] == "accepted" and row["protocol"] != "TLSv1.3")
    server = TlsServer(
        _FIXTURES / "localhost.crt",
        _FIXTURES / "localhost.key",
        ciphers=accepted["name"],
    )
    server.start()
    try:
        result = scan("127.0.0.1", port=server.port, timeout=5)
    finally:
        server.stop()
    matching = [row for row in result["ciphers"] if row["name"] == accepted["name"] and row["protocol"] == accepted["protocol"]]
    assert matching and matching[0]["state"] == "accepted"
    others = [row for row in result["ciphers"] if row["protocol"] == accepted["protocol"] and row["name"] != accepted["name"]]
    assert others
    assert all(row["state"] in {"rejected", "unavailable"} for row in others)


def test_tls13_cipher_rows_are_probed_when_tls13_is_available() -> None:
    server = TlsServer(_FIXTURES / "localhost.crt", _FIXTURES / "localhost.key")
    server.start()
    try:
        result = scan("127.0.0.1", port=server.port, timeout=5)
    finally:
        server.stop()
    tls13 = [row for row in result["ciphers"] if row["protocol"] == "TLSv1.3"]
    if not ssl.HAS_TLSv1_3:
        assert all(row["state"] == "unavailable" for row in tls13)
        return
    assert tls13
    assert any(row["state"] == "accepted" for row in tls13)
    assert all(row["state"] in {"accepted", "rejected"} for row in tls13)
    for row in tls13:
        if row["state"] == "accepted":
            assert row["negotiated"] == row["name"]


_CIPHER_PROTOCOL_ORDER = {"TLSv1": 0, "TLSv1.1": 1, "TLSv1.2": 2, "TLSv1.3": 3}


def _library_can_pin(version: ssl.TLSVersion) -> bool:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        context.minimum_version = version
        context.maximum_version = version
    except ValueError:
        return False
    return True


def test_cipher_protocols_are_canonical_tls_versions() -> None:
    server = TlsServer(_FIXTURES / "localhost.crt", _FIXTURES / "localhost.key")
    server.start()
    try:
        result = scan("127.0.0.1", port=server.port, timeout=5)
    finally:
        server.stop()
    protocols = [row["protocol"] for row in result["ciphers"]]
    assert protocols
    assert all(protocol in _CIPHER_PROTOCOL_ORDER for protocol in protocols)
    assert "TLSv1.0" not in protocols
    assert "SSLv3" not in protocols


def test_tls10_openssl_label_is_probed_as_tlsv1() -> None:
    offered = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    offered.check_hostname = False
    offered.verify_mode = ssl.CERT_NONE
    try:
        offered.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
    except ssl.SSLError:
        offered.set_ciphers("ALL:COMPLEMENTOFALL")
    tls10_names = {str(item["name"]) for item in offered.get_ciphers() if str(item["protocol"]) in {"TLSv1", "TLSv1.0"}}
    if not tls10_names or not _library_can_pin(ssl.TLSVersion.TLSv1):
        pytest.skip("local library does not offer TLS 1.0 cipher suites")
    server = TlsServer(_FIXTURES / "localhost.crt", _FIXTURES / "localhost.key")
    server.start()
    try:
        result = scan("127.0.0.1", port=server.port, timeout=5)
    finally:
        server.stop()
    tlsv1_names = {row["name"] for row in result["ciphers"] if row["protocol"] == "TLSv1"}
    assert tls10_names <= tlsv1_names


def test_tls11_cipher_rows_are_emitted_when_library_can_pin() -> None:
    if not _library_can_pin(ssl.TLSVersion.TLSv1_1):
        pytest.skip("local library cannot pin TLS 1.1")
    server = TlsServer(_FIXTURES / "localhost.crt", _FIXTURES / "localhost.key")
    server.start()
    try:
        result = scan("127.0.0.1", port=server.port, timeout=5)
    finally:
        server.stop()
    tls11 = [row for row in result["ciphers"] if row["protocol"] == "TLSv1.1"]
    assert tls11


def test_progress_reaches_the_final_probe() -> None:
    server = TlsServer(_FIXTURES / "localhost.crt", _FIXTURES / "localhost.key")
    server.start()
    events: list[dict[str, object]] = []
    try:
        scan("127.0.0.1", port=server.port, timeout=5, on_progress=events.append)
    finally:
        server.stop()
    assert events
    last = events[-1]
    assert last["current"] == last["total"]
    assert last["current"] == len(events)


def test_accepted_only_keeps_accepted_cipher_rows() -> None:
    server = TlsServer(_FIXTURES / "localhost.crt", _FIXTURES / "localhost.key")
    server.start()
    try:
        full = scan("127.0.0.1", port=server.port, timeout=5)
        filtered = scan("127.0.0.1", port=server.port, timeout=5, accepted_only=True)
    finally:
        server.stop()
    assert filtered["protocols"] == full["protocols"]
    assert filtered["ciphers"]
    assert all(row["state"] == "accepted" for row in filtered["ciphers"])
    assert filtered["ciphers"] == [row for row in full["ciphers"] if row["state"] == "accepted"]


def test_cipher_rows_are_ordered_by_protocol_then_name() -> None:
    server = TlsServer(_FIXTURES / "localhost.crt", _FIXTURES / "localhost.key")
    server.start()
    try:
        result = scan("127.0.0.1", port=server.port, timeout=5)
    finally:
        server.stop()
    assert all(row["protocol"] in _CIPHER_PROTOCOL_ORDER for row in result["ciphers"])
    keys = [(_CIPHER_PROTOCOL_ORDER[row["protocol"]], row["name"]) for row in result["ciphers"]]
    assert keys == sorted(keys)
