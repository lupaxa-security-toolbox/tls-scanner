"""CLI tables, JSON, and exit codes."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path

import pytest

from lupaxa.tls_scanner.cli import main
from lupaxa.tls_scanner.display import render_report
from lupaxa.tls_scanner.scanner import scan
from lupaxa.tls_scanner.version import __version__
from tests.tls_server import TlsServer

_FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_version_prints_package_version(capsys) -> None:
    assert main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == __version__


def test_help_prints_usage(capsys) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])
    assert exc_info.value.code == 0
    assert "usage:" in capsys.readouterr().out.lower()


def test_missing_host_exits_2() -> None:
    assert main([]) == 2


def test_json_matches_scan(capsys) -> None:
    server = TlsServer(_FIXTURES / "localhost.crt", _FIXTURES / "localhost.key")
    server.start()
    try:
        expected = scan("127.0.0.1", port=server.port, timeout=5)
        assert main(["127.0.0.1", "--port", str(server.port), "--timeout", "5", "--json"]) == 0
    finally:
        server.stop()
    printed = json.loads(capsys.readouterr().out)
    assert printed == expected


def test_table_output(capsys) -> None:
    server = TlsServer(_FIXTURES / "localhost.crt", _FIXTURES / "localhost.key")
    server.start()
    try:
        assert main(["127.0.0.1", "--port", str(server.port), "--timeout", "5"]) == 0
    finally:
        server.stop()
    out = capsys.readouterr().out
    assert "Protocols" in out and "Version" in out and "State" in out
    assert "Ciphers" in out and "Cipher" in out and "Protocol" in out


class _Tty(StringIO):
    def isatty(self) -> bool:
        return True


def test_accepted_state_is_green_on_a_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    stream = _Tty()
    render_report(
        {
            "protocols": [{"version": "TLSv1.2", "state": "accepted"}],
            "ciphers": [{"name": "AES", "protocol": "TLSv1.2", "state": "rejected"}],
        },
        stream=stream,
    )
    text = stream.getvalue()
    assert "\x1b[32m" in text
    assert "accepted" in text
    assert "rejected" in text


def test_accepted_flag_filters_json(capsys) -> None:
    server = TlsServer(_FIXTURES / "localhost.crt", _FIXTURES / "localhost.key")
    server.start()
    try:
        expected = scan("127.0.0.1", port=server.port, timeout=5, accepted_only=True)
        assert main(["127.0.0.1", "--port", str(server.port), "--timeout", "5", "--json", "--accepted"]) == 0
    finally:
        server.stop()
    printed = json.loads(capsys.readouterr().out)
    assert printed == expected
    assert printed["ciphers"]
    assert all(row["state"] == "accepted" for row in printed["ciphers"])


def test_unresolvable_host_exits_1() -> None:
    assert main(["tls-scanner-invalid.invalid", "--timeout", "1"]) == 1
