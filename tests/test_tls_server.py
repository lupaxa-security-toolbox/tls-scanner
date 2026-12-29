"""The local TLS fixture accepts a handshake."""

from __future__ import annotations

import socket
import ssl
from pathlib import Path

from tests.tls_server import TlsServer

_FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_local_server_completes_a_handshake() -> None:
    server = TlsServer(_FIXTURES / "localhost.crt", _FIXTURES / "localhost.key")
    server.start()
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection(("127.0.0.1", server.port), timeout=5) as sock, context.wrap_socket(sock, server_hostname="localhost") as tls:
            assert tls.version() is not None
    finally:
        server.stop()
