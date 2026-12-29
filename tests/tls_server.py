"""Local TLS server for scanner tests."""

from __future__ import annotations

import socket
import ssl
import threading
from pathlib import Path


class TlsServer:
    def __init__(
        self,
        certfile: Path,
        keyfile: Path,
        *,
        minimum_version: ssl.TLSVersion | None = None,
        maximum_version: ssl.TLSVersion | None = None,
        ciphers: str | None = None,
        ciphersuites: str | None = None,
    ) -> None:
        self._certfile = certfile
        self._keyfile = keyfile
        self._minimum_version = minimum_version
        self._maximum_version = maximum_version
        self._ciphers = ciphers
        self._ciphersuites = ciphersuites
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.port = 0

    def start(self) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self._certfile, self._keyfile)
        if self._minimum_version is not None:
            context.minimum_version = self._minimum_version
        if self._maximum_version is not None:
            context.maximum_version = self._maximum_version
        if self._ciphers is not None:
            context.set_ciphers(self._ciphers)
        if self._ciphersuites is not None and hasattr(context, "set_ciphersuites"):
            context.set_ciphersuites(self._ciphersuites)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(16)
        sock.settimeout(0.2)
        self._sock = sock
        self.port = sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, args=(context,), daemon=True)
        self._thread.start()

    def _serve(self, context: ssl.SSLContext) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                client, _addr = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                with context.wrap_socket(client, server_side=True):
                    pass
            except ssl.SSLError:
                client.close()

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            self._sock.close()
        if self._thread is not None:
            self._thread.join(timeout=2)
