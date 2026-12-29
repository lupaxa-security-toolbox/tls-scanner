"""TLS protocol and cipher probes."""

from __future__ import annotations

import socket
import ssl
from collections.abc import Callable

from lupaxa.tls_scanner._tls13 import probe_tls13_cipher

_VERSIONS: tuple[tuple[str, ssl.TLSVersion], ...] = (
    ("TLSv1", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
)
_PROTOCOL_ORDER = {"TLSv1": 0, "TLSv1.1": 1, "TLSv1.2": 2, "TLSv1.3": 3}
_VERSION_BY_NAME = dict(_VERSIONS)
_OPENSSL_MIN_RANK = {
    "SSLv2": 0,
    "SSLv3": 1,
    "TLSv1": 2,
    "TLSv1.0": 2,
    "TLSv1.1": 3,
    "TLSv1.2": 4,
    "TLSv1.3": 5,
}
_VERSION_RANK = {"TLSv1": 2, "TLSv1.1": 3, "TLSv1.2": 4, "TLSv1.3": 5}
ProgressCallback = Callable[[dict[str, object]], None]


def _client_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        context.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
    except ssl.SSLError:
        context.set_ciphers("ALL:COMPLEMENTOFALL")
    return context


def _emit(on_progress: ProgressCallback | None, *, phase: str, name: str, current: int, total: int, protocol: str | None = None) -> None:
    if on_progress is None:
        return
    event: dict[str, object] = {"phase": phase, "name": name, "current": current, "total": total}
    if protocol is not None:
        event["protocol"] = protocol
    on_progress(event)


def _probe_protocol(host: str, port: int, timeout: float, name: str, version: ssl.TLSVersion) -> dict[str, str]:
    context = _client_context()
    try:
        context.minimum_version = version
        context.maximum_version = version
    except ValueError:
        return {"version": name, "state": "unavailable"}
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock, _wrap_client(context, sock, host):
            return {"version": name, "state": "accepted"}
    except ssl.SSLError:
        return {"version": name, "state": "rejected"}
    except OSError:
        return {"version": name, "state": "connection_error"}


def _wrap_client(context: ssl.SSLContext, sock: socket.socket, host: str) -> ssl.SSLSocket:
    # codeql[py/insecure-protocol]: the scanner must offer TLS 1.0 and TLS 1.1 to report whether a server still accepts them.
    return context.wrap_socket(sock, server_hostname=host)


def _can_pin(version: ssl.TLSVersion) -> bool:
    context = _client_context()
    try:
        context.minimum_version = version
        context.maximum_version = version
    except ValueError:
        return False
    return True


def _cipher_targets() -> list[tuple[str, str]]:
    offered = _client_context().get_ciphers()
    targets: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    tls13_rank = _VERSION_RANK["TLSv1.3"]
    for protocol, version in _VERSIONS:
        if protocol == "TLSv1.1" and not _can_pin(version):
            continue
        version_rank = _VERSION_RANK[protocol]
        for item in offered:
            name = str(item["name"])
            min_rank = _OPENSSL_MIN_RANK.get(str(item["protocol"]))
            if min_rank is None:
                continue
            if protocol == "TLSv1.3":
                if min_rank != tls13_rank:
                    continue
            elif min_rank >= tls13_rank or min_rank > version_rank:
                continue
            key = (name, protocol)
            if key in seen:
                continue
            seen.add(key)
            targets.append(key)
    return targets


def _ciphers(host: str, port: int, timeout: float, targets: list[tuple[str, str]], *, on_progress: ProgressCallback | None, current: int, total: int) -> tuple[list[dict[str, object]], int]:
    rows: list[dict[str, object]] = []
    for name, protocol in targets:
        rows.append(_probe_cipher(host, port, timeout, name, protocol))
        current += 1
        _emit(on_progress, phase="cipher", name=name, protocol=protocol, current=current, total=total)
    rows.sort(key=lambda row: (_PROTOCOL_ORDER[str(row["protocol"])], str(row["name"])))
    return rows, current


def _probe_cipher(host: str, port: int, timeout: float, name: str, protocol: str) -> dict[str, object]:
    version = _VERSION_BY_NAME.get(protocol)
    if version is None:
        return {"name": name, "protocol": protocol, "state": "unavailable", "negotiated": None}
    context = _client_context()
    try:
        context.minimum_version = version
        context.maximum_version = version
        if protocol == "TLSv1.3":
            setter = getattr(context, "set_ciphersuites", None)
            if setter is None:
                return probe_tls13_cipher(host, port, timeout, name)
            setter(name)
        else:
            context.set_ciphers(name)
    except (ValueError, ssl.SSLError):
        return {"name": name, "protocol": protocol, "state": "unavailable", "negotiated": None}
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock, _wrap_client(context, sock, host) as tls:
            negotiated = tls.cipher()
    except ssl.SSLError:
        return {"name": name, "protocol": protocol, "state": "rejected", "negotiated": None}
    except OSError:
        return {"name": name, "protocol": protocol, "state": "connection_error", "negotiated": None}
    negotiated_name = None if negotiated is None else negotiated[0]
    state = "accepted" if negotiated_name == name else "rejected"
    return {"name": name, "protocol": protocol, "state": state, "negotiated": negotiated_name}


def scan(host: str, port: int = 443, timeout: float = 5.0, *, accepted_only: bool = False, on_progress: ProgressCallback | None = None) -> dict[str, object]:
    """Return accepted TLS versions and cipher suites for host:port.

    ``accepted_only`` keeps only cipher rows whose state is ``accepted``.
    Protocol rows are unchanged. ``on_progress`` receives one event after each
    protocol or cipher probe. The library does not print.
    """
    if not isinstance(host, str) or host == "":
        raise ValueError("host must be a non-empty string")
    if type(port) is not int or port < 1 or port > 65535:
        raise ValueError("port must be an integer from 1 to 65535")
    if type(timeout) is bool or not isinstance(timeout, int | float) or timeout <= 0:
        raise ValueError("timeout must be a positive number")
    if type(accepted_only) is not bool:
        raise ValueError("accepted_only must be a boolean")
    timeout_seconds = float(timeout)
    with socket.create_connection((host, port), timeout=timeout_seconds):
        pass
    targets = _cipher_targets()
    total = len(_VERSIONS) + len(targets)
    current = 0
    protocols: list[dict[str, str]] = []
    for name, version in _VERSIONS:
        protocols.append(_probe_protocol(host, port, timeout_seconds, name, version))
        current += 1
        _emit(on_progress, phase="protocol", name=name, current=current, total=total)
    ciphers, _current = _ciphers(host, port, timeout_seconds, targets, on_progress=on_progress, current=current, total=total)
    if accepted_only:
        ciphers = [row for row in ciphers if row["state"] == "accepted"]
    return {
        "host": host,
        "port": port,
        "certificate_verified": False,
        "protocols": protocols,
        "ciphers": ciphers,
    }
