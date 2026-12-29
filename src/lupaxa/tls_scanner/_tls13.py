"""TLS 1.3 cipher probes for Python builds without SSLContext.set_ciphersuites."""

from __future__ import annotations

import ctypes
import select
import socket
import ssl
import sys
import sysconfig
import time
from pathlib import Path

_TLS1_3_VERSION = 0x0304
_SSL_CTRL_SET_TLSEXT_HOSTNAME = 55
_SSL_CTRL_SET_MIN_PROTO_VERSION = 123
_SSL_CTRL_SET_MAX_PROTO_VERSION = 124
_TLSEXT_NAMETYPE_HOST_NAME = 0
_SSL_ERROR_WANT_READ = 2
_SSL_ERROR_WANT_WRITE = 3
_OPENSSL_VERSION = 0

_LIB: ctypes.CDLL | None = None
_LIB_LOADED = False


def probe_tls13_cipher(host: str, port: int, timeout: float, name: str) -> dict[str, object]:
    """Probe one TLS 1.3 cipher suite through OpenSSL."""
    lib = _libssl()
    if lib is None:
        return {"name": name, "protocol": "TLSv1.3", "state": "unavailable", "negotiated": None}
    context = lib.SSL_CTX_new(lib.TLS_client_method())
    if not context:
        return {"name": name, "protocol": "TLSv1.3", "state": "unavailable", "negotiated": None}
    try:
        lib.SSL_CTX_ctrl(context, _SSL_CTRL_SET_MIN_PROTO_VERSION, _TLS1_3_VERSION, None)
        lib.SSL_CTX_ctrl(context, _SSL_CTRL_SET_MAX_PROTO_VERSION, _TLS1_3_VERSION, None)
        if lib.SSL_CTX_set_ciphersuites(context, name.encode("ascii")) != 1:
            return {"name": name, "protocol": "TLSv1.3", "state": "unavailable", "negotiated": None}
        lib.SSL_CTX_set_verify(context, 0, None)
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
        except OSError:
            return {"name": name, "protocol": "TLSv1.3", "state": "connection_error", "negotiated": None}
        with sock:
            return _handshake(lib, context, sock, host, timeout, name)
    finally:
        lib.SSL_CTX_free(context)


def _handshake(lib: ctypes.CDLL, context: int, sock: socket.socket, host: str, timeout: float, name: str) -> dict[str, object]:
    ssl_obj = lib.SSL_new(context)
    if not ssl_obj:
        return {"name": name, "protocol": "TLSv1.3", "state": "unavailable", "negotiated": None}
    try:
        if lib.SSL_set_fd(ssl_obj, sock.fileno()) != 1:
            return {"name": name, "protocol": "TLSv1.3", "state": "connection_error", "negotiated": None}
        host_buf = ctypes.create_string_buffer(host.encode("idna"))
        lib.SSL_ctrl(ssl_obj, _SSL_CTRL_SET_TLSEXT_HOSTNAME, _TLSEXT_NAMETYPE_HOST_NAME, ctypes.cast(host_buf, ctypes.c_void_p))
        if not _connect(lib, ssl_obj, sock, timeout):
            return {"name": name, "protocol": "TLSv1.3", "state": "rejected", "negotiated": None}
        cipher = lib.SSL_get_current_cipher(ssl_obj)
        negotiated_raw = None if not cipher else lib.SSL_CIPHER_get_name(cipher)
        negotiated = None if negotiated_raw is None else negotiated_raw.decode("ascii")
        lib.SSL_shutdown(ssl_obj)
        state = "accepted" if negotiated == name else "rejected"
        return {"name": name, "protocol": "TLSv1.3", "state": state, "negotiated": negotiated if state == "accepted" else None}
    finally:
        lib.SSL_free(ssl_obj)


def _connect(lib: ctypes.CDLL, ssl_obj: int, sock: socket.socket, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while True:
        result = lib.SSL_connect(ssl_obj)
        if result == 1:
            return True
        error = lib.SSL_get_error(ssl_obj, result)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        if error == _SSL_ERROR_WANT_READ:
            select.select([sock], [], [], remaining)
        elif error == _SSL_ERROR_WANT_WRITE:
            select.select([], [sock], [], remaining)
        else:
            return False


def _libssl() -> ctypes.CDLL | None:
    global _LIB, _LIB_LOADED
    if _LIB_LOADED:
        return _LIB
    _LIB_LOADED = True
    expected = ssl.OPENSSL_VERSION
    for candidate in _library_candidates():
        try:
            lib = ctypes.CDLL(candidate)
        except OSError:
            continue
        if _openssl_version(lib) != expected:
            continue
        _bind(lib)
        _LIB = lib
        return lib
    return None


def _openssl_version(lib: ctypes.CDLL) -> str | None:
    try:
        lib.OpenSSL_version.argtypes = [ctypes.c_int]
        lib.OpenSSL_version.restype = ctypes.c_char_p
        raw = lib.OpenSSL_version(_OPENSSL_VERSION)
    except AttributeError:
        return None
    if not isinstance(raw, bytes):
        return None
    return raw.decode("ascii", "replace")


def _bind(lib: ctypes.CDLL) -> None:
    lib.TLS_client_method.restype = ctypes.c_void_p
    lib.SSL_CTX_new.argtypes = [ctypes.c_void_p]
    lib.SSL_CTX_new.restype = ctypes.c_void_p
    lib.SSL_CTX_free.argtypes = [ctypes.c_void_p]
    lib.SSL_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
    lib.SSL_CTX_ctrl.restype = ctypes.c_long
    lib.SSL_CTX_set_ciphersuites.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.SSL_CTX_set_ciphersuites.restype = ctypes.c_int
    lib.SSL_CTX_set_verify.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
    lib.SSL_new.argtypes = [ctypes.c_void_p]
    lib.SSL_new.restype = ctypes.c_void_p
    lib.SSL_free.argtypes = [ctypes.c_void_p]
    lib.SSL_set_fd.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.SSL_set_fd.restype = ctypes.c_int
    lib.SSL_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
    lib.SSL_ctrl.restype = ctypes.c_long
    lib.SSL_connect.argtypes = [ctypes.c_void_p]
    lib.SSL_connect.restype = ctypes.c_int
    lib.SSL_get_error.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.SSL_get_error.restype = ctypes.c_int
    lib.SSL_get_current_cipher.argtypes = [ctypes.c_void_p]
    lib.SSL_get_current_cipher.restype = ctypes.c_void_p
    lib.SSL_CIPHER_get_name.argtypes = [ctypes.c_void_p]
    lib.SSL_CIPHER_get_name.restype = ctypes.c_char_p
    lib.SSL_shutdown.argtypes = [ctypes.c_void_p]
    lib.SSL_shutdown.restype = ctypes.c_int


def _library_candidates() -> list[str]:
    names: list[str] = []
    if sys.platform == "win32":
        filenames = ["libssl-3.dll", "libssl-3-x64.dll", "libssl-1_1.dll", "libssl-1_1-x64.dll"]
    elif sys.platform == "darwin":
        filenames = ["libssl.3.dylib", "libssl.dylib"]
    else:
        filenames = ["libssl.so.3", "libssl.so.1.1", "libssl.so"]
    directories = [Path(sys.base_prefix), Path(sys.base_prefix) / "DLLs", Path(sys.executable).resolve().parent]
    libdir = sysconfig.get_config_var("LIBDIR")
    if isinstance(libdir, str) and libdir:
        directories.append(Path(libdir))
    if sys.platform == "darwin":
        directories.extend(
            [
                Path("/opt/homebrew/opt/openssl@3/lib"),
                Path("/opt/homebrew/opt/openssl/lib"),
                Path("/usr/local/opt/openssl@3/lib"),
                Path("/usr/local/opt/openssl/lib"),
            ]
        )
    for directory in directories:
        for filename in filenames:
            names.append(str(directory / filename))
    names.extend(filenames)
    seen: set[str] = set()
    unique: list[str] = []
    for name in names:
        if name not in seen:
            seen.add(name)
            unique.append(name)
    return unique
