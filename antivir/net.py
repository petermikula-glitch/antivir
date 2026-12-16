"""Síťová komunikace: ověřování certifikátů přes Windows a opakování při výpadku spojení.

Python v zabaleném programu ověřuje certifikáty serverů sám (OpenSSL) a neumí si dohledat
chybějící mezilehlý certifikát – některé servery (např. urlhaus-api.abuse.ch) ho neposílají
a prohlížeč si ho stáhne sám. Knihovna truststore proto předá ověření přímo Windows,
stejně jako to dělá prohlížeč Edge nebo Chrome.
"""

from __future__ import annotations

import http.client
import logging
import socket
import ssl
import time
import urllib.error
import urllib.request
from typing import Callable, TypeVar

log = logging.getLogger(__name__)

T = TypeVar("T")
_CTX: ssl.SSLContext | None = None
RETRY_HTTP = (429, 500, 502, 503, 504)


def ssl_context() -> ssl.SSLContext:
    global _CTX
    if _CTX is None:
        try:
            import truststore

            _CTX = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        except Exception as exc:  # pragma: no cover - truststore je v requirements
            log.debug("truststore není k dispozici (%s), používám výchozí ověřování", exc)
            _CTX = ssl.create_default_context()
    return _CTX


def urlopen(req, timeout: float = 60):
    """Jako urllib.request.urlopen, ale s ověřováním certifikátů přes systém."""
    return urllib.request.urlopen(req, timeout=timeout, context=ssl_context())


def is_cert_error(exc: BaseException) -> bool:
    reason = getattr(exc, "reason", exc)
    return isinstance(reason, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(reason)


def is_transient(exc: BaseException) -> bool:
    """Chyby, u kterých má smysl to zkusit znovu (přerušené spojení, přetížený server)."""
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in RETRY_HTTP
    if is_cert_error(exc):
        return False
    if isinstance(exc, urllib.error.URLError):
        exc = exc.reason if isinstance(exc.reason, BaseException) else exc
    return isinstance(exc, (http.client.IncompleteRead, http.client.RemoteDisconnected, ConnectionError,
                            TimeoutError, socket.timeout, ssl.SSLEOFError, urllib.error.URLError))


def retry(fn: Callable[[], T], attempts: int = 3, delay: float = 2.0,
          sleep: Callable[[float], None] = time.sleep) -> T:
    for n in range(attempts):
        try:
            return fn()
        except Exception as exc:
            if n == attempts - 1 or not is_transient(exc):
                raise
            log.info("Síťová chyba (%s), zkouším znovu za %.0f s", exc, delay * (n + 1))
            sleep(delay * (n + 1))
    raise AssertionError("unreachable")  # pragma: no cover


def describe(exc: BaseException) -> str:
    """Krátký a srozumitelný popis síťové chyby."""
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code}"
    if is_cert_error(exc):
        return "nelze ověřit certifikát serveru (zkontrolujte datum a čas ve Windows)"
    if isinstance(exc, urllib.error.URLError):
        reason = str(exc.reason)
        if "403" in reason:
            return "přístup odmítnut (403)"
        return "server nedostupný – " + reason[:80]
    if isinstance(exc, http.client.IncompleteRead):
        return "spojení se přerušilo během stahování"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "vypršel časový limit spojení"
    text = str(exc) or type(exc).__name__
    if type(exc).__name__ not in text:
        text = f"{type(exc).__name__}: {text}"
    return text[:160]
