"""Header + TLS triage — the core edge of crumbtrail.

For each live host, one HTTPS pass collects:
  * response headers (security headers, tech-leak headers)
  * a CORS reflection probe (does it reflect our Origin + allow credentials?)
  * a capped body sample for deserialisation-bait fingerprinting
  * TLS posture: negotiated version/cipher, cert expiry/hostname, and an
    active probe for whether legacy TLS 1.0 / 1.1 still handshake.

This is deliberately read-only reconnaissance: a GET, a CORS GET, and a
handful of TLS handshakes. No payloads, no exploitation.
"""

from __future__ import annotations

import asyncio
import re
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone

import aiohttp

from .http import OutOfScope, scoped_get
from .scope import Scope

_UA = "crumbtrail/0.1 (+passive-recon)"
_BODY_CAP = 64 * 1024  # 64 KB is plenty to catch serialised blobs; keeps RAM down
_PROBE_ORIGIN = "https://crumbtrail.evil.example"

# Deserialisation-bait signatures: markers that a framework is round-tripping
# serialised objects through a client-controllable channel.
_DESER_SIGNATURES = {
    "java_viewstate": re.compile(r"rO0AB", re.I),            # base64 of Java serialized stream (0xACED0005)
    "dotnet_viewstate": re.compile(r"__VIEWSTATE", re.I),    # ASP.NET ViewState
    "php_object": re.compile(r"(^|[=;&\"'])O:\d+:\"", re.I),  # PHP serialized object
    "java_jsf": re.compile(r"javax\.faces\.ViewState|jakarta\.faces\.ViewState", re.I),
    "python_pickle_b64": re.compile(r"gASV|gAJ|gAN", ),       # common pickle protocol base64 prefixes
}


@dataclass
class TLSInfo:
    reachable: bool = False
    negotiated_version: str | None = None
    cipher: str | None = None
    cert_cn: str | None = None
    cert_expires: str | None = None
    days_to_expiry: int | None = None
    hostname_matches: bool | None = None
    legacy_tls10: bool = False
    legacy_tls11: bool = False
    error: str | None = None


@dataclass
class HostTriage:
    host: str
    scheme: str = "https"
    status: int | None = None
    reachable: bool = False
    headers: dict[str, str] = field(default_factory=dict)
    cors_reflects_origin: bool = False
    cors_allows_credentials: bool = False
    deser_hits: list[str] = field(default_factory=list)
    deser_locations: list[str] = field(default_factory=list)
    deser_blobs: list[str] = field(default_factory=list)  # captured blob text, for --crumble handoff
    tls: TLSInfo = field(default_factory=TLSInfo)
    redirect_blocked: str | None = None  # out-of-scope host a redirect pointed to; never contacted
    error: str | None = None


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------

async def _http_pass(session: aiohttp.ClientSession, host: str, scope: Scope) -> HostTriage:
    t = HostTriage(host=host)
    url = f"https://{host}/"
    try:
        async with scoped_get(
            session, url, scope,
            headers={"User-Agent": _UA, "Origin": _PROBE_ORIGIN},
            timeout=aiohttp.ClientTimeout(total=20),
        ) as (resp, t.redirect_blocked):
            t.reachable = True
            t.status = resp.status
            t.headers = {k.lower(): v for k, v in resp.headers.items()}

            # CORS reflection check against our throwaway Origin
            acao = t.headers.get("access-control-allow-origin", "")
            acac = t.headers.get("access-control-allow-credentials", "")
            if acao == _PROBE_ORIGIN or acao == "*":
                t.cors_reflects_origin = True
            if acac.strip().lower() == "true":
                t.cors_allows_credentials = True

            # Capped body read for deserialisation fingerprinting
            body = await resp.content.read(_BODY_CAP)
            text = body.decode("latin-1", errors="replace")
            _scan_deser(t, text, resp)
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError, OutOfScope) as exc:
        t.error = f"{type(exc).__name__}: {exc}"
    return t


def _scan_deser(t: HostTriage, body: str, resp: aiohttp.ClientResponse) -> None:
    """Look for serialised-object markers in body, set-cookie, and headers."""
    haystacks = {"body": body}
    # Cookies are a classic home for serialised blobs
    cookie_blob = "; ".join(resp.headers.getall("set-cookie", []))
    if cookie_blob:
        haystacks["set-cookie"] = cookie_blob
    # Any other reflective header values
    haystacks["headers"] = " ".join(f"{k}:{v}" for k, v in resp.headers.items())

    for name, rx in _DESER_SIGNATURES.items():
        for loc, hay in haystacks.items():
            m = rx.search(hay)
            if m:
                if name not in t.deser_hits:
                    t.deser_hits.append(name)
                t.deser_locations.append(f"{name}@{loc}")
                blob = _extract_blob(name, hay, m.start())
                if blob and blob not in t.deser_blobs and len(t.deser_blobs) < 6:
                    t.deser_blobs.append(blob)
                break


# base64 / url-safe run, plus PHP/serialize chars for the text grammars
_BLOB_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-%")
_WIDE_FORMATS = {"php_object", "node_serialize"}


def _extract_blob(name: str, hay: str, idx: int) -> str:
    """Pull the serialised token around a signature match, to hand to crumble."""
    if name in _WIDE_FORMATS:
        # grammar-delimited / free-form: grab a generous window from the match
        return hay[idx:idx + 8192]
    # base64/hex-ish token: expand over the blob charset around the match
    i = idx
    while i > 0 and hay[i - 1] in _BLOB_CHARS:
        i -= 1
    j = idx
    while j < len(hay) and hay[j] in _BLOB_CHARS:
        j += 1
    token = hay[i:j]
    return token[:8192] if len(token) >= 16 else ""


# ---------------------------------------------------------------------------
# TLS layer
# ---------------------------------------------------------------------------

def _blocking_tls_main(host: str, port: int = 443) -> TLSInfo:
    """Negotiate TLS and read version/cipher, then read the cert details.

    Two connections on purpose:
      1. A non-verifying handshake that ALWAYS succeeds if TLS is up, so we
         capture negotiated version + cipher even for broken certs.
      2. A verifying handshake whose success/failure IS the cert signal
         (expiry, hostname mismatch), and whose success gives us a parsed cert.
    """
    info = TLSInfo()

    # --- Connection 1: capture version/cipher regardless of cert validity ---
    permissive = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    permissive.check_hostname = False
    permissive.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            with permissive.wrap_socket(sock, server_hostname=host) as ss:
                info.reachable = True
                info.negotiated_version = ss.version()
                ci = ss.cipher()
                info.cipher = ci[0] if ci else None
    except (ssl.SSLError, socket.timeout, socket.gaierror, OSError) as exc:
        info.error = f"{type(exc).__name__}: {exc}"
        return info

    # --- Connection 2: verifying, to parse cert + surface validity problems ---
    verifying = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            with verifying.wrap_socket(sock, server_hostname=host) as ss:
                _read_cert(info, ss.getpeercert(), host)
                info.hostname_matches = True  # verify + check_hostname both passed
    except ssl.SSLCertVerificationError as exc:
        reason = str(exc).lower()
        if "hostname mismatch" in reason or "doesn't match" in reason:
            info.hostname_matches = False
        # "certificate has expired" etc. is captured via days_to_expiry below
        # when obtainable; stash the raw reason so the operator sees it.
        info.error = (info.error + "; " if info.error else "") + f"cert: {exc}"
    except (ssl.SSLError, socket.timeout, socket.gaierror, OSError):
        pass
    return info


def _read_cert(info: TLSInfo, cert: dict | None, host: str) -> None:
    if not cert:
        return
    subject = dict(x[0] for x in cert.get("subject", ()))
    info.cert_cn = subject.get("commonName")
    not_after = cert.get("notAfter")
    if not_after:
        try:
            exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            info.cert_expires = exp.isoformat()
            info.days_to_expiry = (exp - datetime.now(timezone.utc)).days
        except ValueError:
            pass


def _probe_legacy(host: str, proto: ssl.TLSVersion, port: int = 443) -> bool:
    """Return True if the server completes a handshake pinned to a legacy version."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = proto
        ctx.maximum_version = proto
    except (ValueError, OSError):
        # This Python/OpenSSL build refuses to even offer the legacy version.
        return False
    try:
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                return ss.version() in ("TLSv1", "TLSv1.1")
    except (ssl.SSLError, socket.timeout, socket.gaierror, OSError):
        return False


async def _tls_pass(host: str) -> TLSInfo:
    loop = asyncio.get_running_loop()
    info = await loop.run_in_executor(None, _blocking_tls_main, host)
    if info.reachable:
        info.legacy_tls10 = await loop.run_in_executor(
            None, _probe_legacy, host, ssl.TLSVersion.TLSv1
        )
        info.legacy_tls11 = await loop.run_in_executor(
            None, _probe_legacy, host, ssl.TLSVersion.TLSv1_1
        )
    return info


# ---------------------------------------------------------------------------
# Public entry
# ---------------------------------------------------------------------------

async def triage_host(session: aiohttp.ClientSession, host: str, scope: Scope) -> HostTriage:
    """Run the HTTP and TLS passes concurrently for one host."""
    http_task = asyncio.create_task(_http_pass(session, host, scope))
    tls_task = asyncio.create_task(_tls_pass(host))
    t = await http_task
    t.tls = await tls_task
    return t
