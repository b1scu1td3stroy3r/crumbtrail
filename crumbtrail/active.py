"""Active parameter discovery — the --active stage.

Runs ONLY on the top-ranked hosts from the passive pipeline, so it stays
selective (and friendly to an 8GB box and a program's rate limits). It finds
hidden/reflected query parameters: input the application echoes back is a
direct XSS / injection / SSRF candidate, and a reflected param sitting next to
a deserialisation signature is a strong lead.

Technique: distinct-canary batching. Each candidate name in a batch gets its
own unique token as its value, in one request; whichever tokens come back in
the response identify exactly which names reflect — no binary-search recursion
needed. A junk control param per batch catches apps that echo the whole query
string indiscriminately, so we don't report every name as a false positive.

Read-only: GETs with benign canary values. No payloads, no exploitation.
"""

from __future__ import annotations

import asyncio
import secrets
from dataclasses import dataclass, field

import aiohttp

from .http import OutOfScope, scoped_get
from .scope import Scope

_UA = "crumbtrail/0.2 (+active-triage)"
_BODY_CAP = 128 * 1024

# Compact, high-signal wordlist of parameters worth probing. Override with
# --wordlist for a bigger list (SecLists burp-parameter-names, etc.).
COMMON_PARAMS: list[str] = list(dict.fromkeys([
    "id", "page", "q", "query", "search", "s", "lang", "debug", "test", "redirect",
    "url", "next", "return", "returnurl", "return_url", "callback", "cb", "jsonp",
    "file", "path", "dir", "download", "read", "include", "template", "view",
    "action", "cmd", "exec", "func", "function", "method", "mode", "type", "format",
    "output", "data", "input", "value", "key", "token", "auth", "user", "username",
    "email", "name", "order", "sort", "filter", "limit", "offset", "start", "end",
    "from", "to", "date", "year", "ref", "source", "src", "dest", "target", "host",
    "domain", "ip", "port", "proxy", "xml", "json", "preview", "render", "show",
    "hide", "enable", "disable", "admin", "role", "level", "access", "api", "v",
    "version", "env", "config", "setting", "option", "flag", "force", "override",
    "raw", "continue", "goto", "out", "image", "img", "document", "doc", "report",
    "field", "fields",
]))


@dataclass
class ParamFindings:
    host: str
    reflected: list[str] = field(default_factory=list)
    echoes_arbitrary: bool = False
    tested: int = 0
    error: str | None = None


async def _get(session: aiohttp.ClientSession, host: str, scope: Scope, params: dict[str, str]) -> str:
    url = f"https://{host}/"
    async with scoped_get(
        session, url, scope,
        params=params,
        headers={"User-Agent": _UA},
        timeout=aiohttp.ClientTimeout(total=15),
    ) as (resp, _):
        body = await resp.content.read(_BODY_CAP)
        return body.decode("latin-1", errors="replace")


async def _test_batch(
    session: aiohttp.ClientSession, host: str, scope: Scope, chunk: list[str], sem: asyncio.Semaphore
) -> tuple[list[str], bool]:
    """Return (names in chunk whose canary reflected, indiscriminate_echo?)."""
    token = secrets.token_hex(4)
    params: dict[str, str] = {}
    canary_to_name: dict[str, str] = {}
    for i, name in enumerate(chunk):
        canary = f"{token}{i:02d}z"
        params[name] = canary
        canary_to_name[canary] = name
    # Junk control name with its own canary: if THIS reflects, the app echoes
    # arbitrary query input, so per-name reflection is meaningless.
    control_canary = f"{token}ctlz"
    params["zz" + secrets.token_hex(3)] = control_canary

    async with sem:
        try:
            text = await _get(session, host, scope, params)
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError, OutOfScope):
            return [], False

    if control_canary in text:
        return [], True
    reflected = [name for canary, name in canary_to_name.items() if canary in text]
    return reflected, False


async def discover_params(
    session: aiohttp.ClientSession,
    host: str,
    scope: Scope,
    names: list[str] | None = None,
    *,
    concurrency: int = 10,
    batch: int = 20,
) -> ParamFindings:
    """Probe `names` against host and report which reflect in the response."""
    names = names if names is not None else COMMON_PARAMS
    pf = ParamFindings(host=host, tested=len(names))
    if not names:
        return pf

    sem = asyncio.Semaphore(concurrency)
    batches = [names[i : i + batch] for i in range(0, len(names), batch)]
    results = await asyncio.gather(*(_test_batch(session, host, scope, b, sem) for b in batches))

    for reflected, indiscriminate in results:
        if indiscriminate:
            pf.echoes_arbitrary = True
        else:
            pf.reflected.extend(reflected)

    # An indiscriminate echo overrides per-name hits: report the behaviour,
    # not a noisy list of every parameter.
    if pf.echoes_arbitrary:
        pf.reflected = []
    else:
        pf.reflected = sorted(set(pf.reflected))
    return pf
