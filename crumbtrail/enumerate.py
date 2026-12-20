"""Passive-first enumeration + live-host resolution.

Stage 1: pull subdomains from certificate transparency (crt.sh). Passive means
no packets to the target, no WAF tripwires, low RAM.
Stage 2: resolve candidates with the system resolver, concurrently but capped.

Everything is gated through Scope.in_scope() so out-of-scope hosts never make
it past this stage.
"""

from __future__ import annotations

import asyncio
import json
import socket
from dataclasses import dataclass

import aiohttp

from .scope import Scope

CRT_SH_URL = "https://crt.sh/?q=%25.{domain}&output=json"
_UA = "crumbtrail/0.1 (+passive-recon)"


@dataclass
class LiveHost:
    host: str
    addresses: list[str]


async def _fetch_crtsh(session: aiohttp.ClientSession, domain: str) -> set[str]:
    """Fetch and parse crt.sh JSON for one apex. Returns candidate hostnames."""
    url = CRT_SH_URL.format(domain=domain)
    found: set[str] = set()
    try:
        async with session.get(url, headers={"User-Agent": _UA}, timeout=aiohttp.ClientTimeout(total=30)) as resp:
            if resp.status != 200:
                return found
            text = await resp.text()
    except (aiohttp.ClientError, asyncio.TimeoutError):
        return found

    # crt.sh occasionally returns concatenated JSON objects on some paths;
    # the ?output=json endpoint returns a proper array, but be defensive.
    try:
        rows = json.loads(text)
    except json.JSONDecodeError:
        try:
            rows = json.loads("[" + text.replace("}\n{", "},{") + "]")
        except json.JSONDecodeError:
            return found

    for row in rows:
        name_value = row.get("name_value", "")
        for name in name_value.splitlines():
            name = name.strip().lstrip("*.").lower()
            if name and "@" not in name:
                found.add(name)
    return found


async def _resolve(host: str, sem: asyncio.Semaphore) -> LiveHost | None:
    """Resolve a hostname to A/AAAA records using the system resolver off-thread."""
    loop = asyncio.get_running_loop()
    async with sem:
        try:
            infos = await loop.run_in_executor(
                None, lambda: socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            )
        except (socket.gaierror, UnicodeError, OSError):
            return None
    addrs = sorted({info[4][0] for info in infos})
    return LiveHost(host=host, addresses=addrs) if addrs else None


async def enumerate_scope(
    scope: Scope,
    *,
    resolve_concurrency: int = 50,
    extra_hosts: list[str] | None = None,
) -> list[LiveHost]:
    """Run passive enumeration for every apex in scope, then resolve + gate.

    extra_hosts lets you inject known hosts (e.g. from the program brief) that
    CT might miss. They are gated by scope just like discovered ones.
    """
    candidates: set[str] = set(extra_hosts or [])
    # Hosts the scope names outright need no discovering.
    candidates |= {p for p in scope.in_patterns if "*" not in p}

    async with aiohttp.ClientSession() as session:
        results = await asyncio.gather(
            *(_fetch_crtsh(session, apex) for apex in scope.apex_domains())
        )
    for s in results:
        candidates |= s

    # Gate BEFORE resolving so we never even DNS an out-of-scope host.
    in_scope_candidates = sorted(h for h in candidates if scope.in_scope(h))

    sem = asyncio.Semaphore(resolve_concurrency)
    resolved = await asyncio.gather(*(_resolve(h, sem) for h in in_scope_candidates))
    return [r for r in resolved if r is not None]
