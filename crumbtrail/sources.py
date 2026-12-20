"""Extra host sources: a Subfinder results file, and the Wayback Machine.

Neither sends anything to the target. Subfinder is run separately and its
output read from a file; Wayback asks the Internet Archive which URLs it has
seen. Hosts from here are only candidates: Scope.in_scope() filters them before
anything is resolved, the same as hosts from crt.sh.
"""

from __future__ import annotations

import asyncio
import json
import re
import sys
from typing import Iterable
from urllib.parse import parse_qsl, urlsplit

import aiohttp

from .scope import Scope

CDX_URL = "https://web.archive.org/cdx/search/cdx"
_UA = "crumbtrail/0.7 (+passive-recon)"
_LIMIT = 10_000  # archived URLs per scope entry
_TIMEOUT = aiohttp.ClientTimeout(total=90)

_HOST_RX = re.compile(r"^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$")
_PARAM_RX = re.compile(r"^[A-Za-z_][\w.\-\[\]]{0,39}$")


def _host(value: str) -> str | None:
    value = value.strip().lower().rstrip(".").removeprefix("*.")
    return value if _HOST_RX.match(value) else None


def parse_subfinder(lines: Iterable[str]) -> set[str]:
    """Hostnames from Subfinder output: plain (one per line) or JSON lines (-oJ)."""
    found: set[str] = set()
    for line in lines:
        line = line.strip()
        if line.startswith("{"):
            try:
                line = str(json.loads(line).get("host", ""))
            except json.JSONDecodeError:
                continue
        if host := _host(line):
            found.add(host)
    return found


def read_subfinder(path: str) -> set[str]:
    """Read Subfinder output from a file, or from stdin when path is '-'."""
    if path == "-":
        return parse_subfinder(sys.stdin)
    with open(path, encoding="utf-8", errors="replace") as fh:
        return parse_subfinder(fh)


def parse_urls(urls: Iterable[str]) -> dict[str, set[str]]:
    """Map each host in a list of URLs to the query parameter names seen on it."""
    hosts: dict[str, set[str]] = {}
    for url in urls:
        try:
            parts = urlsplit(url.strip())
            host = _host(parts.hostname or "")
            names = {name for name, _ in parse_qsl(parts.query, keep_blank_values=True)}
        except ValueError:
            continue
        if host:
            hosts.setdefault(host, set()).update(n for n in names if _PARAM_RX.match(n))
    return hosts


def wayback_queries(scope: Scope) -> list[tuple[str, str]]:
    """One (domain, matchType) query per in-scope entry.

    '*.example.com' asks about example.com and everything under it. A plain
    host asks about that host only.
    """
    queries = set()
    for pattern in scope.in_patterns:
        labels = pattern.split(".")
        wild = "*" in labels
        if wild:
            labels = labels[len(labels) - labels[::-1].index("*"):]
        if len(labels) >= 2:
            queries.add((".".join(labels), "domain" if wild else "host"))
    return sorted(queries)


async def fetch_wayback(scope: Scope, *, base: str = CDX_URL) -> tuple[dict[str, set[str]], list[str]]:
    """Return ({host: parameter names}, [domains whose lookup failed])."""
    hosts: dict[str, set[str]] = {}
    failed: list[str] = []
    async with aiohttp.ClientSession(headers={"User-Agent": _UA}, timeout=_TIMEOUT) as session:
        # One at a time: the Internet Archive is a free service.
        for domain, match in wayback_queries(scope):
            params = {"url": domain, "matchType": match, "fl": "original",
                      "collapse": "urlkey", "limit": str(_LIMIT)}
            try:
                async with session.get(base, params=params) as resp:
                    if resp.status != 200:
                        failed.append(domain)
                        continue
                    text = await resp.text(errors="replace")
            except (aiohttp.ClientError, asyncio.TimeoutError):
                failed.append(domain)
                continue
            for host, names in parse_urls(text.splitlines()).items():
                hosts.setdefault(host, set()).update(names)
    return hosts, failed
