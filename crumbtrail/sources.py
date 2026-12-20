"""Extra host sources: Subfinder, and the Wayback Machine.

Neither sends anything to the target. Subfinder looks hosts up in public
datasets (run here, or read from a saved file); Wayback asks the Internet Archive which URLs it has
seen. Hosts from here are only candidates: Scope.in_scope() filters them before
anything is resolved, the same as hosts from crt.sh.
"""

from __future__ import annotations

import asyncio
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Iterable
from urllib.parse import parse_qsl, urlsplit

import aiohttp

from .scope import Scope

CDX_URL = "https://web.archive.org/cdx/search/cdx"
_UA = "crumbtrail/0.7 (+passive-recon)"
# (collapse duplicates?, archived URLs to ask for, seconds to wait), per attempt.
# Collapsing gives the best list, but the archive has to scan everything first and
# often times out on big domains. Without it we get repeats, but we get an answer.
_ATTEMPTS = ((True, 10_000, 40), (False, 10_000, 60), (False, 1_000, 40))
_RETRY_WAIT = 5  # seconds, longer each time
_SUBFINDER_MINUTES = 5  # per domain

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


def find_subfinder() -> str | None:
    """Path to the subfinder binary. Cron has a short PATH, so check Go's bin too."""
    return shutil.which("subfinder") or shutil.which("subfinder", path=str(Path.home() / "go" / "bin"))


def run_subfinder(scope: Scope, binary: str) -> set[str]:
    """Run Subfinder on each wildcard entry's domain and return what it finds."""
    domains = [d for d, match in wayback_queries(scope) if match == "domain" and _host(d)]
    if not domains:
        print("[subfinder] no wildcard entries in scope, so nothing to look up", file=sys.stderr)
    found: set[str] = set()
    for domain in domains:
        print(f"[subfinder] looking up {domain}", file=sys.stderr)
        cmd = [binary, "-silent", "-duc", "-max-time", str(_SUBFINDER_MINUTES), "-d", domain]
        try:
            done = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                  errors="replace", timeout=_SUBFINDER_MINUTES * 60 + 30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"[subfinder] {domain} failed ({type(exc).__name__}); carrying on without it", file=sys.stderr)
            continue
        if done.returncode:
            why = (done.stderr.strip().splitlines() or [f"exit code {done.returncode}"])[-1]
            print(f"[subfinder] {domain} failed ({why}); carrying on without it", file=sys.stderr)
        found |= parse_subfinder(done.stdout.splitlines())
    return found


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


async def _ask_archive(session: aiohttp.ClientSession, base: str, domain: str, match: str) -> tuple[str | None, str]:
    """Return (text, "") on success, or (None, reason)."""
    reason = ""
    for attempt, (collapse, limit, seconds) in enumerate(_ATTEMPTS):
        if attempt:
            print(f"[wayback] {domain}: {reason}, trying a lighter request", file=sys.stderr)
            await asyncio.sleep(_RETRY_WAIT * attempt)
        params = {"url": domain, "matchType": match, "fl": "original", "limit": str(limit)}
        if collapse:
            params["collapse"] = "urlkey"
        try:
            async with session.get(base, params=params, timeout=aiohttp.ClientTimeout(total=seconds)) as resp:
                if resp.status == 200:
                    text = await resp.text(errors="replace")
                    if not collapse and len(text.splitlines()) >= limit:
                        print(f"[wayback] {domain}: only got part of the archive's list", file=sys.stderr)
                    return text, ""
                reason = f"HTTP {resp.status}"
                if resp.status != 429 and resp.status < 500:
                    break  # refused, so asking again won't help
        except asyncio.TimeoutError:
            reason = "timed out"
        except aiohttp.ClientError as exc:
            reason = f"{type(exc).__name__}: {exc}"
    return None, reason


async def fetch_wayback(scope: Scope, *, base: str = CDX_URL) -> tuple[dict[str, set[str]], dict[str, str]]:
    """Return ({host: parameter names}, {domain whose lookup failed: reason})."""
    hosts: dict[str, set[str]] = {}
    failed: dict[str, str] = {}
    async with aiohttp.ClientSession(headers={"User-Agent": _UA}) as session:
        # One at a time: the Internet Archive is a free service.
        for domain, match in wayback_queries(scope):
            print(f"[wayback] asking about {domain} (can take a minute or two)", file=sys.stderr)
            text, reason = await _ask_archive(session, base, domain, match)
            if text is None:
                failed[domain] = reason
                continue
            for host, names in parse_urls(text.splitlines()).items():
                hosts.setdefault(host, set()).update(names)
    return hosts, failed
