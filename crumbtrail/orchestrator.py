"""Async orchestrator — ties the four stages into one run.

    scope -> passive enumerate -> concurrent triage -> score + rank

Concurrency is capped (default 20) so an 8GB box stays comfortable and you
stay well inside a program's rate-of-testing expectations.
"""

from __future__ import annotations

import asyncio
import sys
from dataclasses import asdict, dataclass, field

import aiohttp

from .active import COMMON_PARAMS, discover_params
from .enumerate import LiveHost, enumerate_scope
from .scope import Scope
from .scoring import Finding, ScoredHost, add_param_findings, rank, score_host
from .sources import fetch_wayback
from .triage import triage_host

_CRUMBLE_WEIGHT = {"critical": 30, "high": 20, "medium": 10, "low": 3, "none": 0}
_MAX_ARCHIVED_PARAMS = 100  # per host, so one huge archive can't flood --active


@dataclass
class RunResult:
    scope_apexes: list[str]
    live_hosts: list[str]
    ranked: list[ScoredHost] = field(default_factory=list)
    sources: dict[str, list[str]] = field(default_factory=dict)          # live host -> imported sources that listed it
    archived_params: dict[str, list[str]] = field(default_factory=dict)  # live host -> parameter names seen by Wayback

    def to_dict(self) -> dict:
        return {
            "scope_apexes": self.scope_apexes,
            "live_hosts": self.live_hosts,
            "sources": self.sources,
            "archived_params": self.archived_params,
            "ranked": [
                {
                    "host": s.host,
                    "score": s.score,
                    "top_reason": s.top_reason,
                    "params": s.params,
                    "findings": [asdict(f) for f in s.findings],
                }
                for s in self.ranked
            ],
        }


async def _triage_all(hosts: list[LiveHost], scope: Scope, concurrency: int) -> list[ScoredHost]:
    sem = asyncio.Semaphore(concurrency)
    connector = aiohttp.TCPConnector(limit=concurrency, ssl=False)
    scored: list[ScoredHost] = []

    async with aiohttp.ClientSession(connector=connector) as session:
        async def _one(h: LiveHost) -> None:
            async with sem:
                t = await triage_host(session, h.host, scope)
            if t.redirect_blocked:
                print(f"[scope] {h.host} redirects to {t.redirect_blocked}, which is out of scope; not followed",
                      file=sys.stderr)
            scored.append(score_host(t))

        await asyncio.gather(*(_one(h) for h in hosts))
    return scored


def _names_for(host: str, wordlist: list[str] | None, archived: dict[str, list[str]]) -> list[str]:
    seen = archived.get(host, [])[:_MAX_ARCHIVED_PARAMS]
    return list(dict.fromkeys([*seen, *(wordlist or COMMON_PARAMS)]))


async def _active_pass(
    ranked: list[ScoredHost], scope: Scope, top: int, wordlist: list[str] | None, concurrency: int,
    archived: dict[str, list[str]],
) -> list[ScoredHost]:
    """Run parameter discovery on the top N ranked hosts, then re-sort.

    Names the host really used (from Wayback) are tried before the wordlist.
    """
    targets = ranked[:top]
    if not targets:
        return ranked
    connector = aiohttp.TCPConnector(limit=concurrency, ssl=False)
    async with aiohttp.ClientSession(connector=connector) as session:
        pfs = await asyncio.gather(
            *(discover_params(session, s.host, scope, _names_for(s.host, wordlist, archived), concurrency=min(concurrency, 10))
              for s in targets)
        )
    for s, pf in zip(targets, pfs):
        add_param_findings(s, pf)
    # Scores changed — re-sort the whole shortlist.
    return sorted(ranked, key=lambda s: s.score, reverse=True)


def _crumble_pass(ranked: list[ScoredHost]) -> list[ScoredHost]:
    """Hand each host's captured serialised blobs to crumble; fold in the verdict."""
    from .bridge import assess_blob, crumble_available
    if not crumble_available():
        print("[crumble] not importable — skipping blob handoff "
              "(put crumble beside crumbtrail in the same parent dir, or pip install it)",
              file=sys.stderr)
        return ranked
    for s in ranked:
        worst = None
        for blob in s.deser_blobs:
            res = assess_blob(blob)
            if res and (worst is None or _CRUMBLE_WEIGHT[res["severity"]] > _CRUMBLE_WEIGHT[worst["severity"]]):
                worst = res
        if worst:
            w = _CRUMBLE_WEIGHT[worst["severity"]]
            s.findings.append(Finding(
                "crumble", w,
                f"crumble [{worst['severity']}] {worst['format']}: {worst['headline']}",
                "deserialisation",
            ))
            s.score += w
    return sorted(ranked, key=lambda s: s.score, reverse=True)


async def run(
    scope: Scope,
    *,
    concurrency: int = 20,
    resolve_concurrency: int = 50,
    extra_hosts: list[str] | None = None,
    active: bool = False,
    active_top: int = 5,
    wordlist: list[str] | None = None,
    use_crumble: bool = False,
    subfinder_hosts: set[str] | None = None,
    wayback: bool = False,
) -> RunResult:
    imported: dict[str, set[str]] = {"subfinder": subfinder_hosts or set()}
    seen_params: dict[str, set[str]] = {}
    if wayback:
        seen_params, failed = await fetch_wayback(scope)
        imported["wayback"] = set(seen_params)
        for domain, reason in failed.items():
            print(f"[wayback] no answer for {domain} ({reason}); carrying on without it", file=sys.stderr)
    for name, hosts in imported.items():
        if hosts:
            kept = sum(scope.in_scope(h) for h in hosts)
            print(f"[{name}] {len(hosts)} host(s), {kept} in scope", file=sys.stderr)
    extra_hosts = [*(extra_hosts or []), *set().union(*imported.values())]

    live = await enumerate_scope(
        scope, resolve_concurrency=resolve_concurrency, extra_hosts=extra_hosts
    )
    archived = {h.host: sorted(seen_params[h.host]) for h in live if seen_params.get(h.host)}
    scored = await _triage_all(live, scope, concurrency)
    ranked = rank(scored)
    if active:
        ranked = await _active_pass(ranked, scope, active_top, wordlist, concurrency, archived)
    if use_crumble:
        ranked = _crumble_pass(ranked)
    return RunResult(
        scope_apexes=scope.apex_domains(),
        live_hosts=[h.host for h in live],
        ranked=ranked,
        sources={h.host: names for h in live
                 if (names := [n for n, hosts in imported.items() if h.host in hosts])},
        archived_params=archived,
    )
