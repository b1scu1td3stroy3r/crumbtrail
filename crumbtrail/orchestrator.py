"""Async orchestrator — ties the four stages into one run.

    scope -> passive enumerate -> concurrent triage -> score + rank

Concurrency is capped (default 20) so an 8GB box stays comfortable and you
stay well inside a program's rate-of-testing expectations.
"""

from __future__ import annotations

import asyncio
from dataclasses import asdict, dataclass, field

import aiohttp

from .enumerate import LiveHost, enumerate_scope
from .scope import Scope
from .scoring import ScoredHost, rank, score_host
from .triage import triage_host


@dataclass
class RunResult:
    scope_apexes: list[str]
    live_hosts: list[str]
    ranked: list[ScoredHost] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "scope_apexes": self.scope_apexes,
            "live_hosts": self.live_hosts,
            "ranked": [
                {
                    "host": s.host,
                    "score": s.score,
                    "top_reason": s.top_reason,
                    "findings": [asdict(f) for f in s.findings],
                }
                for s in self.ranked
            ],
        }


async def _triage_all(hosts: list[LiveHost], concurrency: int) -> list[ScoredHost]:
    sem = asyncio.Semaphore(concurrency)
    connector = aiohttp.TCPConnector(limit=concurrency, ssl=False)
    scored: list[ScoredHost] = []

    async with aiohttp.ClientSession(connector=connector) as session:
        async def _one(h: LiveHost) -> None:
            async with sem:
                t = await triage_host(session, h.host)
            scored.append(score_host(t))

        await asyncio.gather(*(_one(h) for h in hosts))
    return scored


async def run(
    scope: Scope,
    *,
    concurrency: int = 20,
    resolve_concurrency: int = 50,
    extra_hosts: list[str] | None = None,
) -> RunResult:
    live = await enumerate_scope(
        scope, resolve_concurrency=resolve_concurrency, extra_hosts=extra_hosts
    )
    scored = await _triage_all(live, concurrency)
    return RunResult(
        scope_apexes=scope.apex_domains(),
        live_hosts=[h.host for h in live],
        ranked=rank(scored),
    )
