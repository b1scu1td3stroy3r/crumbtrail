"""Scope-checked HTTP GET. Every request to a target goes through here.

aiohttp can follow redirects itself, but it knows nothing about the scope, so
an in-scope host could bounce us to one we must not touch. This follows them
one hop at a time and checks each host *before* connecting (or resolving it).
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncIterator

import aiohttp
from yarl import URL

from .scope import Scope

_REDIRECTS = {301, 302, 303, 307, 308}
_MAX_HOPS = 10


class OutOfScope(Exception):
    """The very first URL was out of scope, so nothing was sent."""


def _next_url(resp: aiohttp.ClientResponse) -> URL | None:
    """Where this response redirects to, or None if it isn't a usable redirect."""
    location = resp.headers.get("Location")
    if resp.status not in _REDIRECTS or not location:
        return None
    try:
        url = resp.url.join(URL(location))
    except ValueError:
        return None
    return url if url.scheme in ("http", "https") and url.raw_host else None


@asynccontextmanager
async def scoped_get(
    session: aiohttp.ClientSession, url: str | URL, scope: Scope, **kwargs
) -> AsyncIterator[tuple[aiohttp.ClientResponse, str | None]]:
    """GET url, following redirects only while they stay in scope.

    Yields (response, blocked_host). If a redirect leaves the scope, response is
    the redirect itself and blocked_host is the host that was not contacted.
    """
    url = URL(url)
    if not scope.in_scope(url.raw_host or ""):
        raise OutOfScope(url.raw_host)
    kwargs["allow_redirects"] = False
    for hop in range(_MAX_HOPS + 1):
        resp = await session.get(url, **kwargs)
        try:
            target = _next_url(resp)
            blocked = None
            if target is not None and not scope.in_scope(target.raw_host):
                blocked = target.raw_host
            if target is None or blocked or hop == _MAX_HOPS:
                yield resp, blocked
                return
        finally:
            resp.release()
        url, kwargs["params"] = target, None
