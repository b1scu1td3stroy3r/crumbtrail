"""Scope ingest and normalisation.

Bugcrowd scopes are messy: wildcards (*.example.com), bare apex domains,
explicit hosts, and an out-of-scope list you absolutely must honour or you
void the bounty. This module turns that mess into a clean set of matchers.

Wildcard semantics used here (matching Bugcrowd's common interpretation):
    *.example.com   -> any subdomain of example.com, and example.com itself
                       is NOT implicitly included unless listed separately.
    example.com     -> that exact host only.
    *.*.example.com -> two-or-more-label subdomains (rare; handled generically).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable


def _clean(entry: str) -> str:
    """Strip schemes, paths, ports and whitespace down to a hostname pattern."""
    entry = entry.strip().lower()
    if not entry:
        return ""
    # Drop scheme
    entry = re.sub(r"^[a-z]+://", "", entry)
    # Drop path / query / fragment
    entry = entry.split("/", 1)[0]
    entry = entry.split("?", 1)[0]
    # Drop port
    entry = entry.split(":", 1)[0]
    # Drop trailing dot (fully-qualified form)
    entry = entry.rstrip(".")
    return entry


def _wildcard_to_regex(pattern: str) -> re.Pattern:
    """Convert a hostname wildcard pattern into an anchored regex.

    '*' matches exactly one DNS label (no dots). This keeps *.example.com
    from greedily swallowing out-of-scope sibling zones.
    """
    parts = pattern.split(".")
    rx_parts = []
    for part in parts:
        if part == "*":
            rx_parts.append(r"[^.]+")
        else:
            rx_parts.append(re.escape(part))
    return re.compile(r"^" + r"\.".join(rx_parts) + r"$")


@dataclass
class Scope:
    """A normalised engagement scope with in/out matchers.

    Build with Scope.from_lists(). Query with .apex_domains() to seed passive
    enumeration and .in_scope(host) to gate every single request.
    """

    in_patterns: list[str] = field(default_factory=list)
    out_patterns: list[str] = field(default_factory=list)
    _in_rx: list[re.Pattern] = field(default_factory=list, repr=False)
    _out_rx: list[re.Pattern] = field(default_factory=list, repr=False)

    @classmethod
    def from_lists(cls, in_scope: Iterable[str], out_scope: Iterable[str] = ()) -> "Scope":
        in_p = [p for p in (_clean(x) for x in in_scope) if p]
        out_p = [p for p in (_clean(x) for x in out_scope) if p]
        return cls(
            in_patterns=in_p,
            out_patterns=out_p,
            _in_rx=[_wildcard_to_regex(p) for p in in_p],
            _out_rx=[_wildcard_to_regex(p) for p in out_p],
        )

    def apex_domains(self) -> list[str]:
        """Registrable-ish apex domains to feed into certificate-transparency search.

        For '*.example.com' or 'app.example.com' this yields 'example.com'.
        We take the last two labels as a pragmatic apex. For multi-part TLDs
        (co.uk) CT search on the over-broad apex still returns the right certs,
        so erring wide here is safe — in_scope() does the real gating later.
        """
        apexes: set[str] = set()
        for p in self.in_patterns:
            labels = [l for l in p.split(".") if l != "*"]
            if len(labels) >= 2:
                apexes.add(".".join(labels[-2:]))
            elif labels:
                apexes.add(labels[-1])
        return sorted(apexes)

    def in_scope(self, host: str) -> bool:
        """True only if host matches an in-scope pattern AND no out-of-scope one.

        Out-of-scope always wins. This is the function that keeps you from
        firing at a host that voids the payout.
        """
        host = _clean(host)
        if not host:
            return False
        if any(rx.match(host) for rx in self._out_rx):
            return False
        return any(rx.match(host) for rx in self._in_rx)

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return f"Scope(in={self.in_patterns!r}, out={self.out_patterns!r})"
