"""Monitoring mode — turn a one-shot look into standing coverage.

Each run is snapshotted to a small JSON state file keyed by scope. On the next
run, the new snapshot is diffed against the last one and only the *deltas* are
reported: new hosts, hosts that vanished, and hosts whose findings changed
(a new bug class appeared, one got fixed, or the score moved).

That's the whole point for bounty hunting: being first to a freshly deployed
subdomain or a config that regressed overnight, before the crowd re-tests.
Wire `--watch` into a cron job and it mails you only what moved.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .orchestrator import RunResult
from .scope import Scope


def default_state_path(scope: Scope) -> Path:
    """Stable per-scope state file under ~/.crumbtrail/."""
    key = "|".join(sorted(scope.in_patterns)) + "||" + "|".join(sorted(scope.out_patterns))
    digest = hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]
    return Path.home() / ".crumbtrail" / f"{digest}.json"


def snapshot_from_result(result: RunResult) -> dict:
    """Reduce a RunResult to the durable shape we diff against."""
    hosts = {
        s.host: {
            "score": s.score,
            "rules": sorted({f.rule for f in s.findings}),
            "details": {f.rule: f.detail for f in s.findings},
        }
        for s in result.ranked
    }
    return {
        "version": 1,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scope_apexes": result.scope_apexes,
        "live_hosts": sorted(result.live_hosts),
        "hosts": hosts,
    }


def load_snapshot(path: str | Path) -> dict | None:
    p = Path(path)
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text("utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def save_snapshot(path: str | Path, snap: dict) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(snap, indent=2), encoding="utf-8")


@dataclass
class HostDelta:
    host: str
    score_before: int
    score_after: int
    new_findings: list[tuple[str, str]] = field(default_factory=list)  # (rule, detail)
    removed_findings: list[str] = field(default_factory=list)


@dataclass
class MonitorDiff:
    is_first_run: bool
    prev_timestamp: str | None = None
    new_hosts: list[str] = field(default_factory=list)
    gone_hosts: list[str] = field(default_factory=list)
    changed: list[HostDelta] = field(default_factory=list)

    @property
    def has_changes(self) -> bool:
        return bool(self.new_hosts or self.gone_hosts or self.changed)


def diff_snapshots(prev: dict | None, curr: dict) -> MonitorDiff:
    """Classify every delta between two snapshots.

    A brand-new host is reported under new_hosts only (its findings are shown
    there), so it is skipped in `changed` to avoid double-reporting.
    """
    if prev is None:
        return MonitorDiff(is_first_run=True)

    prev_live = set(prev.get("live_hosts", []))
    curr_live = set(curr.get("live_hosts", []))
    new_hosts = sorted(curr_live - prev_live)
    gone_hosts = sorted(prev_live - curr_live)
    new_set = set(new_hosts)

    prev_hosts = prev.get("hosts", {})
    curr_hosts = curr.get("hosts", {})
    changed: list[HostDelta] = []
    for host, ch in sorted(curr_hosts.items()):
        if host in new_set:
            continue  # already surfaced as a new host
        ph = prev_hosts.get(host)
        prev_rules = set(ph["rules"]) if ph else set()
        curr_rules = set(ch["rules"])
        added = sorted(curr_rules - prev_rules)
        removed = sorted(prev_rules - curr_rules)
        score_before = ph["score"] if ph else 0
        score_after = ch["score"]
        if added or removed or score_before != score_after:
            changed.append(HostDelta(
                host=host,
                score_before=score_before,
                score_after=score_after,
                new_findings=[(r, ch["details"].get(r, "")) for r in added],
                removed_findings=removed,
            ))

    return MonitorDiff(
        is_first_run=False,
        prev_timestamp=prev.get("timestamp"),
        new_hosts=new_hosts,
        gone_hosts=gone_hosts,
        changed=changed,
    )
