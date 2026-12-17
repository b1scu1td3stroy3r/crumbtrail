"""Notify sinks — push --watch deltas somewhere, fire only when something moved.

Cron can then run crumbtrail silently and only ping you when there's an actual
delta. Two sinks, both plain POSTs over the aiohttp session we already depend on:

  * ntfy   — POST a text body to https://ntfy.sh/<topic> (or a full URL). Zero
             auth; install the ntfy app, subscribe to the topic, get phone pushes.
  * webhook — POST the full delta as JSON to any URL (Slack/Discord incoming
             webhooks, n8n, your own endpoint).

Send errors are swallowed (logged to stderr) so a dead webhook never breaks a
scan. Nothing is sent on the first run or when there are no changes.
"""

from __future__ import annotations

import asyncio
import sys

import aiohttp

from .monitor import MonitorDiff


def _format_text(diff: MonitorDiff, scope_apexes: list[str]) -> tuple[str, str]:
    apex = ", ".join(scope_apexes) or "scope"
    head = (f"crumbtrail: {len(diff.new_hosts)} new, "
            f"{len(diff.gone_hosts)} gone, {len(diff.changed)} changed on {apex}")
    lines = [head]
    if diff.new_hosts:
        extra = " …" if len(diff.new_hosts) > 10 else ""
        lines.append("NEW: " + ", ".join(diff.new_hosts[:10]) + extra)
    if diff.gone_hosts:
        extra = " …" if len(diff.gone_hosts) > 10 else ""
        lines.append("GONE: " + ", ".join(diff.gone_hosts[:10]) + extra)
    for hd in diff.changed[:10]:
        adds = ("+" + ",".join(r for r, _ in hd.new_findings)) if hd.new_findings else ""
        rems = ("-" + ",".join(hd.removed_findings)) if hd.removed_findings else ""
        delta = " ".join(x for x in (adds, rems) if x)
        lines.append(f"CHANGED: {hd.host} {hd.score_before}->{hd.score_after} {delta}".rstrip())
    return head, "\n".join(lines)


def _payload(diff: MonitorDiff, snapshot: dict) -> dict:
    return {
        "tool": "crumbtrail",
        "timestamp": snapshot.get("timestamp"),
        "scope_apexes": snapshot.get("scope_apexes", []),
        "new_hosts": diff.new_hosts,
        "gone_hosts": diff.gone_hosts,
        "changed": [
            {
                "host": hd.host,
                "score_before": hd.score_before,
                "score_after": hd.score_after,
                "new_findings": [{"rule": r, "detail": d} for r, d in hd.new_findings],
                "removed_findings": hd.removed_findings,
            }
            for hd in diff.changed
        ],
    }


def _ntfy_url(topic: str) -> str:
    if topic.startswith(("http://", "https://")):
        return topic
    return f"https://ntfy.sh/{topic}"


async def _post(session, url, *, data=None, json=None, headers=None) -> int:
    async with session.post(
        url, data=data, json=json, headers=headers,
        timeout=aiohttp.ClientTimeout(total=15),
    ) as resp:
        return resp.status


async def send_notifications(
    diff: MonitorDiff,
    snapshot: dict,
    *,
    ntfy: str | None = None,
    webhook: str | None = None,
) -> list[str]:
    """POST the delta to each configured sink. Returns names of sinks that took it.

    No-op (returns []) on the first run or when there are no changes — that's
    what keeps a cron job quiet until something is actually worth your time.
    """
    if diff.is_first_run or not diff.has_changes:
        return []

    head, text = _format_text(diff, snapshot.get("scope_apexes", []))
    jobs: list[tuple[str, "asyncio.Future[int]"]] = []
    sent: list[str] = []
    errors: list[str] = []

    async with aiohttp.ClientSession() as session:
        if ntfy:
            jobs.append(("ntfy", _post(
                session, _ntfy_url(ntfy),
                data=text.encode("utf-8"),
                headers={"Title": head, "Tags": "mag,crumbtrail"},
            )))
        if webhook:
            jobs.append(("webhook", _post(session, webhook, json=_payload(diff, snapshot))))

        for name, coro in jobs:
            try:
                status = await coro
                (sent if 200 <= status < 300 else errors).append(f"{name}({status})")
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
                errors.append(f"{name}:{type(exc).__name__}")

    for e in errors:
        print(f"[notify] failed: {e}", file=sys.stderr)
    return sent
