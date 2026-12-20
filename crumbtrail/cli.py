"""crumbtrail CLI.

    python -m crumbtrail --scope scope.txt --out results.json
    python -m crumbtrail --in "*.example.com,example.com" --out-of-scope "legal.example.com"

A scope file is plain text, one entry per line. Lines starting with '!' are
out-of-scope. Blank lines and '#' comments are ignored.

    *.example.com
    api.example.com
    !blog.example.com      # handled by someone else — don't touch
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys

from .orchestrator import run
from .scope import Scope
from .sources import find_subfinder, read_subfinder, run_subfinder
from .monitor import (
    default_state_path,
    diff_snapshots,
    load_snapshot,
    save_snapshot,
    snapshot_from_result,
)
from .notify import send_notifications

_RESET = "\033[0m"
_DIM = "\033[2m"
_BOLD = "\033[1m"
_GREEN = "\033[92m"
_RED = "\033[91m"
_CAT_COLOUR = {
    "cors": "\033[95m",
    "deserialisation": "\033[91m",
    "transport": "\033[93m",
    "headers": "\033[96m",
    "parameter": "\033[92m",
}


def _parse_scope_file(path: str) -> tuple[list[str], list[str]]:
    in_scope, out_scope = [], []
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith("!"):
                out_scope.append(line[1:].strip())
            else:
                in_scope.append(line)
    return in_scope, out_scope


def _build_scope(args: argparse.Namespace) -> Scope:
    in_scope: list[str] = []
    out_scope: list[str] = []
    if args.scope:
        i, o = _parse_scope_file(args.scope)
        in_scope += i
        out_scope += o
    if args.in_scope:
        in_scope += [x.strip() for x in args.in_scope.split(",") if x.strip()]
    if args.out_of_scope:
        out_scope += [x.strip() for x in args.out_of_scope.split(",") if x.strip()]
    if not in_scope:
        sys.exit("error: no in-scope entries. Use --scope FILE or --in a,b,c")
    return Scope.from_lists(in_scope, out_scope)


def _print_report(result, no_colour: bool) -> None:
    def c(code: str) -> str:
        return "" if no_colour else code

    print(f"\n{c(_BOLD)}crumbtrail{c(_RESET)} — {len(result.live_hosts)} live host(s) "
          f"from apex: {', '.join(result.scope_apexes)}")
    print(f"{c(_DIM)}{'=' * 64}{c(_RESET)}")

    if not result.ranked:
        print("No scored signal. Either the scope is tidy or nothing resolved/answered.")
        return

    for i, s in enumerate(result.ranked, 1):
        print(f"\n{c(_BOLD)}[{i}] {s.host}{c(_RESET)}  "
              f"{c(_DIM)}score {s.score}{c(_RESET)}")
        for f in sorted(s.findings, key=lambda x: x.weight, reverse=True):
            col = c(_CAT_COLOUR.get(f.category, ""))
            print(f"    {col}{f.category:<15}{c(_RESET)} (+{f.weight:>2}) {f.detail}")


def _print_watch_report(d, curr: dict, state_path, no_colour: bool) -> None:
    def c(code: str) -> str:
        return "" if no_colour else code

    if d.is_first_run:
        print(f"\n{c(_BOLD)}crumbtrail watch{c(_RESET)} — baseline captured "
              f"({len(curr['live_hosts'])} live, {len(curr['hosts'])} scored)")
        print(f"{c(_DIM)}state -> {state_path}{c(_RESET)}")
        print("Run again later to see what's moved.")
        return

    print(f"\n{c(_BOLD)}crumbtrail watch{c(_RESET)} — diff vs {d.prev_timestamp}")
    print(f"{c(_DIM)}{'=' * 64}{c(_RESET)}")
    if not d.has_changes:
        print("No changes since last run.")
        print(f"{c(_DIM)}state -> {state_path}{c(_RESET)}")
        return

    if d.new_hosts:
        print(f"\n{c(_BOLD)}NEW HOSTS ({len(d.new_hosts)}){c(_RESET)}")
        for h in d.new_hosts:
            info = curr["hosts"].get(h)
            if info:
                print(f"  {c(_GREEN)}+ {h}{c(_RESET)}  score {info['score']}  "
                      f"[{', '.join(info['rules'])}]")
            else:
                print(f"  {c(_GREEN)}+ {h}{c(_RESET)}")
    if d.gone_hosts:
        print(f"\n{c(_BOLD)}GONE HOSTS ({len(d.gone_hosts)}){c(_RESET)}")
        for h in d.gone_hosts:
            print(f"  {c(_RED)}- {h}{c(_RESET)}")
    if d.changed:
        print(f"\n{c(_BOLD)}CHANGED ({len(d.changed)}){c(_RESET)}")
        for hd in d.changed:
            print(f"  {c(_BOLD)}~ {hd.host}{c(_RESET)}  "
                  f"score {hd.score_before} -> {hd.score_after}")
            for rule, detail in hd.new_findings:
                print(f"      {c(_GREEN)}+ {rule}{c(_RESET)}: {detail}")
            for rule in hd.removed_findings:
                print(f"      {c(_RED)}- {rule}{c(_RESET)} (resolved / gone)")
    print(f"\n{c(_DIM)}state -> {state_path}{c(_RESET)}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="crumbtrail", description="recon-to-signal triage for bug bounty")
    p.add_argument("--scope", help="scope file (one entry per line, ! prefix = out of scope)")
    p.add_argument("--in", dest="in_scope", help="comma-separated in-scope patterns")
    p.add_argument("--out-of-scope", dest="out_of_scope", help="comma-separated out-of-scope patterns")
    p.add_argument("--extra", help="comma-separated known hosts to add to candidates")
    p.add_argument("--subfinder", metavar="FILE", nargs="?", const="",
                   help="add hosts from Subfinder: runs it for you, or reads saved output if you give a FILE (plain or -oJ; - for stdin)")
    p.add_argument("--wayback", action="store_true", help="add hosts and parameter names from the Wayback Machine")
    p.add_argument("--out", help="write full results as JSON to this path")
    p.add_argument("--concurrency", type=int, default=20, help="triage concurrency (default 20, friendly to 8GB)")
    p.add_argument("--active", action="store_true", help="run parameter discovery on the top-ranked hosts")
    p.add_argument("--active-top", type=int, default=5, help="how many top hosts to probe when --active (default 5)")
    p.add_argument("--wordlist", help="parameter wordlist file (one name per line) for --active")
    p.add_argument("--crumble", action="store_true", help="hand captured serialised blobs to crumble and fold its verdict into the score")
    p.add_argument("--gingernut", "--gingernut-plan", dest="gingernut_plan", metavar="DIR",
                   help="write a gingernut authorisation-test plan (requests.json + profiles.json) for the authz-interesting hosts to DIR")
    p.add_argument("--watch", action="store_true", help="diff this run against the last and report only what changed")
    p.add_argument("--state", help="state file for --watch (default: ~/.crumbtrail/<scope-hash>.json)")
    p.add_argument("--notify-ntfy", dest="notify_ntfy", help="ntfy topic or full URL to push deltas (env: CRUMBTRAIL_NTFY)")
    p.add_argument("--notify-webhook", dest="notify_webhook", help="webhook URL to POST deltas as JSON (env: CRUMBTRAIL_WEBHOOK)")
    p.add_argument("--no-colour", action="store_true", help="disable ANSI colour")
    args = p.parse_args(argv)

    scope = _build_scope(args)
    extra = [x.strip() for x in args.extra.split(",")] if args.extra else None

    subfinder_hosts = None
    if args.subfinder == "":
        binary = find_subfinder()
        if not binary:
            sys.exit("error: subfinder isn't installed. Get it with:\n"
                     "  go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest")
        subfinder_hosts = run_subfinder(scope, binary)
    elif args.subfinder:
        try:
            subfinder_hosts = read_subfinder(args.subfinder)
        except OSError as exc:
            sys.exit(f"error: can't read {args.subfinder}: {exc.strerror}")

    wordlist = None
    if args.wordlist:
        with open(args.wordlist, "r", encoding="utf-8") as fh:
            wordlist = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]

    result = asyncio.run(run(
        scope,
        concurrency=args.concurrency,
        extra_hosts=extra,
        active=args.active,
        active_top=args.active_top,
        wordlist=wordlist,
        use_crumble=args.crumble,
        subfinder_hosts=subfinder_hosts,
        wayback=args.wayback,
    ))

    if args.watch:
        state_path = args.state or default_state_path(scope)
        curr = snapshot_from_result(result)
        diff = diff_snapshots(load_snapshot(state_path), curr)
        save_snapshot(state_path, curr)
        _print_watch_report(diff, curr, state_path, args.no_colour)

        ntfy = args.notify_ntfy or os.environ.get("CRUMBTRAIL_NTFY")
        webhook = args.notify_webhook or os.environ.get("CRUMBTRAIL_WEBHOOK")
        if ntfy or webhook:
            sent = asyncio.run(send_notifications(diff, curr, ntfy=ntfy, webhook=webhook))
            if sent:
                print(f"{'' if args.no_colour else _DIM}notified: {', '.join(sent)}{'' if args.no_colour else _RESET}")
    else:
        _print_report(result, args.no_colour)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(result.to_dict(), fh, indent=2)
        print(f"\n{'' if args.no_colour else _DIM}full results -> {args.out}{'' if args.no_colour else _RESET}")

    if args.gingernut_plan:
        from .gingernut_plan import write_plan
        summary = write_plan(result, args.gingernut_plan)
        d = "" if args.no_colour else _DIM
        r = "" if args.no_colour else _RESET
        b = "" if args.no_colour else _BOLD
        if summary["requests"]:
            print(f"\n{b}gingernut plan{r} -> {summary['out_dir']}  "
                  f"({summary['requests']} request(s), {summary['hosts']} host(s))")
            print(f"{d}fill in profiles.json + object ids, then see NEXT_STEPS.txt{r}")
            if not summary["gingernut_importable"]:
                print(f"{d}(gingernut not importable here — plan still written; "
                      f"install it or clone it beside crumbtrail to run){r}")
        else:
            print(f"\n{d}gingernut plan: no authz-interesting hosts "
                  f"(credentialed surface or object-id params) in this run — nothing written.{r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
