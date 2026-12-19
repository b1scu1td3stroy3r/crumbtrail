"""Bridge to gingernut — turn a crumbtrail run into a ready-to-run authorisation test.

crumbtrail maps the surface and ranks hosts; gingernut tests whether one user
can reach another user's objects (BOLA/IDOR/BFLA). The missing link is the
list of *endpoints worth replaying as a second user* — which is exactly what
crumbtrail already found: credentialed surfaces (serialised session blobs,
CORS-with-credentials) and object-reference-bearing parameters.

This module emits a gingernut **plan** from a finished run:

  * requests.json  — the candidate requests, in gingernut's --requests format
  * profiles.json  — an identity template for you to drop two real sessions into
  * NEXT_STEPS.txt — the exact gingernut command to run

crumbtrail can't invent a second user's session, so it hands off a plan rather
than firing blind — you fill in two logins and run gingernut. If gingernut is
importable (installed, or a sibling checkout beside crumbtrail, the usual
~/Projects layout), its own object-id detector is used to annotate candidates;
if not, a small built-in heuristic stands in and the plan is still emitted.

Read-only: this writes local files. It sends nothing.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# Parameter names that typically carry an object reference — the ones where a
# BOLA/IDOR lives. Used as the fallback when gingernut isn't importable.
_OBJECT_PARAM_HINTS = {
    "id", "uid", "uuid", "guid", "user", "user_id", "userid", "account", "order",
    "invoice", "doc", "document", "file", "report", "record", "object", "key",
    "ref", "customer", "target", "download", "read", "view", "include", "path",
}


def gingernut_available() -> bool:
    """True if gingernut can be imported (installed or sibling checkout)."""
    return _ensure_importable()


def _ensure_importable() -> bool:
    try:
        import gingernut  # noqa: F401
        return True
    except ImportError:
        pass
    sibling = Path(__file__).resolve().parents[2] / "gingernut"
    if (sibling / "gingernut" / "__init__.py").exists():
        sys.path.insert(0, str(sibling))
        try:
            import gingernut  # noqa: F401
            return True
        except ImportError:
            return False
    return False


def _object_ids_in(url: str) -> list[str]:
    """Use gingernut's detector if present, else a small local check."""
    if _ensure_importable():
        from gingernut.ids import object_ids
        return object_ids(url)
    # Fallback: flag id-ish query params ourselves.
    from urllib.parse import parse_qsl, urlsplit
    found = []
    for name, value in parse_qsl(urlsplit(url).query):
        if name.lower() in _OBJECT_PARAM_HINTS:
            found.append(f"query '{name}={value}'")
    return found


def _is_authz_interesting(host) -> bool:
    """A host worth a cross-user test: a credentialed/stateful surface or id params."""
    for f in host.findings:
        if f.category in ("cors", "deserialisation"):
            return True
    return any(p.lower() in _OBJECT_PARAM_HINTS for p in host.params)


# A placeholder the user replaces with a real object id owned by the OWNER
# identity — the whole point is that the ATTACKER identity shouldn't reach it.
_ID_PLACEHOLDER = "REPLACE_WITH_AN_OBJECT_ID_OWNED_BY_OWNER"


def build_plan(result) -> dict:
    """Build the gingernut plan (requests + profiles template) from a RunResult."""
    requests: list[dict] = []
    seen: set[tuple[str, str]] = set()
    hosts_in_plan: list[str] = []

    def add(method: str, url: str, hint: str) -> None:
        key = (method, url)
        if key in seen:
            return
        seen.add(key)
        entry = {"method": method, "url": url, "headers": {}, "body": None}
        refs = _object_ids_in(url)
        entry["_hint"] = hint + (f"  object refs: {'; '.join(refs)}" if refs else "")
        requests.append(entry)

    for host in result.ranked:
        if not _is_authz_interesting(host):
            continue
        hosts_in_plan.append(host.host)
        base = f"https://{host.host}/"
        why = host.top_reason
        add("GET", base, f"root of a credentialed surface ({why})")
        for name in host.params:
            if name.lower() in _OBJECT_PARAM_HINTS:
                add("GET", f"https://{host.host}/?{name}={_ID_PLACEHOLDER}",
                    f"object-reference param '{name}' — prime BOLA/IDOR candidate")

    plan = {
        "requests": requests,
        "profiles": _profiles_template(),
        "scope": sorted({h for h in hosts_in_plan}),
        "notes": (
            "crumbtrail built this from its ranked hosts. Fill profiles.json with "
            "two real sessions (owner + attacker) and, for each ?param= candidate, "
            f"replace {_ID_PLACEHOLDER} with an object id that belongs to the OWNER. "
            "Then run the command in NEXT_STEPS.txt. gingernut replays each request "
            "as the attacker and anonymous and flags anything that reaches the owner's data."
        ),
    }
    return plan


def _profiles_template() -> dict:
    return {
        "owner": {
            "headers": {"Cookie": "SESSION=<paste the OWNER user's session here>"},
            "canary": "<a string unique to the OWNER — their email, user id or account no.>",
        },
        "attacker": {
            "headers": {"Cookie": "SESSION=<paste a SECOND user's session here>"},
            "canary": "<a string unique to the ATTACKER — their email/id>",
        },
        "anonymous": {"anonymous": True},
    }


def write_plan(result, out_dir: str | Path) -> dict:
    """Write requests.json, profiles.json and NEXT_STEPS.txt. Returns a summary."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    plan = build_plan(result)

    (out / "requests.json").write_text(json.dumps(plan["requests"], indent=2) + "\n")
    (out / "profiles.json").write_text(json.dumps(plan["profiles"], indent=2) + "\n")

    scope = ",".join(plan["scope"]) or "<your in-scope hosts>"
    next_steps = f"""gingernut plan from crumbtrail
{'=' * 40}

{plan["notes"]}

1. Edit profiles.json — paste two real sessions (owner + attacker) and set each
   canary to a string that appears only in that user's own responses.

2. Edit requests.json — for every URL containing {_ID_PLACEHOLDER},
   put in an object id that belongs to the OWNER.

3. Run gingernut:

   gingernut --requests requests.json --profiles profiles.json --scope {scope}

   Add --include-writes only if you mean to replay state-changing requests,
   and --fail-on high in CI. gingernut confirms a finding when the owner's
   canary comes back in the attacker's response.

{len(plan["requests"])} candidate request(s) across {len(plan["scope"])} host(s).
"""
    (out / "NEXT_STEPS.txt").write_text(next_steps)

    return {
        "out_dir": str(out),
        "requests": len(plan["requests"]),
        "hosts": len(plan["scope"]),
        "scope": plan["scope"],
        "gingernut_importable": gingernut_available(),
    }
