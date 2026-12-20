# crumbtrail

A recon-to-signal triage pipeline for bug bounty hunting. Follows the crumbs to the bounty.

It takes a Bugcrowd (or any) scope, does the boring 90% **passively**, and surfaces
only the hosts that smell like *your* bug classes — insecure deserialisation, weak
transport, sloppy headers. It flags hosts, it doesn't dump them. Built to run light
and selective, not loud: comfortable on an 8GB box, friendly to a program's
rate-of-testing expectations.

```
scope  ->  passive enumerate (crt.sh, [--subfinder], [--wayback] + resolve)  ->  concurrent triage  ->  score + rank  ->  [--active] param discovery  ->  [--crumble] blob triage  ->  [--gingernut] authz test plan  ->  [--watch] diff vs last run
```

## Why this and not another scanner

The slow part of bounty hunting isn't exploitation — it's *finding the host where
your skill applies* across a sprawling scope. crumbtrail automates the search and
keeps the judgement human. Output is a ranked shortlist: "here are the N hosts worth
your evening, and why."

## Install

```bash
cd crumbtrail
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt   # just aiohttp; everything else is stdlib
```

Needs Python 3.10+.

## Use

Make a scope file (one entry per line, `!` prefix = out of scope, `#` = comment):

```
# example.scope
*.example.com
api.example.com
!careers.example.com   # out of scope — never touch, voids payout
```

Run it:

```bash
python -m crumbtrail --scope example.scope --out run1.json
```

Or inline, no file:

```bash
python -m crumbtrail --in "*.example.com,example.com" --out-of-scope "blog.example.com"
```

Flags: `--extra a,b,c` (inject known hosts CT might miss), `--concurrency N`
(default 20), `--no-colour`, `--out results.json`.

### More hosts (`--subfinder`, `--wayback`)

crt.sh only knows about hosts that have had a public certificate. These two fill in the gaps:

```bash
python -m crumbtrail --scope example.scope --subfinder --wayback
```

- `--subfinder` runs [Subfinder](https://github.com/projectdiscovery/subfinder) on each wildcard in your scope.
  Already have results? `--subfinder subs.txt` reads them instead. Plain output and `-oJ` both work,
  and `-` reads from stdin.
- `--wayback` asks the Internet Archive which URLs it has for each scope entry. It doesn't contact the target.
  The archive is often slow, so crumbtrail falls back to a lighter request and tells you if it only got part of the list.

Both lists go through the scope check before anything is resolved. With `--active`, parameter
names from the archive are tried first, up to 100 per host. The `--out` file records
where each imported host came from.

### Active parameter discovery (`--active`)

```bash
python -m crumbtrail --scope example.scope --active --active-top 5 --out run1.json
```

After ranking, `--active` probes the top N hosts (default 5) for hidden/reflected
query parameters and folds what it finds back into the score, re-ranking the
shortlist. Reflected input is a direct XSS / injection / SSRF candidate; a
reflected param next to a deserialisation signature is a strong lead.

It stays selective by design — only the hosts that already scored well get the
extra requests. Technique is distinct-canary batching: each candidate name in a
batch carries its own unique token in one request, so the tokens that come back
identify exactly which names reflect. A junk control param per batch catches
apps that echo the whole query string, so "echoes everything" is reported as one
finding instead of a wall of false positives. Supply a bigger list with
`--wordlist file.txt` (one name per line); the built-in list covers ~100 common
names.

### Deserialisation handoff (`--crumble`)

```bash
python -m crumbtrail --scope example.scope --crumble
```

When triage spots a serialised blob (ViewState, `rO0AB` Java, PHP `O:`, pickle,
node-serialize) it captures the actual token and, with `--crumble`, hands it to
[crumble](https://github.com/b1scu1td3stroy3r/crumble) — which identifies the
format, decodes it, and returns a severity verdict that's folded back into the
host's score and re-ranked. So a host doesn't just score for *having* a sink; it
scores for how exploitable that sink's blob actually looks.

crumble is an optional import: if it sits beside crumbtrail in the same parent
dir (the usual `~/Projects/crumbtrail` + `~/Projects/crumble` layout) it's picked
up automatically; otherwise `--crumble` warns and the rest of the run proceeds.

### Authorisation handoff to gingernut (`--gingernut`)

```bash
python -m crumbtrail --scope example.scope --active --gingernut authz/
```

Broken object-level authorisation (BOLA/IDOR) is the bug no passive scan can
confirm — it takes *two users*. crumbtrail already knows which hosts have a
credentialed surface (a serialised session blob, CORS-with-credentials) and
which parameters carry object references, so `--gingernut DIR` turns that
into a ready-to-run plan for [gingernut](https://github.com/b1scu1td3stroy3r/gingernut):

- `requests.json` — the authz-interesting endpoints as gingernut `--requests`
  input (root of each credentialed host, plus a candidate per object-id param);
- `profiles.json` — an identity template to drop two real sessions into;
- `NEXT_STEPS.txt` — the exact `gingernut` command to run.

crumbtrail can't invent a second user's session, so it hands off a plan instead
of firing blind: fill in two logins and an owner-owned object id, run gingernut,
and it confirms a finding when the owner's canary comes back in the attacker's
response. gingernut is an optional import — if it sits beside crumbtrail (the
usual `~/Projects` layout) its own object-id detector annotates the candidates;
otherwise a built-in heuristic stands in and the plan is still written. That's
the full loop: **crumbtrail** maps the surface, **crumble** triages the blobs,
**gingernut** tests the access.

### Monitoring mode (`--watch`)

```bash
python -m crumbtrail --scope example.scope --active --watch
```

`--watch` snapshots each run to a small JSON state file (keyed by scope, under
`~/.crumbtrail/` by default, or set `--state path.json`) and, on the next run,
reports **only the deltas**: new hosts, hosts that vanished, and hosts whose
findings changed — a new bug class appearing, one getting fixed, or the score
moving. The first run just captures a baseline.

This is the highest-ROI piece for bounty hunting: it turns a one-shot look into
standing coverage, so you're first to a freshly deployed subdomain or a config
that regressed overnight. Drop it in cron and it mails you only what moved:

```bash
# every morning at 06:17
17 6 * * *  cd ~/Projects/crumbtrail && . .venv/bin/activate && \
            python -m crumbtrail --scope example.scope --active --watch --no-colour
```

### Notifications (`--notify-*`)

Push the deltas somewhere so cron runs silently and only pings you when
something actually moved — nothing is sent on the first run or a no-change run.

- `--notify-ntfy <topic|url>` (or env `CRUMBTRAIL_NTFY`) — POSTs a text summary
  to `https://ntfy.sh/<topic>`. Install the ntfy app, subscribe to the topic,
  and deltas push straight to your phone. Zero auth.
- `--notify-webhook <url>` (or env `CRUMBTRAIL_WEBHOOK`) — POSTs the full delta
  as JSON to any endpoint (Slack/Discord incoming webhook, n8n, your own bot).

```bash
17 6 * * *  cd ~/Projects/crumbtrail && . .venv/bin/activate && \
            CRUMBTRAIL_NTFY=crumbtrail-terry-7f3 \
            python -m crumbtrail --scope example.scope --active --watch --no-colour
```

Send failures are logged to stderr and never abort the scan. (Pick an
unguessable ntfy topic — anyone who knows it can read your deltas.)

## What each stage does

- **scope.py** — normalises messy scope entries (strips schemes/paths/ports),
  converts wildcards to anchored regex where `*` matches exactly one DNS label,
  and gates every host. **Out-of-scope always wins.** This is what keeps you from
  firing at a host that voids the bounty.
- **http.py**: the only way requests reach a target. It follows redirects one hop at a
  time and checks each host against the scope before connecting. A redirect that leaves
  the scope is reported and not followed.
- **enumerate.py** — pulls subdomains from certificate transparency (crt.sh),
  gates them *before* resolving (so an out-of-scope host is never even DNS'd),
  then resolves concurrently.
- **sources.py**: reads Subfinder results and asks the Wayback Machine for old
  hosts and parameter names.
- **triage.py** — the edge. One HTTPS pass per host grabs security + tech-leak
  headers, runs a CORS reflection probe (throwaway `Origin`, checks for
  `credentials:true`), and reads a capped body for serialised-object markers.
  A separate TLS pass reads negotiated version/cipher, parses the cert
  (expiry, hostname match), and actively probes whether **TLS 1.0 / 1.1** still
  handshake. Read-only recon: a GET, a CORS GET, a few handshakes. No payloads.
- **scoring.py** — your bug classes as weighted rules in one place. Reflective
  CORS-with-credentials (40) and live deserialisation sinks (35) outrank header
  nits. Zero-score hosts are dropped.
- **active.py** — `--active` parameter discovery on the top-ranked hosts (above).
- **monitor.py** — `--watch` snapshot + diff: new / gone / changed since last run.
- **notify.py** — `--notify-ntfy` / `--notify-webhook` sinks, fired only on deltas.
- **bridge.py** — `--crumble` handoff: captured blobs → crumble verdict → score.
- **gingernut_plan.py** — `--gingernut` handoff: ranked hosts → a
  gingernut authorisation-test plan (requests + profiles template).

## Deserialisation signatures caught

| framework | marker |
|---|---|
| Java (native serialize) | `rO0AB` (base64 of `0xACED0005`) |
| Java / Jakarta Faces | `javax.faces.ViewState` / `jakarta.faces.ViewState` |
| ASP.NET | `__VIEWSTATE` |
| PHP | `O:<n>:"..."` serialized object |
| Python pickle | `gASV` / `gAJ` / `gAN` base64 prefixes |

Scanned across response body, `Set-Cookie`, and other reflective headers.

## Tuning

All weights live in `scoring.py` → `W`. Add a bug class by adding a signature in
`triage.py` and a rule in `scoring.py`. That's the whole extension story.

## Roadmap crumbs

- ~~`--active` depth flag: light param discovery on top-ranked hosts only~~ ✅ v0.2
- ~~per-host notes cache so re-runs show what's *new* since last time~~ ✅ v0.3 (`--watch`)
- ~~notify sinks for `--watch`: push deltas only~~ ✅ v0.4 (ntfy + webhook)
- ~~hand deserialisation blobs to crumble for triage~~ ✅ v0.5 (`--crumble`)
- ~~hand authz-interesting hosts to gingernut for BOLA/IDOR testing~~ ✅ v0.6 (`--gingernut`)
- ~~more host sources: Subfinder import and Wayback~~ ✅ v0.7 (`--subfinder`, `--wayback`)
- ~~check every redirect against the scope~~ ✅ v0.8

---
Part of the Biscuit family. Read-only reconnaissance only — stay in scope.
