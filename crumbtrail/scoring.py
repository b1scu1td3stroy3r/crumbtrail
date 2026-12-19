"""Signal scoring — your bug classes, encoded.

A host gets FLAGGED, not dumped. Each rule adds a weighted finding; the host's
score is the sum. Rank descending and you get "here are the 4 hosts worth your
evening, and why" instead of a 2,000-line wall.

Weights are tuned so a single high-confidence lead (reflective CORS with creds,
a live deserialisation sink) outranks a pile of informational header nits.
Tune them to taste — they're just numbers in one place.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .triage import HostTriage


@dataclass
class Finding:
    rule: str
    weight: int
    detail: str
    category: str  # transport | headers | deserialisation | cors


@dataclass
class ScoredHost:
    host: str
    score: int
    findings: list[Finding] = field(default_factory=list)
    deser_blobs: list[str] = field(default_factory=list)  # carried for --crumble handoff
    params: list[str] = field(default_factory=list)       # discovered param names, for gingernut handoff

    @property
    def top_reason(self) -> str:
        if not self.findings:
            return "no signal"
        best = max(self.findings, key=lambda f: f.weight)
        return best.detail


# --- weights -----------------------------------------------------------------
W = {
    "cors_creds_reflect": 40,   # reflective ACAO + credentials:true — often a direct win
    "cors_wildcard": 10,
    "deser_sink": 35,           # serialised blob round-tripping through the client
    "tls_legacy": 25,           # TLS 1.0/1.1 still live
    "tls_expired": 20,
    "tls_hostname": 15,
    "tls_expiring_soon": 8,
    "hdr_no_hsts": 6,
    "hdr_weak_cors_preflight": 8,
    "hdr_no_csp": 5,
    "hdr_no_xfo": 4,
    "hdr_version_leak": 6,
    "param_reflected": 18,       # input echoed back — XSS / injection candidate
    "param_echo": 8,             # app echoes arbitrary query input
}

_SECURITY_HEADERS = {
    "strict-transport-security": "hdr_no_hsts",
    "content-security-policy": "hdr_no_csp",
    "x-frame-options": "hdr_no_xfo",
}
_LEAKY_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")


def score_host(t: HostTriage) -> ScoredHost:
    findings: list[Finding] = []

    # ---- CORS ----
    if t.cors_reflects_origin and t.cors_allows_credentials:
        acao = t.headers.get("access-control-allow-origin", "")
        findings.append(Finding(
            "cors_creds_reflect", W["cors_creds_reflect"],
            f"reflects Origin ({acao}) with credentials:true — test cross-origin data theft",
            "cors",
        ))
    elif t.headers.get("access-control-allow-origin") == "*":
        creds = t.headers.get("access-control-allow-credentials", "").lower() == "true"
        findings.append(Finding(
            "cors_wildcard", W["cors_wildcard"],
            "wildcard ACAO (*)" + (" with credentials:true (spec-invalid, worth probing)" if creds else ""),
            "cors",
        ))

    # ---- Deserialisation bait ----
    if t.deser_hits:
        findings.append(Finding(
            "deser_sink", W["deser_sink"],
            "serialised objects present (" + ", ".join(t.deser_hits) + ") at " + ", ".join(t.deser_locations),
            "deserialisation",
        ))

    # ---- TLS ----
    tls = t.tls
    if tls.legacy_tls10 or tls.legacy_tls11:
        vers = ", ".join(v for v, on in (("TLS 1.0", tls.legacy_tls10), ("TLS 1.1", tls.legacy_tls11)) if on)
        findings.append(Finding("tls_legacy", W["tls_legacy"], f"legacy {vers} handshake accepted", "transport"))
    if tls.days_to_expiry is not None:
        if tls.days_to_expiry < 0:
            findings.append(Finding("tls_expired", W["tls_expired"], f"certificate expired {abs(tls.days_to_expiry)}d ago", "transport"))
        elif tls.days_to_expiry < 14:
            findings.append(Finding("tls_expiring_soon", W["tls_expiring_soon"], f"certificate expires in {tls.days_to_expiry}d", "transport"))
    if tls.hostname_matches is False:
        findings.append(Finding("tls_hostname", W["tls_hostname"], "certificate hostname mismatch", "transport"))

    # ---- Headers (only meaningful if the host actually answered) ----
    if t.reachable:
        for header, rule in _SECURITY_HEADERS.items():
            if header not in t.headers:
                findings.append(Finding(rule, W[rule], f"missing {header}", "headers"))
        leaks = [f"{h}: {t.headers[h]}" for h in _LEAKY_HEADERS if h in t.headers]
        if leaks:
            findings.append(Finding("hdr_version_leak", W["hdr_version_leak"], "version/tech leak — " + "; ".join(leaks), "headers"))

    return ScoredHost(host=t.host, score=sum(f.weight for f in findings),
                      findings=findings, deser_blobs=list(t.deser_blobs))


def rank(scored: list[ScoredHost]) -> list[ScoredHost]:
    """Highest signal first; drop zero-score hosts — they're not worth a line."""
    return sorted((s for s in scored if s.score > 0), key=lambda s: s.score, reverse=True)


def add_param_findings(scored: ScoredHost, pf) -> None:
    """Fold active parameter-discovery results into a host's findings + score.

    `pf` is an active.ParamFindings. Mutates `scored` in place; call rank()
    (or re-sort) afterwards so the new weight re-orders the shortlist.
    """
    # Keep the discovered names on the host so a gingernut plan can turn the
    # object-reference-bearing ones into cross-user replay candidates.
    if pf.reflected:
        scored.params = sorted(set(scored.params) | set(pf.reflected))
    if pf.reflected:
        shown = ", ".join(pf.reflected[:12]) + ("…" if len(pf.reflected) > 12 else "")
        scored.findings.append(Finding(
            "param_reflected", W["param_reflected"],
            f"reflects input via params ({shown}) — XSS/injection candidates",
            "parameter",
        ))
    elif pf.echoes_arbitrary:
        scored.findings.append(Finding(
            "param_echo", W["param_echo"],
            "echoes arbitrary query input — probe for reflected XSS / open redirect / SSRF",
            "parameter",
        ))
    scored.score = sum(f.weight for f in scored.findings)
