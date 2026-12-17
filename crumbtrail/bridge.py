"""Bridge to crumble — hand captured serialised blobs to crumble for triage.

crumbtrail flags the sink and grabs the blob; crumble says what it is and how
exploitable it looks. The two stay decoupled: crumble is an optional import. If
it isn't installed but sits beside crumbtrail in the same parent dir (the usual
~/Projects/crumbtrail + ~/Projects/crumble layout), we add it to sys.path so the
`--crumble` flag works with no extra setup.
"""

from __future__ import annotations

import sys
from pathlib import Path


def _ensure_importable() -> bool:
    try:
        import crumble  # noqa: F401
        return True
    except ImportError:
        pass
    # Try a sibling checkout: .../<parent>/crumbtrail/crumbtrail/bridge.py -> <parent>/crumble
    sibling = Path(__file__).resolve().parents[2] / "crumble"
    if (sibling / "crumble" / "__init__.py").exists():
        sys.path.insert(0, str(sibling))
        try:
            import crumble  # noqa: F401
            return True
        except ImportError:
            return False
    return False


def crumble_available() -> bool:
    return _ensure_importable()


def assess_blob(blob: str) -> dict | None:
    """Run crumble on one blob. Returns {format, severity, headline} or None."""
    if not _ensure_importable():
        return None
    from crumble.analyzers import analyze
    from crumble.detect import detect, normalize
    from crumble.triage import triage

    norm = normalize(blob)
    fmt, _conf, _reason = detect(norm)
    if fmt == "unknown":
        return None
    analysis = analyze(fmt, norm)
    verdict = triage(analysis)
    return {"format": fmt, "severity": verdict.severity, "headline": verdict.headline}
