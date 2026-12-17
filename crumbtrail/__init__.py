"""crumbtrail — recon-to-signal triage pipeline for bug bounty hunting.

Takes a scope, does the boring 90% passively, and surfaces only the hosts
that smell like your bug classes: deserialisation, weak transport, sloppy headers.

Author's hunting focus: offensive AppSec (insecure deserialisation, web transport
security, header inspection). Built to run light — selective, not loud.
"""

__version__ = "0.2.0"
__all__ = ["Scope", "enumerate_scope", "triage_host", "score_host", "discover_params"]

from .scope import Scope
from .enumerate import enumerate_scope
from .triage import triage_host
from .scoring import score_host
from .active import discover_params
