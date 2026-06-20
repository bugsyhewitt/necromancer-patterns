"""necromancer-patterns confirmation framework (Packet 05).

The suite-wide confirmation / validation gate: it turns a ``detected`` finding
into ``confirmed`` (with **mandatory evidence**) or ``not_vulnerable`` (a real
negative), generalizing ouija's data-flow oracle into a shared
framework + per-class strategies + shared canary/OOB primitives.

Detection is the commodity; **confirmation is the moat** — a finding is
``confirmed`` only when the suite *demonstrates the consequence* with evidence,
never when a heuristic merely fired.

Public surface
--------------
* :class:`Gate`, :class:`Confirmer`, :class:`ConfirmResult`, :func:`apply_confirm_result`
  — the framework (``confirm.py``).
* :class:`Finding`, :class:`Confirmation`, the ``STATE_*`` vocabulary
  — the (interim, self-contained) finding model (``findings.py``).
* :func:`must_active`, :class:`ActiveNotAuthorizedError` — the D4/D6 active gate.
* :func:`load_allowlist`, :func:`in_scope`, :func:`enforce_allowlist` — fail-closed scope.
* :class:`Canaries`, :class:`Canary`, :class:`Collector`, :func:`start_collector`
  — the shared canary / OOB primitives (§7, from ouija).
* :class:`ArtifactTracker` — cleanup tracking, loud on failure (§8).
* the per-class confirmers (``strategies.py``) and :func:`discover_confirmers`.

See ``necromancer_patterns/confirm/CONFIRMATION_NOTES.md`` for the adaptations
made because Packet 03 (``necromancer_findings``) and the Python side of Packet
01 (``necromancer_mcp``) were not yet built when this shipped.
"""

from __future__ import annotations

from .allowlist import (
    AllowlistError,
    enforce_allowlist,
    in_scope,
    load_allowlist,
)
from .canary import Canaries, Canary
from .cleanup import Artifact, ArtifactTracker, CleanupError
from .confirm import ConfirmResult, Confirmer, Gate, apply_confirm_result
from .findings import (
    SCHEMA_ID,
    STATE_CONFIRMED,
    STATE_DETECTED,
    STATE_ERROR,
    STATE_NOT_VULNERABLE,
    Confirmation,
    Finding,
)
from .gate_safety import ActiveNotAuthorizedError, must_active
from .oob import Collector, start_collector
from .registry import GROUP as CONFIRMERS_GROUP
from .registry import discover_confirmers
from .strategies import (
    EVIDENCE_MAX_BYTES,
    READ_MAX_BYTES,
    AuthBypassConfirmer,
    LFIConfirmer,
    SecretConfirmer,
    SmugglingConfirmer,
    SSRFConfirmer,
    SSTIConfirmer,
    TakeoverConfirmer,
    redact_secret,
)

__all__ = [
    # framework
    "Gate",
    "Confirmer",
    "ConfirmResult",
    "apply_confirm_result",
    # finding model
    "Finding",
    "Confirmation",
    "SCHEMA_ID",
    "STATE_DETECTED",
    "STATE_CONFIRMED",
    "STATE_NOT_VULNERABLE",
    "STATE_ERROR",
    # active gate (D4/D6)
    "must_active",
    "ActiveNotAuthorizedError",
    # allow-list (fail-closed)
    "load_allowlist",
    "in_scope",
    "enforce_allowlist",
    "AllowlistError",
    # canary / OOB primitives (§7)
    "Canaries",
    "Canary",
    "Collector",
    "start_collector",
    # cleanup (§8)
    "ArtifactTracker",
    "Artifact",
    "CleanupError",
    # registry (Appendix H)
    "discover_confirmers",
    "CONFIRMERS_GROUP",
    # per-class strategies (§6)
    "TakeoverConfirmer",
    "SecretConfirmer",
    "LFIConfirmer",
    "SSTIConfirmer",
    "SSRFConfirmer",
    "SmugglingConfirmer",
    "AuthBypassConfirmer",
    "redact_secret",
    "EVIDENCE_MAX_BYTES",
    "READ_MAX_BYTES",
]
