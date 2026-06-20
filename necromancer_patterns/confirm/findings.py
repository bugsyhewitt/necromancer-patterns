"""Minimal, self-contained ``Finding`` / ``Confirmation`` model for the gate.

Packet 05 writes the confirmation result into the canonical suite finding schema
(Packet 03's ``nmc.finding/v1``). At the time this framework was built, **the
Python finding schema package (``necromancer_findings``) did not yet exist** —
only the Go side (``necromancer-mcp/go/nmc``) had a ``Finding`` struct. Rather
than depend on an unbuilt package (which would make the whole confirmation
framework un-importable), the model the gate needs is defined here, shaped to
match the Go ``nmc.Finding`` and the reserved ``confirmation`` sub-object the
packet specifies.

This module is the **forward-compatibility seam**: when ``necromancer_findings``
lands, this file becomes a thin re-export / adapter (``from necromancer_findings
import Finding, Confirmation``) and nothing else in the framework changes — the
gate only relies on the field names defined here, all of which are the canonical
schema's names.

[Worker decision: self-contained model] The packet's §5 import
``from necromancer_findings import Finding, Confirmation`` cannot be satisfied
(the package is not built in Python yet). Defining a compatible model locally,
behind a documented seam, is the in-scope, reversible adaptation — it lets the
confirmation gate ship and be tested now, and swaps to the canonical schema with
a one-line import change later. Recorded in CONFIRMATION_NOTES.md.
"""

from __future__ import annotations

import datetime as _dt
import uuid as _uuid
from typing import Any, Optional

from pydantic import BaseModel, Field

# The finding-state vocabulary (Packet 03 §4 / Packet 05 §4). A finding's state
# is exactly one of these. ``detected`` = a heuristic fired; ``confirmed`` = the
# consequence was demonstrated *with evidence*; ``not_vulnerable`` = confirmation
# ran and disproved it; ``error`` = confirmation could not run.
STATE_DETECTED = "detected"
STATE_CONFIRMED = "confirmed"
STATE_NOT_VULNERABLE = "not_vulnerable"
STATE_ERROR = "error"

#: The interim finding-schema marker. Matches the Go side's ``nmc.finding/v0``.
#: Packet 03 bumps this to ``nmc.finding/v1``; the bump is additive, so emitting
#: this shape today validates against the canonical schema tomorrow.
SCHEMA_ID = "nmc.finding/v0"


def _utc_now_iso() -> str:
    """Current UTC time as an RFC3339/ISO-8601 string."""
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def _new_dedupe_key() -> str:
    return _uuid.uuid4().hex


class Confirmation(BaseModel):
    """The confirmation evidence record (Packet 05 Appendix B).

    This is the reserved ``confirmation`` sub-object of ``nmc.finding/v1``
    (Packet 03 §4) that Packet 05 fills. ``evidence`` is the proof artifact and
    is **mandatory** for a ``confirmed`` finding (D2) — the :class:`~.confirm.Gate`
    refuses to set ``state=confirmed`` without it.

    Keep every string field bounded and factual (Packet 03 §9 evidence-bounding):
    never stream a whole file / response body into ``evidence``.
    """

    # canary_claim | credential_verify | file_read | expr_eval | oob_callback |
    # desync_oracle | benign_poc | data_flow | …
    method: str = ""
    #: The proof artifact. MANDATORY when the finding is ``confirmed`` (D2).
    evidence: str = ""
    #: The minimal, *safe* reproduction a human/triager can rerun.
    reproduction: str = ""
    #: What the finding actually grants — the §10 impact statement (D8).
    blast_radius: str = ""
    #: Attack-success-rate for stochastic findings (ouija); ``None`` otherwise.
    asr: Optional[float] = None
    #: 95% confidence interval ``[lo, hi]`` for ``asr``; ``None`` otherwise.
    ci95: Optional[list[float]] = None
    #: When the confirmation ran (RFC3339 UTC).
    confirmed_at: str = ""

    model_config = {"extra": "ignore"}


class Finding(BaseModel):
    """A single suite finding (interim, Go-``nmc.Finding``-compatible).

    Only the fields the confirmation gate reads or writes are modelled
    first-class; everything else a producing tool sets is preserved verbatim via
    ``raw`` / ``extra='allow'`` so a round-trip through the gate never drops a
    field the canonical schema carries.

    Required by policy: ``target`` and ``state``. A finding handed to the gate
    is expected to be ``state=detected`` (the gate only confirms detected
    findings).
    """

    schema_: str = Field(default=SCHEMA_ID, alias="schema")
    tool: str = ""
    tool_version: str = ""
    verb: str = ""
    active: bool = False

    #: The thing being confirmed against (host / url / repo). Required.
    target: str
    #: The specific attack surface on the target (parameter, path, record, …).
    surface: str = ""

    #: detected | confirmed | not_vulnerable | error. Required.
    state: str = STATE_DETECTED
    severity: Optional[str] = None
    title: str = ""
    #: A finding-level evidence string (distinct from ``confirmation.evidence``,
    #: which is the *proof* the gate writes). Producers may set this on detect.
    evidence: str = ""

    #: The detection rule / class id, e.g. ``takeover.github-pages`` or
    #: ``secret.aws-akia``. The gate dispatches on this (prefix match, D5).
    rule: str = ""
    cwe: Optional[list[str]] = None
    owasp: Optional[list[str]] = None
    refs: Optional[list[str]] = None

    #: The reserved confirmation sub-object the gate fills (Packet 03 §4 / D2).
    confirmation: Optional[Confirmation] = None

    #: Free-form producer payload. The secret tool holds the live secret here
    #: (``raw["secret"]``) so it is redacted out of ``evidence`` (Appendix C).
    raw: Optional[dict[str, Any]] = None

    ts: str = Field(default_factory=_utc_now_iso)
    dedupe_key: str = Field(default_factory=_new_dedupe_key)

    # ``extra='allow'`` so any canonical-schema field this interim model does not
    # name yet (e.g. ``enrichment``) survives a load→dump round-trip untouched.
    model_config = {"populate_by_name": True, "extra": "allow"}

    def finalize(self) -> "Finding":
        """Return self after filling defaulted identity fields.

        Mirrors the convenience ``Finding(...).finalize()`` the packet's tests
        (Appendix G) call. ``ts``/``dedupe_key`` already default-populate, so
        this is mostly a no-op fluent hook kept for test/parity ergonomics.
        """
        if not self.ts:
            self.ts = _utc_now_iso()
        if not self.dedupe_key:
            self.dedupe_key = _new_dedupe_key()
        return self


__all__ = [
    "STATE_DETECTED",
    "STATE_CONFIRMED",
    "STATE_NOT_VULNERABLE",
    "STATE_ERROR",
    "SCHEMA_ID",
    "Confirmation",
    "Finding",
]
