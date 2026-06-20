"""The confirmation gate: turn ``detected`` into ``confirmed`` *with evidence*.

This is the moat (Packet 05 §0). Detection is a commodity; *proof* is what gets
paid. The :class:`Gate` dispatches a finding to its class-specific
:class:`Confirmer`, enforces the invariants the whole gate's integrity rests on,
and writes the result into the canonical ``confirmation`` sub-object.

The invariants (Packet 05 §3 ADRs):

* **D1 — confirmation is a first-class state.** A run moves a ``detected``
  finding to exactly one of ``confirmed`` / ``not_vulnerable`` / ``error``.
* **D2 — evidence is MANDATORY for ``confirmed``.** :meth:`Gate._apply` *cannot*
  produce ``state=confirmed`` without ``evidence``; a confirmer that claims
  confirmed with no evidence is **downgraded to ``detected``** rather than
  allowed to lie. This single guard is the integrity of the whole gate
  (Appendix G ``test_d2_no_evidence_cannot_be_confirmed``).
* **D4 — confirmation is active → gated.** Every run calls
  :func:`~.gate_safety.must_active` first and enforces the allow-list; an
  unauthorized or out-of-scope target is refused.
* **D5 — per-class strategy registry.** Confirmers register a ``rule_prefix``;
  the gate dispatches by ``finding.rule`` prefix match.
* **D8 — blast radius is part of confirmation**, written alongside evidence.
"""

from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass
from typing import Iterable, Optional, Protocol, runtime_checkable

from .allowlist import AllowlistError, enforce_allowlist
from .findings import (
    STATE_CONFIRMED,
    STATE_DETECTED,
    STATE_ERROR,
    STATE_NOT_VULNERABLE,
    Confirmation,
    Finding,
)
from .gate_safety import ActiveNotAuthorizedError, must_active


def _utc_now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


@dataclass
class ConfirmResult:
    """The outcome a :class:`Confirmer` returns to the gate.

    Exactly one of the terminal intents should be expressed:

    * ``confirmed=True``  — the effect was observed; ``evidence`` is MANDATORY
      (D2) and ``blast_radius`` should be set (D8).
    * ``disproved=True``  — a benign test ran and showed *not vulnerable*
      (a real negative that clears the queue; D1).
    * neither             — the confirmer could not decide (left ``detected``);
      raise from ``confirm`` instead if the *target interaction* failed (→ error).
    """

    confirmed: bool
    disproved: bool = False
    method: str = ""            # canary_claim | credential_verify | file_read | …
    evidence: str = ""          # MANDATORY when confirmed (D2)
    reproduction: str = ""      # minimal, safe repro
    blast_radius: str = ""      # what it grants (D8)
    asr: Optional[float] = None         # stochastic findings (ouija)
    ci95: Optional[list[float]] = None


@runtime_checkable
class Confirmer(Protocol):
    """A class-specific confirmer.

    MUST be benign / non-destructive / reversible / bounded / canary-tagged
    (D3, §8). A confirmer that cannot meet those guarantees for its class
    **does not confirm that class** — it returns ``disproved=False, confirmed=
    False`` (leaving the finding ``detected``) and records why; an honest
    ``detected`` beats a destructive ``confirmed``.
    """

    #: The ``finding.rule`` prefix this confirmer handles, e.g. ``"takeover."``.
    rule_prefix: str

    async def confirm(self, f: Finding) -> ConfirmResult:
        """Run the class-specific confirmation against ``f.target``.

        Raise to signal the *target interaction* failed (network/scope/timeout)
        — the gate maps an exception to ``state=error`` (retryable, not a
        result). Return a :class:`ConfirmResult` for an actual confirm/disprove.
        """
        ...


def apply_confirm_result(f: Finding, r: ConfirmResult) -> Finding:
    """Map a :class:`ConfirmResult` onto a finding's ``state`` + confirmation.

    This is the shared mapping the batch :class:`Gate` *and* a tool's MCP
    ``confirm_*`` verb both use (Appendix H: "one confirmation logic, two front
    ends"), so the D2 evidence invariant is enforced identically no matter how a
    confirmer is reached.
    """
    now = _utc_now_iso()
    # D2: confirmed REQUIRES evidence. Refuse to lie — downgrade to detected.
    if r.confirmed and not r.evidence:
        f.state = STATE_DETECTED
        f.confirmation = Confirmation(
            method=r.method,
            evidence="(no evidence supplied; not confirmed)",
            confirmed_at=now,
        )
        return f

    if r.confirmed:
        f.state = STATE_CONFIRMED
    elif r.disproved:
        f.state = STATE_NOT_VULNERABLE
    else:
        # Neither confirmed nor disproved: the confirmer abstained. Leave the
        # finding detected (an honest "we didn't prove it"), but record the note.
        f.state = STATE_DETECTED

    f.confirmation = Confirmation(
        method=r.method,
        evidence=r.evidence,
        reproduction=r.reproduction,
        blast_radius=r.blast_radius,
        asr=r.asr,
        ci95=r.ci95,
        confirmed_at=now,
    )
    return f


class Gate:
    """Dispatches a finding to its confirmer and enforces the invariants.

    Tools register their class's :class:`Confirmer`; :meth:`run` gates the call
    (D4), dispatches by rule prefix (D5), and applies the result under the D2
    evidence invariant. The gate never raises out of :meth:`run` for an
    authorization/scope refusal in the batch path — it returns the finding
    *unchanged* (still ``detected``) so a single out-of-scope finding can't abort
    a whole batch; only a confirmer's *target-interaction* failure becomes
    ``state=error``.
    """

    def __init__(self) -> None:
        self._registry: list[Confirmer] = []

    def register(self, confirmer: Confirmer) -> None:
        """Register a class-specific confirmer (D5)."""
        self._registry.append(confirmer)

    @property
    def confirmers(self) -> list[Confirmer]:
        return list(self._registry)

    def _dispatch(self, f: Finding) -> Optional[Confirmer]:
        rule = f.rule or ""
        for c in self._registry:
            if rule.startswith(c.rule_prefix):
                return c
        return None

    async def run(
        self,
        f: Finding,
        *,
        authorized: bool,
        allowlist: Iterable[str],
    ) -> Finding:
        """Confirm ``f`` (active, gated). Returns the (possibly mutated) finding.

        Sequence: D4 gate (``must_active`` + allow-list) → D5 dispatch → run the
        confirmer → D2 apply. A refusal (unauthorized / out-of-scope) or a
        missing confirmer leaves the finding ``detected``. A confirmer exception
        becomes ``state=error``.
        """
        # D4: active-path consent + scope. A refusal leaves the finding as-is.
        try:
            must_active(authorized)
            enforce_allowlist(f.target, allowlist)
        except (ActiveNotAuthorizedError, AllowlistError):
            return f  # refused: left detected, never confirmed against this target

        confirmer = self._dispatch(f)
        if confirmer is None:
            return f  # no confirmer for this class → leave detected (Appendix I)

        try:
            r = await confirmer.confirm(f)
        except Exception as exc:  # noqa: BLE001 - any target-interaction failure → error
            # D1: error is retryable and not a result; keep severity, flag retry.
            f.state = STATE_ERROR
            f.confirmation = Confirmation(
                method=getattr(confirmer, "rule_prefix", ""),
                evidence=f"confirm error: {exc}",
                confirmed_at=_utc_now_iso(),
            )
            return f

        return apply_confirm_result(f, r)


__all__ = [
    "ConfirmResult",
    "Confirmer",
    "Gate",
    "apply_confirm_result",
]
