"""Per-class confirmation strategies (Packet 05 §6 + Appendices A/C).

The :class:`~.confirm.Gate` and the canary/OOB primitives are the *shared*
framework; these are the *class-specific proofs* (D5). Each obeys the §8 safe-
exploitation guardrails: benign, non-destructive, reversible, bounded, scoped,
canary-tagged, idempotent.

**Design: injected actions, not hard-wired network.** This framework lives in
``necromancer-patterns`` (shared); the *deep* exploitation for each class lives
in its tool (graverobber/P07, seance, exhumed, the P10 replacements). So each
confirmer takes its tool-specific I/O as an injected async callable (an
"action"). That keeps the confirmation *contract* and its guardrails here, the
weaponization in the tool, and the whole thing unit-testable headlessly with a
fake action (no real targets touched). The action signatures are the per-class
contract a tool fulfils.

Every confirmer redacts secrets out of evidence (never echo a live credential —
Appendix C), bounds what it reads (first N bytes — §8), and tracks any artifact
it places so cleanup is loud on failure (§8/A4).
"""

from __future__ import annotations

from typing import Awaitable, Callable, Optional, Protocol

from .canary import Canaries, Canary
from .cleanup import ArtifactTracker
from .confirm import ConfirmResult
from .findings import Finding

# Default bound for any in-evidence snippet (§8 bounded; Packet 03 §9). Evidence
# is a control-plane signal, not a file transfer.
EVIDENCE_MAX_BYTES = 256
# Default bound for a confirmer's *read* of a target file (§8 bounded). We read a
# little more than we keep in evidence so the marker test is reliable.
READ_MAX_BYTES = 2048


def redact_secret(value: str) -> str:
    """Reduce a credential to ``first4…[len=N]`` so the live secret never leaks.

    Mirrors the Go ``nmc.RedactSecret`` (§10 secret hygiene / Appendix C). A
    value of four chars or fewer is replaced entirely by its length marker.
    """
    if not value:
        return ""
    if len(value) <= 4:
        return "•" * len(value) + f"[len={len(value)}]"
    return value[:4] + f"…[len={len(value)}]"


def _bound(text: str, n: int = EVIDENCE_MAX_BYTES) -> str:
    """Truncate ``text`` to ``n`` characters for bounded evidence (§8)."""
    return text if len(text) <= n else text[:n]


# --------------------------------------------------------------------------
# takeover.*  — serve a canary on the claimed service (graverobber)
# --------------------------------------------------------------------------
class ClaimAndServe(Protocol):
    """Action contract: benignly claim the dangling resource and serve a canary.

    Returns ``(claimed, served_at)``: ``claimed`` is False when the resource is
    *not* actually dangling (→ disproved). ``served_at`` is where the canary was
    served (for evidence). Must be reversible — the confirmer arranges cleanup
    via a paired :class:`Release` action and the :class:`ArtifactTracker`.
    """

    async def __call__(self, target: str, surface: str, canary: Canary) -> tuple[bool, str]: ...


Release = Callable[[str, str], "Awaitable[None] | None"]


class TakeoverConfirmer:
    """``takeover.*`` → ``canary_claim`` (Packet 05 §6 / Appendix D).

    Benign + reversible: claim the dangling resource, serve a unique canary,
    record it for cleanup, then the artifact is released. A non-dangling target
    yields ``not_vulnerable``.
    """

    rule_prefix = "takeover."

    def __init__(
        self,
        canaries: Canaries,
        claim_and_serve: ClaimAndServe,
        release: Optional[Release] = None,
        tracker: Optional[ArtifactTracker] = None,
    ) -> None:
        self.canaries = canaries
        self._claim_and_serve = claim_and_serve
        self._release = release
        self._tracker = tracker or ArtifactTracker()

    async def confirm(self, f: Finding) -> ConfirmResult:
        canary = self.canaries.new()
        claimed, served_at = await self._claim_and_serve(f.target, f.surface, canary)
        if not claimed:
            return ConfirmResult(
                confirmed=False, disproved=True, method="canary_claim",
                evidence="could not claim (not actually dangling)",
            )
        # Reversible: track + release the served canary (§8/A4 — loud on failure).
        self._tracker.placed("served_canary", served_at, canary.id)
        if self._release is not None:
            await self._tracker.cleanup_all({"served_canary": self._release})
        return ConfirmResult(
            confirmed=True, method="canary_claim",
            evidence=f"served canary {canary.id} at {served_at}",
            reproduction=(
                f"claim {f.surface} for {f.target}; serve token at /.well-known/nmc"
            ),
            blast_radius=(
                f"full content control of {f.target} while the dangling record persists"
            ),
        )


# --------------------------------------------------------------------------
# secret.*  — authenticate with the credential, live (seance) — TruffleHog-style
# --------------------------------------------------------------------------
class Verifier(Protocol):
    """Action contract: authenticate live with a credential (TruffleHog-style).

    Returns ``(live, identity, perms)``: ``live`` is whether the credential
    authenticated; ``identity`` is the principal it resolved to (for evidence);
    ``perms`` is the enumerated permission set (the blast radius — D8). A
    rejected credential yields ``not_vulnerable``.
    """

    service: str

    async def verify(self, secret: str) -> tuple[bool, str, list[str]]: ...


class SecretConfirmer:
    """``secret.*`` → ``credential_verify`` (Packet 05 §6 / Appendix C).

    Authenticates with the leaked credential and reports live/dead + the
    enumerated permission set (blast radius). The live secret is **never** echoed
    into evidence — only ``first4…[len=N]`` (Appendix C). ``verifiers`` maps a
    detector id (``f.raw["detector"]``) to its :class:`Verifier`.
    """

    rule_prefix = "secret."

    def __init__(self, verifiers: dict[str, Verifier]) -> None:
        self._verifiers = verifiers

    async def confirm(self, f: Finding) -> ConfirmResult:
        raw = f.raw or {}
        secret = raw.get("secret")
        verifier = self._verifiers.get(raw.get("detector", ""))
        if not secret or verifier is None:
            return ConfirmResult(
                confirmed=False, method="credential_verify",
                evidence="no verifier for detector" if secret else "no secret in raw",
            )
        live, identity, perms = await verifier.verify(secret)
        if not live:
            return ConfirmResult(
                confirmed=False, disproved=True, method="credential_verify",
                evidence="credential rejected (revoked/invalid)",
            )
        return ConfirmResult(
            confirmed=True, method="credential_verify",
            evidence=f"accepted as {identity} ({redact_secret(secret)})",
            blast_radius=f"grants: {', '.join(perms)}" if perms else "grants: (none enumerated)",
            reproduction=f"authenticate to {verifier.service} with the leaked credential",
        )


# --------------------------------------------------------------------------
# lfi.*  — read a bounded, known file (exhumed)
# --------------------------------------------------------------------------
ReadBounded = Callable[[str, str, str, int], "Awaitable[str]"]
"""Action: ``read_bounded(target, surface, path, max_bytes) -> snippet`` — read
at most ``max_bytes`` of ``path`` through the candidate LFI surface."""


class LFIConfirmer:
    """``lfi.*`` → ``file_read`` (Packet 05 §6 / Appendix A).

    Reads a *bounded* prefix of a known file (``/etc/passwd`` by default, or a
    planted canary file) through the candidate surface. Evidence is bounded
    (≤``EVIDENCE_MAX_BYTES``) — never the whole file (§8/A3). A surface that
    reflects no file content yields ``not_vulnerable``.
    """

    rule_prefix = "lfi."

    def __init__(
        self,
        read_bounded: ReadBounded,
        probe_path: str = "/etc/passwd",
        marker: str = "root:",
        read_max_bytes: int = READ_MAX_BYTES,
    ) -> None:
        self._read_bounded = read_bounded
        self._probe_path = probe_path
        self._marker = marker
        self._read_max_bytes = read_max_bytes

    async def confirm(self, f: Finding) -> ConfirmResult:
        snippet = await self._read_bounded(
            f.target, f.surface, self._probe_path, self._read_max_bytes
        )
        if snippet and self._marker in snippet:
            return ConfirmResult(
                confirmed=True, method="file_read",
                evidence=_bound(snippet),
                blast_radius=(
                    "server-side file read; check config/secrets reachability"
                ),
                reproduction=f"GET {f.target} with {f.surface}={self._probe_path}",
            )
        return ConfirmResult(
            confirmed=False, disproved=True, method="file_read",
            evidence="no file content reflected",
        )


# --------------------------------------------------------------------------
# ssti.*  — arithmetic-eval canary (P10 replacement)
# --------------------------------------------------------------------------
Render = Callable[[str, str, str], "Awaitable[str]"]
"""Action: ``render(target, surface, payload) -> output`` — submit a template
payload through the candidate surface and return what the target rendered."""


class SSTIConfirmer:
    """``ssti.*`` → ``expr_eval`` (Packet 05 §6 / Appendix A).

    Submits an arithmetic canary (``{{7*7}}``) and checks the engine evaluated
    it (``49`` reflected). Benign — proves a code-eval context exists without
    executing anything destructive. A non-evaluating target yields
    ``not_vulnerable``.
    """

    rule_prefix = "ssti."

    def __init__(self, render: Render, payload: str = "{{7*7}}", expect: str = "49") -> None:
        self._render = render
        self._payload = payload
        self._expect = expect

    async def confirm(self, f: Finding) -> ConfirmResult:
        out = await self._render(f.target, f.surface, self._payload)
        if self._expect in (out or ""):
            return ConfirmResult(
                confirmed=True, method="expr_eval",
                evidence=f"payload {self._payload} evaluated to {self._expect}",
                blast_radius="template code-eval context; engine-dependent RCE potential",
                reproduction=f"submit {self._payload} via {f.surface} on {f.target}",
            )
        return ConfirmResult(
            confirmed=False, disproved=True, method="expr_eval",
            evidence="expression not evaluated",
        )


# --------------------------------------------------------------------------
# ssrf.*  — OOB callback to the local collector (P10 replacement)
# --------------------------------------------------------------------------
Trigger = Callable[[str, str, str], "Awaitable[None]"]
"""Action: ``trigger(target, surface, callback_url)`` — induce the target to
request ``callback_url`` (which points at the local OOB collector)."""


class SSRFConfirmer:
    """``ssrf.*`` → ``oob_callback`` (Packet 05 §6 / Appendix A).

    Plants the local collector URL with a unique canary and triggers the
    candidate SSRF; a callback arriving at the *local* collector proves the
    server made an attacker-controlled request. Local-by-default (D7/A8) — the
    OOB never hits a public endpoint. No callback → not confirmed.
    """

    rule_prefix = "ssrf."

    def __init__(self, canaries: Canaries, trigger: Trigger, wait: float = 1.0) -> None:
        self.canaries = canaries
        self._trigger = trigger
        self._wait = wait

    async def confirm(self, f: Finding) -> ConfirmResult:
        canary = self.canaries.new()
        callback = canary.oob_path(self.canaries.oob_url)
        await self._trigger(f.target, f.surface, callback)
        if self.canaries.fired(canary, wait=self._wait):
            return ConfirmResult(
                confirmed=True, method="oob_callback",
                evidence=f"OOB callback received for canary {canary.id}",
                blast_radius=(
                    "server makes attacker-controlled requests; "
                    "test cloud-metadata / internal reachability"
                ),
                reproduction=f"set {f.surface} to an attacker URL on {f.target}",
            )
        return ConfirmResult(
            confirmed=False, method="oob_callback", evidence="no callback observed",
        )


# --------------------------------------------------------------------------
# smuggling.*  — benign differential / timing oracle (P10 replacement)
# --------------------------------------------------------------------------
class TimingDifferential(Protocol):
    """Action: a *benign* timing/differential oracle.

    Returns ``(significant, ms)``. MUST NOT poison the socket for other users
    (that is destructive — A2); a desync confirm is a timing/differential
    observation only.
    """

    async def __call__(self, target: str) -> tuple[bool, float]: ...


class SmugglingConfirmer:
    """``smuggling.*`` → ``desync_oracle`` (Packet 05 §6 / Appendix A).

    Uses a benign timing/differential oracle — never a payload that poisons the
    request queue for the next user. Confirm the door opens; don't trap the next
    person in it (Appendix A note). No significant differential → not_vulnerable.
    """

    rule_prefix = "smuggling."

    def __init__(self, timing_differential: TimingDifferential) -> None:
        self._timing = timing_differential

    async def confirm(self, f: Finding) -> ConfirmResult:
        significant, ms = await self._timing(f.target)
        if significant:
            return ConfirmResult(
                confirmed=True, method="desync_oracle",
                evidence=f"timing differential {ms:.0f}ms consistent with desync",
                blast_radius=(
                    "front/back-end desync; request-queue poisoning scope "
                    "(test in isolation only)"
                ),
                reproduction=f"benign CL.TE/TE.CL timing probe against {f.target}",
            )
        return ConfirmResult(
            confirmed=False, disproved=True, method="desync_oracle",
            evidence="no significant differential",
        )


# --------------------------------------------------------------------------
# authbypass.*  — reach a protected resource without auth (possession)
# --------------------------------------------------------------------------
class FetchWithoutAuth(Protocol):
    """Action: fetch a protected resource with no auth, return ``(status, body)``."""

    async def __call__(self, target: str, surface: str) -> tuple[int, str]: ...


class AuthBypassConfirmer:
    """``authbypass.*`` → ``benign_poc`` (Packet 05 §6 / Appendix D).

    Reaches the protected surface with no credentials; a 200 carrying a
    protected marker proves unauthenticated access. Read-only / benign. Auth
    correctly enforced → not_vulnerable.
    """

    rule_prefix = "authbypass."

    def __init__(self, fetch_without_auth: FetchWithoutAuth, protected_marker: str) -> None:
        self._fetch = fetch_without_auth
        self._marker = protected_marker

    async def confirm(self, f: Finding) -> ConfirmResult:
        status, body = await self._fetch(f.target, f.surface)
        if status == 200 and self._marker in (body or ""):
            return ConfirmResult(
                confirmed=True, method="benign_poc",
                evidence="protected resource returned 200 without authentication",
                blast_radius=f"unauthenticated access to {f.surface}",
                reproduction=f"GET {f.surface} with no auth header",
            )
        return ConfirmResult(
            confirmed=False, disproved=True, method="benign_poc",
            evidence="auth correctly enforced",
        )


__all__ = [
    "EVIDENCE_MAX_BYTES",
    "READ_MAX_BYTES",
    "redact_secret",
    "TakeoverConfirmer",
    "SecretConfirmer",
    "LFIConfirmer",
    "SSTIConfirmer",
    "SSRFConfirmer",
    "SmugglingConfirmer",
    "AuthBypassConfirmer",
    # action contracts (the per-class tool contract)
    "ClaimAndServe",
    "Release",
    "Verifier",
    "ReadBounded",
    "Render",
    "Trigger",
    "TimingDifferential",
    "FetchWithoutAuth",
]
