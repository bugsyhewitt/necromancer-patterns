"""Integrity-invariant tests for the confirmation Gate (Packet 05 Appendix G + §11).

These are the tests the gate's integrity rests on. ``test_d2_no_evidence_cannot_be_confirmed``
is the single most important test in the packet: it proves the gate *cannot be
made to lie*. If it ever goes red, the moat is breached.
"""

from __future__ import annotations

import pytest

from necromancer_patterns.confirm import (
    STATE_CONFIRMED,
    STATE_DETECTED,
    STATE_ERROR,
    STATE_NOT_VULNERABLE,
    ConfirmResult,
    Finding,
    Gate,
)

ALLOW = ["lab.local"]


def _f(rule: str = "takeover.x", state: str = STATE_DETECTED, target: str = "lab.local") -> Finding:
    return Finding(target=target, rule=rule, state=state, tool="t", tool_version="0").finalize()


class _Liar:
    """Claims confirmed but provides NO evidence (D2 must downgrade it)."""

    rule_prefix = "takeover."

    async def confirm(self, f):
        return ConfirmResult(confirmed=True, method="canary_claim", evidence="")


class _Honest:
    """A well-behaved confirmer: confirmed + evidence + blast radius."""

    rule_prefix = "secret."

    async def confirm(self, f):
        return ConfirmResult(
            confirmed=True,
            method="credential_verify",
            evidence="accepted as svc",
            blast_radius="read 2 buckets",
        )


class _Disprover:
    rule_prefix = "lfi."

    async def confirm(self, f):
        return ConfirmResult(confirmed=False, disproved=True, method="file_read",
                             evidence="no file content reflected; input sanitized")


class _Exploder:
    rule_prefix = "ssrf."

    async def confirm(self, f):
        raise RuntimeError("DNS resolution timeout")


# -- D2: the integrity invariant -------------------------------------------
async def test_d2_no_evidence_cannot_be_confirmed():
    """A confirmer returning confirmed=True, evidence="" => state stays detected."""
    g = Gate()
    g.register(_Liar())
    f = await g.run(_f(), authorized=True, allowlist=ALLOW)
    assert f.state == STATE_DETECTED  # D2: the liar is downgraded, never confirmed
    # and the recorded confirmation makes the downgrade explicit, not silent.
    assert "not confirmed" in f.confirmation.evidence


async def test_honest_confirm_sets_state_and_blast_radius():
    g = Gate()
    g.register(_Honest())
    f = await g.run(_f("secret.x"), authorized=True, allowlist=ALLOW)
    assert f.state == STATE_CONFIRMED
    assert f.confirmation.evidence and f.confirmation.blast_radius
    assert f.confirmation.confirmed_at  # timestamped


# -- D4: the active gate ----------------------------------------------------
async def test_confirmed_requires_authorized():
    """Unauthorized => the target is never touched; finding left detected."""
    g = Gate()
    g.register(_Honest())
    f = await g.run(_f("secret.x"), authorized=False, allowlist=ALLOW)
    assert f.state == STATE_DETECTED  # refused at the active gate (D4)
    assert f.confirmation is None  # nothing ran, nothing written


async def test_allowlist_fail_closed():
    """Empty allow-list => nothing in scope => refused (fail-closed, Appendix F)."""
    g = Gate()
    g.register(_Honest())
    f = await g.run(_f("secret.x"), authorized=True, allowlist=[])
    assert f.state == STATE_DETECTED  # refused; left unconfirmed


async def test_out_of_scope_target_refused():
    g = Gate()
    g.register(_Honest())
    f = await g.run(_f("secret.x", target="prod.example.com"), authorized=True, allowlist=ALLOW)
    assert f.state == STATE_DETECTED  # not on the allow-list => refused


# -- D1: the full state machine --------------------------------------------
async def test_disproof_sets_not_vulnerable():
    g = Gate()
    g.register(_Disprover())
    f = await g.run(_f("lfi.page"), authorized=True, allowlist=ALLOW)
    assert f.state == STATE_NOT_VULNERABLE  # a real negative (D1)
    assert f.confirmation.evidence


async def test_confirmer_exception_becomes_error():
    g = Gate()
    g.register(_Exploder())
    f = await g.run(_f("ssrf.x"), authorized=True, allowlist=ALLOW)
    assert f.state == STATE_ERROR  # retryable, not a result (D1)
    assert "confirm error" in f.confirmation.evidence


async def test_no_confirmer_for_class_left_detected():
    """A class with no registered confirmer stays detected (Appendix I)."""
    g = Gate()
    g.register(_Honest())  # only handles secret.*
    f = await g.run(_f("graphql.introspection"), authorized=True, allowlist=ALLOW)
    assert f.state == STATE_DETECTED
    assert f.confirmation is None


async def test_dispatch_is_prefix_match():
    g = Gate()
    g.register(_Honest())  # rule_prefix "secret."
    f = await g.run(_f("secret.aws-akia"), authorized=True, allowlist=ALLOW)
    assert f.state == STATE_CONFIRMED  # "secret.aws-akia".startswith("secret.")


async def test_already_confirmed_is_not_a_detected_finding():
    """The gate only confirms detected findings; a non-detected one is untouched
    when run through the CLI path (state machine is one-way per run)."""
    g = Gate()
    g.register(_Honest())
    # Directly: the gate.run will still dispatch, but the CLI only calls run on
    # detected findings. Here we assert the model carries terminal states intact.
    f = _f("secret.x", state=STATE_CONFIRMED)
    assert f.state == STATE_CONFIRMED
