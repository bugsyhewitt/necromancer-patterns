"""Per-class confirmer tests (Packet 05 §11 criteria 3,4,5,8 + §6/§8 guardrails).

Each confirmer is exercised with a *fake* injected action — no real target is
touched — so the contract and the §8 guardrails (bounded evidence, redaction,
reversible cleanup, idempotency, disproof) are verified headlessly.
"""

from __future__ import annotations

import pytest

from necromancer_patterns.confirm import (
    STATE_CONFIRMED,
    STATE_NOT_VULNERABLE,
    ArtifactTracker,
    Canaries,
    Collector,
    Finding,
    Gate,
    LFIConfirmer,
    SecretConfirmer,
    SSRFConfirmer,
    SSTIConfirmer,
    TakeoverConfirmer,
    redact_secret,
)
from necromancer_patterns.confirm.strategies import EVIDENCE_MAX_BYTES

ALLOW = ["lab.local", "*.lab.local", "github.com/*", "assets.example.com"]


def _f(rule, target="lab.local", surface="", raw=None):
    return Finding(target=target, surface=surface, rule=rule, raw=raw,
                   tool="t", tool_version="0").finalize()


# == takeover.* — canary_claim + cleanup (criterion 3) =====================
async def test_takeover_confirms_and_cleans_up():
    """Dangling target => confirmed + canary evidence + blast radius, AND the
    served canary is cleaned up (cleanup verified)."""
    released: list[tuple[str, str]] = []
    served_log: list[str] = []

    async def claim_and_serve(target, surface, canary):
        served_log.append(canary.id)
        return True, f"https://{target}/.well-known/nmc"

    async def release(where, token):
        released.append((where, token))

    canaries = Canaries()
    tracker = ArtifactTracker()
    confirmer = TakeoverConfirmer(canaries, claim_and_serve, release=release, tracker=tracker)
    f = await confirmer.confirm(_f("takeover.github-pages", target="assets.example.com",
                                    surface="github-pages"))
    apply = __import__("necromancer_patterns.confirm", fromlist=["apply_confirm_result"]).apply_confirm_result
    f2 = apply(_f("takeover.github-pages"), f)
    assert f2.state == STATE_CONFIRMED
    assert "served canary" in f2.confirmation.evidence
    assert "content control" in f2.confirmation.blast_radius
    # cleanup happened: the canary was released and nothing is left tracked.
    assert len(released) == 1
    assert tracker.live == []


async def test_takeover_non_dangling_is_not_vulnerable():
    async def claim_and_serve(target, surface, canary):
        return False, ""  # not actually dangling

    confirmer = TakeoverConfirmer(Canaries(), claim_and_serve)
    r = await confirmer.confirm(_f("takeover.github-pages"))
    assert r.disproved and not r.confirmed
    assert "not actually dangling" in r.evidence


async def test_takeover_idempotent(monkeypatch):
    """Running the confirmer twice yields the same state and no extra residue
    (criterion 8 idempotency): each run tracks+releases its own canary."""
    releases: list[str] = []

    async def claim_and_serve(target, surface, canary):
        return True, "https://host/.well-known/nmc"

    async def release(where, token):
        releases.append(token)

    canaries = Canaries()
    c1 = TakeoverConfirmer(canaries, claim_and_serve, release=release, tracker=ArtifactTracker())
    r1 = await c1.confirm(_f("takeover.x"))
    c2 = TakeoverConfirmer(canaries, claim_and_serve, release=release, tracker=ArtifactTracker())
    r2 = await c2.confirm(_f("takeover.x"))
    assert r1.confirmed and r2.confirmed
    # two runs, two cleanly-released canaries, no leftover artifacts on either tracker.
    assert len(releases) == 2


# == secret.* — credential_verify + redaction (criterion 4) ================
class _LiveVerifier:
    service = "aws-sts"

    async def verify(self, secret):
        return True, "arn:aws:iam::1234:user/ci-deploy", ["s3:GetObject", "iam:ListUsers"]


class _RevokedVerifier:
    service = "aws-sts"

    async def verify(self, secret):
        return False, "", []


async def test_secret_live_confirms_with_blast_radius_and_redaction():
    confirmer = SecretConfirmer({"aws-akia": _LiveVerifier()})
    secret = "AKIAIOSFODNN7EXAMPLE"
    r = await confirmer.confirm(_f("secret.aws-akia", target="github.com/acme/api",
                                    raw={"detector": "aws-akia", "secret": secret}))
    assert r.confirmed
    assert "arn:aws:iam" in r.evidence
    assert "s3:GetObject" in r.blast_radius
    # the live secret must NEVER appear verbatim in evidence (Appendix C).
    assert secret not in r.evidence
    assert "AKIA…[len=20]" in r.evidence


async def test_secret_revoked_is_not_vulnerable():
    confirmer = SecretConfirmer({"aws-akia": _RevokedVerifier()})
    r = await confirmer.confirm(_f("secret.aws-akia",
                                    raw={"detector": "aws-akia", "secret": "AKIAREVOKEDKEYEXAMPLE"}))
    assert r.disproved and not r.confirmed
    assert "rejected" in r.evidence


async def test_secret_no_verifier_stays_unconfirmed():
    confirmer = SecretConfirmer({})  # no verifier registered
    r = await confirmer.confirm(_f("secret.unknown",
                                    raw={"detector": "nope", "secret": "x"}))
    assert not r.confirmed and not r.disproved
    assert "no verifier" in r.evidence


def test_redact_secret_helper():
    assert redact_secret("AKIAIOSFODNN7EXAMPLE") == "AKIA…[len=20]"
    assert redact_secret("abc") == "•••[len=3]"
    assert redact_secret("") == ""


# == lfi.* — bounded file read (criterion 5) ===============================
async def test_lfi_bounded_read_confirms():
    big_passwd = "root:x:0:0:root:/root:/bin/bash\n" + ("filler:x:1:1:::\n" * 500)

    async def read_bounded(target, surface, path, max_bytes):
        # The action itself bounds the read; assert the confirmer asked for a bound.
        assert max_bytes <= 4096
        return big_passwd[:max_bytes]

    confirmer = LFIConfirmer(read_bounded)
    r = await confirmer.confirm(_f("lfi.page", target="http://lab.local/?page=x", surface="page"))
    assert r.confirmed
    assert "root:" in r.evidence
    # evidence is bounded — never the whole file (§8/A3).
    assert len(r.evidence) <= EVIDENCE_MAX_BYTES


async def test_lfi_no_content_is_not_vulnerable():
    async def read_bounded(target, surface, path, max_bytes):
        return "<html>home page</html>"  # input sanitized, no file content

    confirmer = LFIConfirmer(read_bounded)
    r = await confirmer.confirm(_f("lfi.page"))
    assert r.disproved and not r.confirmed


# == ssti.* — arithmetic eval (Appendix A) =================================
async def test_ssti_eval_confirms():
    async def render(target, surface, payload):
        return f"Hello, the answer is {eval(payload.strip('{}'))}!"  # noqa: S307 (test fixture)

    confirmer = SSTIConfirmer(render)
    r = await confirmer.confirm(_f("ssti.name", surface="name"))
    assert r.confirmed
    assert "49" in r.evidence


async def test_ssti_no_eval_is_not_vulnerable():
    async def render(target, surface, payload):
        return f"Hello, {payload}!"  # echoed literally, not evaluated

    confirmer = SSTIConfirmer(render)
    r = await confirmer.confirm(_f("ssti.name"))
    assert r.disproved and not r.confirmed


# == ssrf.* — OOB callback to the LOCAL collector (criterion 6) ============
async def test_ssrf_oob_callback_fires_local_collector():
    """An SSRF-style oob_callback confirm fires the local collector (criterion 6).

    Uses the real shared Collector (loopback) and a fake trigger that actually
    performs the callback, proving the canary/OOB primitive works end to end.
    """
    import urllib.request

    with Collector() as collector:
        canaries = Canaries(collector)

        async def trigger(target, surface, callback_url):
            # Simulate the target fetching the attacker URL (local only).
            urllib.request.urlopen(callback_url, timeout=2).read()

        confirmer = SSRFConfirmer(canaries, trigger, wait=2.0)
        r = await confirmer.confirm(_f("ssrf.url", surface="url"))
        assert r.confirmed
        assert "OOB callback received" in r.evidence


async def test_ssrf_no_callback_not_confirmed():
    with Collector() as collector:
        canaries = Canaries(collector)

        async def trigger(target, surface, callback_url):
            return None  # target did NOT make the request

        confirmer = SSRFConfirmer(canaries, trigger, wait=0.2)
        r = await confirmer.confirm(_f("ssrf.url"))
        assert not r.confirmed
        assert "no callback" in r.evidence
