"""Tests for the shared primitives: canary/OOB, allow-list, cleanup tracker.

Covers Packet 05 §7 (canary/OOB, local-by-default D7), Appendix F (fail-closed
allow-list + loud cleanup), and the §8 reversibility/loudness guarantee.
"""

from __future__ import annotations

import urllib.request

import pytest

from necromancer_patterns.confirm import (
    ArtifactTracker,
    Canaries,
    Canary,
    CleanupError,
    Collector,
    enforce_allowlist,
    in_scope,
    load_allowlist,
)
from necromancer_patterns.confirm.allowlist import AllowlistError


# == canary registry =======================================================
def test_canary_tokens_are_unique_and_tagged():
    c = Canaries()
    a, b = c.new(), c.new()
    assert a.id != b.id
    assert len(a.id) == 16  # 8 bytes hex == 64 bits (matches ouija)
    assert a.value.startswith("nmc-canary-")  # §8 canary-tagged / identifiable


def test_canary_oob_url_requires_collector():
    c = Canaries()  # no collector
    with pytest.raises(RuntimeError):
        _ = c.oob_url
    with pytest.raises(RuntimeError):
        c.fired(c.new())


def test_canary_oob_path_construction():
    can = Canary(id="abc123", value="nmc-canary-abc123")
    assert can.oob_path("http://127.0.0.1:5000") == "http://127.0.0.1:5000/abc123"
    assert can.oob_path("http://127.0.0.1:5000/") == "http://127.0.0.1:5000/abc123"


# == OOB collector (local-by-default, D7) ==================================
def test_collector_is_loopback_only():
    with Collector() as c:
        assert c.url.startswith("http://127.0.0.1:")  # local by default (D7/A8)
        assert c.port > 0


def test_collector_records_callback():
    with Collector() as c:
        canaries = Canaries(c)
        canary = canaries.new()
        # nothing fired yet
        assert not canaries.fired(canary)
        # simulate the OOB callback
        urllib.request.urlopen(canary.oob_path(c.url), timeout=2).read()
        assert canaries.fired(canary, wait=2.0)


def test_collector_distinguishes_canaries():
    with Collector() as c:
        canaries = Canaries(c)
        fired, quiet = canaries.new(), canaries.new()
        urllib.request.urlopen(fired.oob_path(c.url), timeout=2).read()
        assert canaries.fired(fired, wait=2.0)
        assert not canaries.fired(quiet)  # the other canary never called back


# == allow-list (fail-closed) ==============================================
def test_allowlist_empty_is_fail_closed():
    assert in_scope("anything.com", []) is False
    with pytest.raises(AllowlistError):
        enforce_allowlist("anything.com", [])


def test_allowlist_host_and_url_globs():
    pats = ["*.example.com", "https://lab.local/*", "github.com/acme/*"]
    assert in_scope("https://api.example.com/x", pats)
    assert in_scope("https://lab.local/anything", pats)
    assert in_scope("github.com/acme/api", pats)
    assert not in_scope("https://evil.com/x", pats)


def test_allowlist_host_extraction_case_insensitive():
    assert in_scope("HTTPS://API.EXAMPLE.COM/path", ["*.example.com"])


def test_load_allowlist_skips_comments_and_blanks(tmp_path):
    p = tmp_path / "scope.txt"
    p.write_text("# in-scope targets\n\n*.example.com\n  github.com/acme/*  \n")
    assert load_allowlist(str(p)) == ["*.example.com", "github.com/acme/*"]


def test_load_allowlist_none_is_empty():
    assert load_allowlist(None) == []


# == cleanup tracker (loud on failure, §8/A4) ==============================
async def test_cleanup_removes_tracked_artifacts():
    removed: list[tuple[str, str]] = []
    tracker = ArtifactTracker()
    tracker.placed("served_canary", "https://host/.well-known/nmc", "tok1")

    async def remover(where, token):
        removed.append((where, token))

    await tracker.cleanup_all({"served_canary": remover})
    assert removed == [("https://host/.well-known/nmc", "tok1")]
    assert tracker.live == []  # cleared after success


async def test_cleanup_is_loud_on_failure():
    """A failed cleanup raises (a persisted artifact is an incident, §8/A4)."""
    tracker = ArtifactTracker()
    tracker.placed("served_canary", "https://host/x", "tok1")

    async def failing_remover(where, token):
        raise OSError("network down; could not release canary")

    with pytest.raises(CleanupError) as ei:
        await tracker.cleanup_all({"served_canary": failing_remover})
    assert "CLEANUP FAILED" in str(ei.value)
    # the artifact stays tracked so the operator knows it persists.
    assert len(tracker.live) == 1


async def test_cleanup_missing_remover_is_loud():
    tracker = ArtifactTracker()
    tracker.placed("planted_file", "/tmp/canary", "tok")
    with pytest.raises(CleanupError):
        await tracker.cleanup_all({})  # no remover for that kind
