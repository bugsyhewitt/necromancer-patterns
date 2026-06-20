"""Scope allow-list enforcement — fail-closed (Packet 05 §D4 / A5 / Appendix F).

Confirmation is active, so it must never run against a target that is not
explicitly in scope. The allow-list is **fail-closed**: an empty (or absent)
allow-list puts *nothing* in scope, so confirmation refuses every target. You
cannot accidentally confirm-against-the-world by forgetting the file — the one
time you skip the allow-list is the time you exploit prod (A5).

Matching is host-first with a full-target fallback, both via ``fnmatch`` globs,
so patterns like ``*.example.com`` or ``https://lab.local/*`` both work.
"""

from __future__ import annotations

import fnmatch
from typing import Iterable


def load_allowlist(path: str | None) -> list[str]:
    """Load allow-list glob patterns from ``path``.

    Each non-blank, non-comment (``#``) line is one pattern. A ``None`` path (no
    ``--allowlist`` given) returns ``[]`` — i.e. **nothing in scope** — so the
    gate fails closed (Appendix F).
    """
    if not path:
        return []
    with open(path, encoding="utf-8") as fh:
        return [
            line.strip()
            for line in fh
            if line.strip() and not line.lstrip().startswith("#")
        ]


def _host_of(target: str) -> str:
    """Extract the bare host from a target string.

    ``https://api.example.com/x`` -> ``api.example.com``; ``example.com:8443`` ->
    ``example.com:8443``; a bare host is returned unchanged. Lower-cased so
    matching is case-insensitive on the host.
    """
    # strip scheme, then take everything up to the first path separator.
    no_scheme = target.split("://", 1)[-1]
    host = no_scheme.split("/", 1)[0]
    return host.lower()


def in_scope(target: str, patterns: Iterable[str]) -> bool:
    """Return True iff ``target`` matches at least one allow-list ``pattern``.

    A pattern may match either the extracted host or the full target string,
    so both host globs (``*.example.com``) and url globs
    (``https://lab.local/*``) are supported. An empty ``patterns`` always
    returns ``False`` (fail-closed).
    """
    pats = list(patterns)
    if not pats:
        return False
    host = _host_of(target)
    tgt = target.lower()
    for p in pats:
        pl = p.lower()
        if fnmatch.fnmatch(host, pl) or fnmatch.fnmatch(tgt, pl):
            return True
    return False


class AllowlistError(RuntimeError):
    """Raised when a target is not in scope (fail-closed, D4/A5)."""


def enforce_allowlist(target: str, patterns: Iterable[str]) -> None:
    """Raise :class:`AllowlistError` unless ``target`` is in scope.

    The gate calls this after :func:`~.gate_safety.must_active`; a not-in-scope
    target is refused and the finding is left ``detected`` (never confirmed
    against an out-of-scope host).
    """
    if not in_scope(target, patterns):
        raise AllowlistError(f"target {target!r} not in scope (allow-list)")


__all__ = [
    "load_allowlist",
    "in_scope",
    "enforce_allowlist",
    "AllowlistError",
]
