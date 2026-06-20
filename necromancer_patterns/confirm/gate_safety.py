"""The active-path consent chokepoint (Packet 01 D6 == Packet 05 D4).

Confirmation *acts on live targets*, so every confirm path must be opt-in per
invocation: the caller asserts authorization explicitly, or the path refuses.
This is the Python mirror of the Go ``necromancer-mcp/go/nmc.MustActive`` — the
single line that guarantees an agent (or a stray batch run) cannot trigger an
active confirmation it half-understands without an explicit opt-in.

The packet's §5 imports ``from necromancer_mcp import Server`` and calls
``Server.must_active(...)``. The Python ``necromancer_mcp`` package is not built
yet (only the Go backend exists), so the chokepoint lives here, with the exact
same semantics, behind a documented seam: when the Python MCP package lands, its
``must_active`` can simply call this (or this can re-export it).

[Worker decision: local must_active] Depending on an unbuilt ``necromancer_mcp``
Python package would make the gate un-importable. A local, identically-behaving
``must_active`` is the reversible adaptation; recorded in CONFIRMATION_NOTES.md.
"""

from __future__ import annotations


class ActiveNotAuthorizedError(RuntimeError):
    """Raised by :func:`must_active` when an active path lacks explicit consent.

    The Go counterpart is ``nmc.ErrActiveNotAuthorized``. Per the suite's error
    taxonomy this is a *protocol* error (the caller must re-issue with consent),
    not a finding ``state=error`` — :class:`~.confirm.Gate` translates it into a
    refusal (the finding is left ``detected``) for the batch path, while the
    CLI surfaces it as a hard non-zero exit before any finding is touched.
    """


def must_active(authorized: bool) -> None:
    """Enforce D4/D6: raise unless ``authorized`` is true.

    Call it as the first statement of every target-touching confirm path::

        must_active(authorized)   # raises ActiveNotAuthorizedError if not

    This single line is the suite's guarantee that confirmation never runs
    speculatively (the failure mode Packet 01 D6 exists for).
    """
    if not authorized:
        raise ActiveNotAuthorizedError(
            "active/exploitation path requires explicit authorized=True (D4/D6)"
        )


__all__ = ["ActiveNotAuthorizedError", "must_active"]
