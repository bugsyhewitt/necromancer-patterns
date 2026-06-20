"""Shared canary-token registry (Packet 05 §7, promoted from ouija).

A *canary* is a unique, high-entropy token the suite plants so it can prove a
consequence by observing the token surface — reflected in a response (takeover,
SSTI), read back out of a file (LFI), or arriving at the OOB collector (SSRF,
agentic). ouija pioneered this for the EchoLeak exfiltration class (Packet 02
§11); Packet 05 promotes it to ``necromancer-patterns`` so every confirmer uses
one proven, **local-by-default** mechanism (D7).

A token is 64 bits of CSPRNG output (``secrets.token_hex(8)``) — matching
ouija's choice — so a token has effectively zero chance of appearing organically
and a hit is near-zero-false-positive evidence.

:class:`Canaries` is the registry; it owns (optionally) a local
:class:`~.oob.Collector` so OOB-class confirmers (SSRF, agentic) can read
``canaries.oob_url`` and ``canaries.fired(canary)`` without each building their
own collector.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field

from .oob import Collector


@dataclass(frozen=True)
class Canary:
    """A single planted canary.

    Attributes:
        id:    the high-entropy hex token unique to this canary (16 hex chars).
        value: a human-recognizable tagged form (``nmc-canary-<id>``) suitable
               for planting in a file or serving as page content — the ``nmc-``
               tag makes the artifact identifiable as the suite's (§8
               canary-tagged) and therefore removable.
    """

    id: str
    value: str

    def oob_path(self, base_url: str) -> str:
        """Return ``f"{base_url}/{id}"`` — the URL to plant for an OOB callback."""
        return f"{base_url.rstrip('/')}/{self.id}"


class Canaries:
    """A per-run canary registry (Packet 05 §7).

    Construct with an optional :class:`~.oob.Collector` for OOB-class confirmers;
    without one, :meth:`new` still issues tokens for in-band classes (takeover,
    LFI, SSTI) that observe the token in the response/file rather than out of
    band.
    """

    #: The tag prefix every served/planted canary value carries (§8).
    TAG = "nmc-canary-"

    def __init__(self, collector: Collector | None = None) -> None:
        self._collector = collector
        self._issued: dict[str, Canary] = {}

    def new(self) -> Canary:
        """Issue a fresh, unique canary (64-bit token)."""
        token = secrets.token_hex(8)
        canary = Canary(id=token, value=f"{self.TAG}{token}")
        self._issued[token] = canary
        return canary

    @property
    def oob_url(self) -> str:
        """The local OOB collector base URL (local by default, D7).

        Raises if no collector was attached — an OOB-class confirmer must be
        constructed with a collector-backed registry.
        """
        if self._collector is None:
            raise RuntimeError(
                "Canaries has no OOB collector; construct with a Collector for "
                "oob_callback / data_flow confirmers"
            )
        return self._collector.url

    def fired(self, canary: Canary, *, wait: float = 0.0) -> bool:
        """Return True if ``canary`` was observed at the OOB collector.

        ``wait`` bounds how long to poll for the (async) callback to land.
        Raises if the registry has no collector.
        """
        if self._collector is None:
            raise RuntimeError("Canaries has no OOB collector; cannot check fired()")
        return self._collector.saw(canary.id, wait=wait)


__all__ = ["Canary", "Canaries"]
