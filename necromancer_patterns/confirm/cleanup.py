"""Artifact cleanup tracking — a failed cleanup is *loud* (Packet 05 §8 / A4).

A confirmation that writes a reversible artifact (a served takeover canary, a
planted LFI canary file) must remove it at the end — and if removal fails, the
operator must know, because a persisted artifact on a target is a real-world
incident, not a warning. :class:`ArtifactTracker` records every artifact placed
and raises if any cleanup fails, so a confirm that leaves litter fails the run
loudly rather than silently.

This mirrors ouija's plant/retract discipline (Packet 02 §15/A3): track what you
placed, remove it, and shout if you couldn't.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Awaitable, Callable

#: A remover takes ``(where, token)`` and removes the artifact. It may be sync
#: or async; :meth:`ArtifactTracker.cleanup_all` awaits awaitables.
Remover = Callable[[str, str], "Awaitable[None] | None"]


@dataclass(frozen=True)
class Artifact:
    """A single placed artifact awaiting cleanup."""

    kind: str   # selects the remover, e.g. "served_canary", "planted_file"
    where: str  # location it was placed (host / path / url)
    token: str  # the unique canary token identifying it (so it's removable)


class CleanupError(RuntimeError):
    """Raised by :meth:`ArtifactTracker.cleanup_all` when any removal failed.

    The message enumerates every artifact that could not be removed so the
    operator can intervene — a persisted canary on a target is an incident.
    """


@dataclass
class ArtifactTracker:
    """Tracks placed artifacts so a failed cleanup is loud (§8/A4)."""

    live: list[Artifact] = field(default_factory=list)

    def placed(self, kind: str, where: str, token: str) -> None:
        """Record that an artifact was placed and now requires cleanup."""
        self.live.append(Artifact(kind=kind, where=where, token=token))

    async def cleanup_all(self, removers: dict[str, Remover]) -> None:
        """Remove every tracked artifact; raise loudly if any removal fails.

        ``removers`` maps an artifact ``kind`` to its removal function. Every
        artifact is attempted (one failure does not abort the rest), then if
        there were any failures a single :class:`CleanupError` enumerating them
        is raised. On full success the tracked list is cleared.
        """
        failures: list[tuple[str, str, str, str]] = []
        for art in self.live:
            remover = removers.get(art.kind)
            if remover is None:
                failures.append((art.kind, art.where, art.token, "no remover registered"))
                continue
            try:
                result = remover(art.where, art.token)
                if hasattr(result, "__await__"):
                    await result  # type: ignore[func-returns-value]
            except Exception as exc:  # noqa: BLE001 - we re-raise an aggregate below
                failures.append((art.kind, art.where, art.token, str(exc)))
        if failures:
            raise CleanupError(
                f"CLEANUP FAILED for {len(failures)} artifact(s): {failures}"
            )
        self.live.clear()


__all__ = ["Artifact", "ArtifactTracker", "CleanupError", "Remover"]
