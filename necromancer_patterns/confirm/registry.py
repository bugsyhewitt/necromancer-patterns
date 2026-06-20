"""Confirmer auto-discovery via entry points (Packet 05 Appendix H).

Each tool declares its confirmer under the ``necromancer.confirmers`` entry-point
group in its own ``pyproject.toml``::

    [project.entry-points."necromancer.confirmers"]
    secret = "seance.confirm:SecretConfirmer"

``nmc-confirm`` (Appendix E) then discovers every installed tool's confirmer
without any code change — adding a new tool's confirmer needs no edit here. An
entry point may resolve to a class (instantiated with no args) or to an already-
constructed confirmer object; both are supported.

A confirmer whose constructor needs arguments (e.g. a ``Canaries`` instance for
OOB classes) should expose a **zero-arg factory** as its entry point — the
factory wires its own dependencies (a shared local collector, etc.). This keeps
discovery uniform.
"""

from __future__ import annotations

from importlib.metadata import entry_points
from typing import Any

GROUP = "necromancer.confirmers"


def discover_confirmers(group: str = GROUP) -> list[Any]:
    """Return one confirmer instance per registered entry point.

    Resolution rules per entry point target:

    * a class       → instantiated with no arguments (``cls()``)
    * a callable    → called with no arguments (treated as a factory)
    * anything else → used as-is (an already-constructed confirmer)

    A confirmer that fails to load/construct is skipped with its error attached
    to the returned list's companion ``errors`` is *not* raised — discovery must
    be robust so one broken tool can't break the whole pipeline. (Errors are
    surfaced by the caller via logging if desired; here we simply skip.)
    """
    out: list[Any] = []
    for ep in entry_points(group=group):
        try:
            obj = ep.load()
        except Exception:  # noqa: BLE001 - a broken tool shouldn't break discovery
            continue
        try:
            if isinstance(obj, type):
                out.append(obj())
            elif callable(obj):
                out.append(obj())
            else:
                out.append(obj)
        except Exception:  # noqa: BLE001
            continue
    return out


__all__ = ["GROUP", "discover_confirmers"]
