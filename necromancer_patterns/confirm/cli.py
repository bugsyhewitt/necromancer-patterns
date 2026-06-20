"""The ``nmc-confirm`` CLI (Packet 05 Appendix E + §9).

Confirms ``nmc.finding/v1`` *detected* findings into ``confirmed`` /
``not_vulnerable`` (active, gated). It is the batch front end of the same
confirmation logic the tools' ``confirm_*`` MCP verbs expose (Appendix H: one
engine, two front ends).

Usage::

    nmc-confirm findings.jsonl --authorized [--allowlist scope.txt] [-o out.jsonl]

``--authorized`` is a **hard gate** (D4): without it the CLI exits non-zero
before touching any finding. The allow-list is fail-closed (Appendix F): no
``--allowlist`` (or an empty one) means nothing is in scope, so every confirm is
refused and findings pass through unchanged (``detected``). Only ``detected``
findings are confirmed; ``confirmed`` / ``not_vulnerable`` / ``error`` are
terminal for the run.

Tools register their confirmers via the ``necromancer.confirmers`` entry-point
group, so the gate auto-discovers them (Appendix H) — adding a tool needs no
change here.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from typing import Iterable, Optional, Sequence

from .allowlist import load_allowlist
from .confirm import Gate
from .findings import STATE_DETECTED, Finding
from .registry import discover_confirmers


def _read_findings(path: str) -> list[Finding]:
    """Load findings from a JSONL file (``-`` = stdin)."""
    fh = sys.stdin if path == "-" else open(path, encoding="utf-8")
    try:
        out: list[Finding] = []
        for line in fh:
            line = line.strip()
            if not line:
                continue
            out.append(Finding(**json.loads(line)))
        return out
    finally:
        if fh is not sys.stdin:
            fh.close()


def _write_findings(findings: Iterable[Finding], path: str) -> None:
    """Write findings as JSONL (``-`` = stdout), canonical-schema aliases."""
    fh = sys.stdout if path == "-" else open(path, "w", encoding="utf-8")
    try:
        for f in findings:
            fh.write(f.model_dump_json(by_alias=True, exclude_none=True) + "\n")
    finally:
        if fh is not sys.stdout:
            fh.close()


async def _confirm_all(
    findings: Sequence[Finding],
    *,
    authorized: bool,
    allowlist: Iterable[str],
    gate: Optional[Gate] = None,
) -> list[Finding]:
    """Run the gate over every ``detected`` finding; pass others through."""
    if gate is None:
        gate = Gate()
        for c in discover_confirmers():
            gate.register(c)
    allow = list(allowlist)
    out: list[Finding] = []
    for f in findings:
        if f.state == STATE_DETECTED:
            f = await gate.run(f, authorized=authorized, allowlist=allow)
        out.append(f)
    return out


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        "nmc-confirm",
        description=(
            "Confirm nmc.finding/v1 detected findings into "
            "confirmed/not_vulnerable (active, gated)."
        ),
    )
    ap.add_argument("input", help="findings JSONL file ('-' for stdin)")
    ap.add_argument(
        "--authorized",
        action="store_true",
        help="REQUIRED: assert you are authorized to actively test these targets (D4)",
    )
    ap.add_argument(
        "--allowlist",
        help="file of in-scope targets (host/url globs); fail-closed if omitted (Appendix F)",
    )
    ap.add_argument("-o", "--output", default="-", help="output JSONL ('-' for stdout)")
    return ap


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    if not args.authorized:
        # D4 hard gate: no flag, no confirmation, non-zero exit, nothing touched.
        print(
            "refusing: confirmation is active; pass --authorized to assert scope (D4)",
            file=sys.stderr,
        )
        return 2

    allow = load_allowlist(args.allowlist)
    findings = _read_findings(args.input)
    out = asyncio.run(
        _confirm_all(findings, authorized=args.authorized, allowlist=allow)
    )
    _write_findings(out, args.output)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
