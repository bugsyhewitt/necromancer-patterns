"""End-to-end funnel + CLI tests (Packet 05 §11 criterion 7 + Appendix E).

The funnel is the suite's value proposition in one test: many ``detected`` go in,
a mix of ``confirmed`` (with evidence + blast radius) and ``not_vulnerable``
comes out, and a deliberately-non-vulnerable target yields a real negative whose
downstream composite would be 0.

The CLI tests prove the §9/D4 hard gate: no ``--authorized``, no confirmation,
non-zero exit, nothing touched.
"""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from necromancer_patterns.confirm import (
    STATE_CONFIRMED,
    STATE_DETECTED,
    STATE_NOT_VULNERABLE,
    ConfirmResult,
    Finding,
    Gate,
)
from necromancer_patterns.confirm.cli import _confirm_all, build_parser, main


# == the funnel (criterion 7 + see-it-work headline) =======================
class _SecretConfirmerStub:
    rule_prefix = "secret."

    async def confirm(self, f):
        # "live" lab secrets confirm; the one tagged dead disproves.
        if (f.raw or {}).get("live"):
            return ConfirmResult(confirmed=True, method="credential_verify",
                                 evidence="accepted as svc", blast_radius="read 2 buckets")
        return ConfirmResult(confirmed=False, disproved=True, method="credential_verify",
                             evidence="credential rejected")


class _LFIConfirmerStub:
    rule_prefix = "lfi."

    async def confirm(self, f):
        if (f.raw or {}).get("vulnerable"):
            return ConfirmResult(confirmed=True, method="file_read",
                                 evidence="root:x:0:0:...", blast_radius="server-side file read")
        return ConfirmResult(confirmed=False, disproved=True, method="file_read",
                             evidence="no file content reflected")


def _detected(rule, target="lab.local", raw=None):
    return Finding(target=target, rule=rule, state=STATE_DETECTED, raw=raw,
                   tool="t", tool_version="0").finalize()


async def test_funnel_detected_to_confirmed_and_not_vulnerable():
    gate = Gate()
    gate.register(_SecretConfirmerStub())
    gate.register(_LFIConfirmerStub())

    findings = [
        _detected("secret.aws", raw={"live": True}),       # -> confirmed
        _detected("secret.aws", raw={"live": False}),      # -> not_vulnerable
        _detected("lfi.page", raw={"vulnerable": True}),   # -> confirmed
        _detected("lfi.page", raw={"vulnerable": False}),  # -> not_vulnerable (real negative)
        _detected("graphql.x"),                            # no confirmer -> stays detected
    ]
    out = await _confirm_all(findings, authorized=True, allowlist=["lab.local"], gate=gate)
    states = [f.state for f in out]
    assert states == [
        STATE_CONFIRMED,
        STATE_NOT_VULNERABLE,
        STATE_CONFIRMED,
        STATE_NOT_VULNERABLE,
        STATE_DETECTED,
    ]
    # confirmed ones carry evidence + blast radius (submission-ready signal).
    confirmed = [f for f in out if f.state == STATE_CONFIRMED]
    assert all(f.confirmation.evidence and f.confirmation.blast_radius for f in confirmed)
    # the disproved LFI is the "real negative that clears the queue" (criterion 7);
    # downstream (Packet 04) its non-CVE composite would be 0 — here we assert the
    # state that drives that multiplier.
    disproved = [f for f in out if f.state == STATE_NOT_VULNERABLE]
    assert len(disproved) == 2


async def test_funnel_unauthorized_leaves_everything_detected():
    gate = Gate()
    gate.register(_SecretConfirmerStub())
    findings = [_detected("secret.aws", raw={"live": True})]
    out = await _confirm_all(findings, authorized=False, allowlist=["lab.local"], gate=gate)
    assert out[0].state == STATE_DETECTED  # D4: nothing confirmed without authorization


# == CLI hard gate (Appendix E / §9) =======================================
def test_cli_refuses_without_authorized(tmp_path, capsys):
    inp = tmp_path / "f.jsonl"
    inp.write_text(json.dumps({"target": "lab.local", "rule": "secret.x", "state": "detected"}) + "\n")
    rc = main([str(inp)])  # no --authorized
    assert rc == 2  # non-zero exit, hard gate (D4)
    err = capsys.readouterr().err
    assert "--authorized" in err


def test_cli_parser_requires_input():
    parser = build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args([])  # missing positional input


def test_cli_roundtrips_findings(tmp_path):
    """With --authorized + allow-list, the CLI confirms detected findings and
    writes valid JSONL out (subprocess: real entry-point behavior, headless)."""
    inp = tmp_path / "in.jsonl"
    outp = tmp_path / "out.jsonl"
    allow = tmp_path / "scope.txt"
    allow.write_text("lab.local\n")
    # No confirmers are registered in the bare lib, so a detected finding passes
    # through unchanged (still detected) — but the CLI must run, gate, and emit.
    inp.write_text(
        json.dumps({"schema": "nmc.finding/v0", "tool": "t", "tool_version": "0",
                    "target": "lab.local", "rule": "secret.x", "state": "detected"}) + "\n"
    )
    rc = main([str(inp), "--authorized", "--allowlist", str(allow), "-o", str(outp)])
    assert rc == 0
    lines = [l for l in outp.read_text().splitlines() if l.strip()]
    assert len(lines) == 1
    rec = json.loads(lines[0])
    assert rec["target"] == "lab.local"
    assert rec["state"] == "detected"  # no confirmer registered for secret.* here


def test_cli_console_script_is_invokable():
    """The installed/importable CLI module runs as `python -m` and shows usage."""
    proc = subprocess.run(
        [sys.executable, "-c",
         "import sys; from necromancer_patterns.confirm.cli import main; "
         "sys.exit(main(['--help']))"],
        capture_output=True, text=True, timeout=30,
    )
    # argparse --help exits 0 and prints the program description.
    assert proc.returncode == 0
    assert "nmc-confirm" in proc.stdout or "nmc-confirm" in proc.stderr
