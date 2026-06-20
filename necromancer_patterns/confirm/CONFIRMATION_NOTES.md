# Confirmation gate — build notes & adaptations (Packet 05)

This file records where the implementation diverged from the packet's stated
assumptions, and why. (Packet 05 §14 asks for a `problems.json` entry for "any
class for which a safe confirmer isn't feasible yet"; this repo — the shared
`necromancer-patterns` library — has no `problems.json`, which lives in
`~/dev/necromancer/state/`, so the adaptations are documented here in the
delivered code instead.)

## What the packet assumed vs. the actual repo

The packet (§5, Appendix E/H) imports:

- `from necromancer_findings import Finding, Confirmation` (Packet 03 schema)
- `from necromancer_mcp import Server` → `Server.must_active(...)` (Packet 01)

**Neither exists in Python in the repo as built.** There is *no*
`necromancer_findings` package anywhere in `~/dev/necromancer`, and
`necromancer-mcp` has only a **Go** backend (`necromancer-mcp/go/nmc`); its
`py/` directory is empty. Depending on either would make the entire confirmation
framework un-importable and untestable.

### Adaptation 1 — self-contained Finding/Confirmation model (`findings.py`)

A minimal, pydantic `Finding` + `Confirmation` model is defined locally, shaped
to match the canonical schema:

- the **field names** are the canonical ones the packet specifies for the
  reserved `confirmation` sub-object (`method`, `evidence`, `reproduction`,
  `blast_radius`, `asr`, `ci95`, `confirmed_at`) and the finding (`target`,
  `surface`, `state`, `rule`, `severity`, `raw`, …);
- it matches the **Go `nmc.Finding`** struct already in the repo
  (`schema = "nmc.finding/v0"`, the same state vocabulary);
- `model_config = {"extra": "allow"}` so any canonical field this interim model
  doesn't name yet (e.g. `enrichment` from Packet 04) survives a load→dump
  round-trip untouched.

**Seam:** when `necromancer_findings` lands, `findings.py` becomes a thin
re-export (`from necromancer_findings import Finding, Confirmation`) and nothing
else in the framework changes — every other module imports the model only from
here.

### Adaptation 2 — local `must_active` (`gate_safety.py`)

The Python active-gate chokepoint (D4/D6) is implemented locally with semantics
*identical* to the Go `nmc.MustActive` (same refusal, same error meaning). When
the Python `necromancer_mcp` package is built, its `must_active` can call this
(or this can re-export it). The Go side of this packet already builds directly
against `necromancer-mcp/go/nmc.MustActive`.

## Repo/worktree adaptation

The packet's run-instructions name `~/dev/necromancer` as the repo, but that
monorepo root has **no git remote** and is not the unit of work. The actual
target — `necromancer-patterns` — is its own repo
(`github.com/bugsyhewitt/necromancer-patterns`) with a real `origin/main`, living
at `~/dev/necromancer/projects/necromancer-patterns`. The worktree/branch/PR were
made there, which is also exactly where the packet says the framework "lands"
(`Lib decision`, §14).

## Go layout adaptation

`necromancer-patterns` was a **Python-only** repo. The Go backend the packet
describes (`necromancer-patterns/go/`) is added here as a new, self-contained Go
module (`github.com/bugsyhewitt/necromancer-patterns/go`). Following the suite's
documented Go distribution convention (see `necromancer-mcp/go/go.mod`: tools
vendor `nmc` rather than cross-repo `replace`), the minimal MCP surface the gate
needs (`MustActive`, `Finding`, `Confirmation`, the `State*` constants) is
vendored as `go/internal/nmc`, kept compatible with the canonical
`necromancer-mcp/go/nmc`. The vendored copy *adds* the `Confirmation` struct and
the `Finding.Confirmation` field (the canonical Go `Finding` does not carry them
yet — Packet 03 adds them); additive only.

## Per-class confirmers: framework here, weaponization in the tools

Per the packet's Scope-OUT ("per-tool exploit logic lives in that tool"), the
per-class confirmers (`strategies.py`, Go `strategies.go`) ship the confirmation
*contract* + the §8 guardrails (bounded evidence, redaction, reversible cleanup,
fail-closed scope) and take the tool-specific network I/O as **injected async
actions**. The action signatures *are* the per-class contract each tool fulfils
(graverobber/P07, seance, exhumed, the P10 replacements). This keeps the shared
library free of target-touching network code while still being fully unit-tested
headlessly with fake actions — no real target is contacted by any test.

## v0.1 criteria clause (Packet 05 §12) — for Bugsy, NOT applied here

The packet asks that the §12 v0.1 definition-of-done clause be written up for the
operator in `objectives.json`, explicitly **not** applied autonomously (that file
is the Orchestrator's, read-only for workers — see `~/dev/necromancer/CLAUDE.md`).
It is therefore surfaced here verbatim for the operator to place, and is **not**
written to `objectives.json` by this work:

> *"Implements a benign, non-destructive, reversible confirmer for its
> finding-class that sets `state=confirmed` with mandatory
> `confirmation.evidence` and a `blast_radius`, sets `not_vulnerable` on
> disproof, cleans up any artifact, and is gated (active, allow-listed); proven
> against a lab target in the see-it-work loop."*
