// Package patterns is the Go backend of necromancer-patterns: the suite-wide
// confirmation/validation gate (Packet 05). It turns a detected finding into
// confirmed (with mandatory evidence) or not_vulnerable, generalizing ouija's
// data-flow oracle into a shared framework + per-class strategies.
//
// Detection is the commodity; confirmation is the moat (§0): a finding is
// confirmed only when the suite demonstrates the consequence WITH EVIDENCE, never
// when a heuristic merely fired. The Gate enforces this in code (D2): it cannot
// produce State=confirmed without Evidence.
//
// This is the Go counterpart of the Python necromancer_patterns.confirm package;
// the contract (Confirmer/Gate/ConfirmResult), the D2 evidence invariant, the D4
// active gate, and the D5 per-class dispatch are identical across both languages.
package patterns

import (
	"context"
	"strings"
	"time"

	"github.com/bugsyhewitt/necromancer-patterns/go/internal/nmc"
)

// Finding states, re-exported from the vendored nmc so callers of this package
// need only one import.
const (
	StateDetected      = nmc.StateDetected
	StateConfirmed     = nmc.StateConfirmed
	StateNotVulnerable = nmc.StateNotVulnerable
	StateError         = nmc.StateError
)

// Finding and Confirmation are the records the gate reads/writes (vendored nmc
// types, re-exported for ergonomics).
type (
	Finding      = nmc.Finding
	Confirmation = nmc.Confirmation
)

// ConfirmResult is the outcome a Confirmer returns to the gate (§5.2).
//
// Express exactly one terminal intent:
//   - Confirmed: the effect was observed; Evidence is MANDATORY (D2) and
//     BlastRadius should be set (D8).
//   - Disproved: a benign test ran and showed not-vulnerable (a real negative).
//   - neither:   the confirmer abstained (leaves the finding detected). For a
//     target-interaction failure, return an error from Confirm instead (→ error).
type ConfirmResult struct {
	Confirmed    bool
	Disproved    bool
	Method       string // canary_claim | credential_verify | file_read | …
	Evidence     string // MANDATORY when Confirmed (D2)
	Reproduction string // minimal, safe repro
	BlastRadius  string // what it grants (D8)
}

// Confirmer is a class-specific confirmer (§5.2). MUST be benign /
// non-destructive / reversible / bounded / canary-tagged (D3, §8).
type Confirmer interface {
	// RulePrefix is the finding.Rule prefix this confirmer handles, e.g.
	// "takeover.".
	RulePrefix() string
	// Confirm runs the class-specific confirmation against f.Target. Return an
	// error to signal the *target interaction* failed (network/scope/timeout) —
	// the gate maps that to State=error (retryable, not a result).
	Confirm(ctx context.Context, f *Finding) (ConfirmResult, error)
}

// ApplyConfirmResult maps a ConfirmResult onto a finding's State + Confirmation.
//
// This is the shared mapping the batch Gate and a tool's MCP confirm_* verb both
// use (Appendix H), so the D2 evidence invariant holds no matter how a confirmer
// is reached. It enforces: Confirmed && Evidence=="" => downgrade to detected.
func ApplyConfirmResult(f *Finding, r ConfirmResult) *Finding {
	now := time.Now().UTC().Format(time.RFC3339)
	// D2: confirmed REQUIRES evidence. Refuse to lie — downgrade to detected.
	if r.Confirmed && r.Evidence == "" {
		f.State = StateDetected
		f.Confirmation = &Confirmation{
			Method:      r.Method,
			Evidence:    "(no evidence supplied; not confirmed)",
			ConfirmedAt: now,
		}
		return f
	}
	switch {
	case r.Confirmed:
		f.State = StateConfirmed
	case r.Disproved:
		f.State = StateNotVulnerable
	default:
		f.State = StateDetected // abstained: honest "we didn't prove it"
	}
	f.Confirmation = &Confirmation{
		Method:       r.Method,
		Evidence:     r.Evidence,
		Reproduction: r.Reproduction,
		BlastRadius:  r.BlastRadius,
		ConfirmedAt:  now,
	}
	return f
}

// Gate dispatches a finding to its confirmer and enforces the invariants (§5.2).
type Gate struct {
	reg []Confirmer
}

// Register adds a class-specific confirmer (D5).
func (g *Gate) Register(c Confirmer) { g.reg = append(g.reg, c) }

// Confirmers returns the registered confirmers (read-only copy).
func (g *Gate) Confirmers() []Confirmer {
	out := make([]Confirmer, len(g.reg))
	copy(out, g.reg)
	return out
}

func (g *Gate) dispatch(f *Finding) Confirmer {
	for _, c := range g.reg {
		if strings.HasPrefix(f.Rule, c.RulePrefix()) {
			return c
		}
	}
	return nil
}

// Run confirms f (active, gated). It returns the (possibly mutated) finding.
//
// Sequence: D4 gate (MustActive + allow-list) → D5 dispatch → run the confirmer
// → D2 apply. A refusal (unauthorized / out-of-scope) or a missing confirmer
// leaves the finding detected. A confirmer error becomes State=error.
func (g *Gate) Run(ctx context.Context, f *Finding, authorized bool, allow Allowlist) *Finding {
	// D4: active-path consent + scope. A refusal leaves the finding as-is.
	if err := nmc.MustActive(authorized); err != nil {
		return f // refused: never confirmed without authorization
	}
	if err := allow.Enforce(f.Target); err != nil {
		return f // refused: out of scope (fail-closed)
	}
	c := g.dispatch(f)
	if c == nil {
		return f // no confirmer for this class → leave detected
	}
	r, err := c.Confirm(ctx, f)
	if err != nil {
		// D1: error is retryable and not a result; keep severity, flag retry.
		f.State = StateError
		f.Confirmation = &Confirmation{
			Method:      c.RulePrefix(),
			Evidence:    "confirm error: " + err.Error(),
			ConfirmedAt: time.Now().UTC().Format(time.RFC3339),
		}
		return f
	}
	return ApplyConfirmResult(f, r)
}
