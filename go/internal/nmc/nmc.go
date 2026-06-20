// Package nmc is a vendored, minimal subset of the canonical
// github.com/bugsyhewitt/necromancer-mcp/go/nmc, carrying exactly the surface the
// confirmation gate needs: the active-path chokepoint (MustActive), the finding
// state vocabulary, and the Finding/Confirmation structs.
//
// It is kept compatible with the canonical source (same field names, same state
// constants, same MustActive semantics) so a tool that already vendors the full
// nmc can use either. The canonical Finding does not yet carry a Confirmation
// field (Packet 03 adds it); this vendored copy adds the Confirmation sub-object
// and the Finding.Confirmation pointer the gate writes, additively — the
// forward-compatibility seam, matching the Python side's findings.py.
package nmc

import "errors"

// Finding states (canonical nmc.go §4.1). A finding's State is one of these.
const (
	StateDetected      = "detected"       // a heuristic fired (safe verbs)
	StateConfirmed     = "confirmed"      // actively proven real, with evidence
	StateNotVulnerable = "not_vulnerable" // confirmation ran and disproved it
	StateError         = "error"          // the target interaction failed
)

// SchemaID is the interim finding-schema marker, matching the canonical source.
const SchemaID = "nmc.finding/v0"

// ErrActiveNotAuthorized is returned by MustActive when an active/exploitation
// path is reached without explicit per-call consent. Byte-compatible message and
// semantics with the canonical nmc.ErrActiveNotAuthorized (D6).
var ErrActiveNotAuthorized = errors.New("active/exploitation path requires explicit confirm=true (D6)")

// MustActive enforces D6/D4: it returns ErrActiveNotAuthorized when active is
// false, and nil when active is true. Confirmation calls it first on every
// target-touching path.
func MustActive(active bool) error {
	if !active {
		return ErrActiveNotAuthorized
	}
	return nil
}

// Confirmation is the reserved confirmation sub-object of the canonical finding
// schema (Packet 03 §4) that Packet 05 fills. Evidence is MANDATORY for a
// confirmed finding (D2); the gate refuses to set State=confirmed without it.
type Confirmation struct {
	Method       string   `json:"method,omitempty"`
	Evidence     string   `json:"evidence,omitempty"`
	Reproduction string   `json:"reproduction,omitempty"`
	BlastRadius  string   `json:"blast_radius,omitempty"`
	ASR          *float64 `json:"asr,omitempty"`
	CI95         []float64 `json:"ci95,omitempty"`
	ConfirmedAt  string   `json:"confirmed_at,omitempty"`
}

// Finding is the minimal finding record the gate reads/writes. It mirrors the
// canonical nmc.Finding fields the gate touches (Target, Surface, State, Rule,
// Severity, Raw) and adds the Confirmation pointer Packet 05 writes. Additive
// only — never remove or repurpose a field.
type Finding struct {
	Schema       string         `json:"schema"`
	Tool         string         `json:"tool,omitempty"`
	ToolVersion  string         `json:"tool_version,omitempty"`
	Verb         string         `json:"verb,omitempty"`
	Active       bool           `json:"active"`
	Target       string         `json:"target"`
	Surface      string         `json:"surface,omitempty"`
	State        string         `json:"state"`
	Severity     *string        `json:"severity,omitempty"`
	Title        string         `json:"title,omitempty"`
	Evidence     string         `json:"evidence,omitempty"`
	Rule         string         `json:"rule,omitempty"`
	Refs         []string       `json:"refs,omitempty"`
	Raw          map[string]any `json:"raw,omitempty"`
	Confirmation *Confirmation  `json:"confirmation,omitempty"`
	TS           string         `json:"ts,omitempty"`
}
