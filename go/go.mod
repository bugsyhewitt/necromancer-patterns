// Module github.com/bugsyhewitt/necromancer-patterns/go is the Go backend of the
// necromancer-patterns shared library: the confirmation/validation gate (packet
// P20-05) for the suite's Go tools (graverobber, possession, …).
//
// It is the Go counterpart of the Python necromancer_patterns.confirm package:
// the same Confirmer/Gate/ConfirmResult contract and the same D2 evidence
// invariant, expressed in Go and built against the suite's MCP active-gate.
//
// Distribution note (mirrors necromancer-mcp/go): the suite's Go tools live in
// independent repos that must build standalone in CI. Rather than depend on
// necromancer-mcp/go across repos via a fragile local `replace`, the minimal MCP
// surface the gate needs (MustActive, Finding, Confirmation, the State*
// constants) is vendored here as internal/nmc, kept compatible with the
// canonical necromancer-mcp/go/nmc source. The confirmation framework itself is
// pure stdlib, so this module has no external dependencies.
module github.com/bugsyhewitt/necromancer-patterns/go

go 1.26
