package patterns

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func detected(rule, target string) *Finding {
	if target == "" {
		target = "lab.local"
	}
	return &Finding{Schema: "nmc.finding/v0", Target: target, Rule: rule, State: StateDetected}
}

var allow = NewAllowlist("lab.local", "*.lab.local", "assets.example.com")

// --- D2: the integrity invariant ------------------------------------------

// liar claims confirmed with no evidence; the gate must downgrade it.
type liar struct{}

func (liar) RulePrefix() string { return "takeover." }
func (liar) Confirm(_ context.Context, _ *Finding) (ConfirmResult, error) {
	return ConfirmResult{Confirmed: true, Method: "canary_claim", Evidence: ""}, nil
}

func TestD2NoEvidenceCannotBeConfirmed(t *testing.T) {
	g := &Gate{}
	g.Register(liar{})
	f := g.Run(context.Background(), detected("takeover.x", ""), true, allow)
	if f.State != StateDetected {
		t.Fatalf("D2 breached: state = %q, want %q (a confirm with no evidence must downgrade)", f.State, StateDetected)
	}
	if f.Confirmation == nil || !strings.Contains(f.Confirmation.Evidence, "not confirmed") {
		t.Fatalf("downgrade should be explicit, got %+v", f.Confirmation)
	}
}

type honest struct{}

func (honest) RulePrefix() string { return "secret." }
func (honest) Confirm(_ context.Context, _ *Finding) (ConfirmResult, error) {
	return ConfirmResult{Confirmed: true, Method: "credential_verify",
		Evidence: "accepted as svc", BlastRadius: "read 2 buckets"}, nil
}

func TestHonestConfirmSetsStateAndBlastRadius(t *testing.T) {
	g := &Gate{}
	g.Register(honest{})
	f := g.Run(context.Background(), detected("secret.x", ""), true, allow)
	if f.State != StateConfirmed {
		t.Fatalf("state = %q, want confirmed", f.State)
	}
	if f.Confirmation.Evidence == "" || f.Confirmation.BlastRadius == "" {
		t.Fatalf("confirmed finding must carry evidence + blast radius, got %+v", f.Confirmation)
	}
	if f.Confirmation.ConfirmedAt == "" {
		t.Fatalf("confirmation should be timestamped")
	}
}

// --- D4: the active gate ---------------------------------------------------

func TestConfirmRequiresAuthorized(t *testing.T) {
	g := &Gate{}
	g.Register(honest{})
	f := g.Run(context.Background(), detected("secret.x", ""), false, allow) // not authorized
	if f.State != StateDetected {
		t.Fatalf("D4 breached: unauthorized run produced state %q", f.State)
	}
	if f.Confirmation != nil {
		t.Fatalf("nothing should have run; confirmation = %+v", f.Confirmation)
	}
}

func TestAllowlistFailClosed(t *testing.T) {
	g := &Gate{}
	g.Register(honest{})
	empty := NewAllowlist() // nothing in scope
	f := g.Run(context.Background(), detected("secret.x", ""), true, empty)
	if f.State != StateDetected {
		t.Fatalf("fail-closed breached: empty allow-list produced state %q", f.State)
	}
}

func TestOutOfScopeRefused(t *testing.T) {
	g := &Gate{}
	g.Register(honest{})
	f := g.Run(context.Background(), detected("secret.x", "prod.example.com"), true, allow)
	if f.State != StateDetected {
		t.Fatalf("out-of-scope target was not refused: state %q", f.State)
	}
}

// --- D1: the full state machine -------------------------------------------

type disprover struct{}

func (disprover) RulePrefix() string { return "lfi." }
func (disprover) Confirm(_ context.Context, _ *Finding) (ConfirmResult, error) {
	return ConfirmResult{Disproved: true, Method: "file_read", Evidence: "no file content reflected"}, nil
}

func TestDisproofSetsNotVulnerable(t *testing.T) {
	g := &Gate{}
	g.Register(disprover{})
	f := g.Run(context.Background(), detected("lfi.page", ""), true, allow)
	if f.State != StateNotVulnerable {
		t.Fatalf("state = %q, want not_vulnerable", f.State)
	}
}

type exploder struct{}

func (exploder) RulePrefix() string { return "ssrf." }
func (exploder) Confirm(_ context.Context, _ *Finding) (ConfirmResult, error) {
	return ConfirmResult{}, errors.New("DNS resolution timeout")
}

func TestConfirmerErrorBecomesError(t *testing.T) {
	g := &Gate{}
	g.Register(exploder{})
	f := g.Run(context.Background(), detected("ssrf.x", ""), true, allow)
	if f.State != StateError {
		t.Fatalf("state = %q, want error", f.State)
	}
	if !strings.Contains(f.Confirmation.Evidence, "confirm error") {
		t.Fatalf("error evidence missing: %q", f.Confirmation.Evidence)
	}
}

func TestNoConfirmerLeftDetected(t *testing.T) {
	g := &Gate{}
	g.Register(honest{}) // only secret.*
	f := g.Run(context.Background(), detected("graphql.introspection", ""), true, allow)
	if f.State != StateDetected || f.Confirmation != nil {
		t.Fatalf("unhandled class should be left detected untouched, got state %q conf %+v", f.State, f.Confirmation)
	}
}

func TestDispatchIsPrefixMatch(t *testing.T) {
	g := &Gate{}
	g.Register(honest{}) // prefix "secret."
	f := g.Run(context.Background(), detected("secret.aws-akia", ""), true, allow)
	if f.State != StateConfirmed {
		t.Fatalf("prefix dispatch failed: state %q", f.State)
	}
}
