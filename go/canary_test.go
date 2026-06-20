package patterns

import (
	"strings"
	"testing"
)

func TestCanaryTokensUniqueAndTagged(t *testing.T) {
	cs := NewCanaries()
	a, b := cs.New(), cs.New()
	if a.ID == b.ID {
		t.Fatal("canary ids must be unique")
	}
	if len(a.ID) != 16 {
		t.Fatalf("canary id should be 16 hex chars (64 bits), got %d", len(a.ID))
	}
	if !strings.HasPrefix(a.Value, "nmc-canary-") {
		t.Fatalf("canary value must be tagged (§8), got %q", a.Value)
	}
}

func TestCanaryOOBPath(t *testing.T) {
	c := Canary{ID: "abc123", Value: "nmc-canary-abc123"}
	if got := c.OOBPath("http://127.0.0.1:5000"); got != "http://127.0.0.1:5000/abc123" {
		t.Fatalf("OOBPath = %q", got)
	}
	if got := c.OOBPath("http://127.0.0.1:5000/"); got != "http://127.0.0.1:5000/abc123" {
		t.Fatalf("OOBPath trailing slash = %q", got)
	}
}
