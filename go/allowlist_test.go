package patterns

import "testing"

func TestAllowlistFailsClosedWhenEmpty(t *testing.T) {
	a := NewAllowlist()
	if a.InScope("anything.com") {
		t.Fatal("empty allow-list must put nothing in scope (fail-closed)")
	}
	if err := a.Enforce("anything.com"); err == nil {
		t.Fatal("Enforce should error on empty allow-list")
	}
}

func TestAllowlistHostAndURLGlobs(t *testing.T) {
	a := NewAllowlist("*.example.com", "assets.example.com", "lab.local")
	in := []string{
		"https://api.example.com/x",
		"assets.example.com",
		"http://lab.local/anything",
		"HTTPS://API.EXAMPLE.COM/Y", // case-insensitive
	}
	for _, tgt := range in {
		if !a.InScope(tgt) {
			t.Errorf("expected %q in scope", tgt)
		}
	}
	out := []string{"https://evil.com/x", "example.org", "notlab.local"}
	for _, tgt := range out {
		if a.InScope(tgt) {
			t.Errorf("expected %q NOT in scope", tgt)
		}
	}
}

func TestAllowlistSkipsCommentsAndBlanks(t *testing.T) {
	a := NewAllowlist("# header", "", "  ", "lab.local")
	if !a.InScope("lab.local") {
		t.Fatal("lab.local should be in scope")
	}
	// only one real pattern survived
	if len(a.patterns) != 1 {
		t.Fatalf("expected 1 pattern after cleaning, got %d", len(a.patterns))
	}
}
