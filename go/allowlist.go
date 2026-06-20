package patterns

import (
	"fmt"
	"path"
	"strings"
)

// Allowlist is a fail-closed set of in-scope target glob patterns (§D4 / A5 /
// Appendix F). Confirmation is active, so a target not explicitly in scope is
// refused. An empty Allowlist puts NOTHING in scope — you cannot accidentally
// confirm-against-the-world by forgetting to populate it.
type Allowlist struct {
	patterns []string
}

// NewAllowlist builds an Allowlist from glob patterns. Each pattern may match
// either the extracted host or the full target (so host globs like
// "*.example.com" and url-ish globs both work). A nil/empty slice fails closed.
func NewAllowlist(patterns ...string) Allowlist {
	cleaned := make([]string, 0, len(patterns))
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" || strings.HasPrefix(p, "#") {
			continue
		}
		cleaned = append(cleaned, strings.ToLower(p))
	}
	return Allowlist{patterns: cleaned}
}

func hostOf(target string) string {
	noScheme := target
	if i := strings.Index(noScheme, "://"); i >= 0 {
		noScheme = noScheme[i+3:]
	}
	if i := strings.IndexByte(noScheme, '/'); i >= 0 {
		noScheme = noScheme[:i]
	}
	return strings.ToLower(noScheme)
}

// InScope reports whether target matches at least one allow-list pattern. An
// empty allow-list always returns false (fail-closed).
func (a Allowlist) InScope(target string) bool {
	if len(a.patterns) == 0 {
		return false
	}
	host := hostOf(target)
	tgt := strings.ToLower(target)
	for _, p := range a.patterns {
		if ok, _ := path.Match(p, host); ok {
			return true
		}
		if ok, _ := path.Match(p, tgt); ok {
			return true
		}
	}
	return false
}

// Enforce returns a non-nil error unless target is in scope (fail-closed, D4/A5).
func (a Allowlist) Enforce(target string) error {
	if !a.InScope(target) {
		return fmt.Errorf("target %q not in scope (allow-list)", target)
	}
	return nil
}
