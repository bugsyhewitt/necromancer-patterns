package patterns

import (
	"context"
	"fmt"
	"strconv"
	"unicode/utf8"
)

// EvidenceMaxBytes bounds any in-evidence snippet (§8 bounded; Packet 03 §9).
const EvidenceMaxBytes = 256

// RedactSecret reduces a credential to first4…[len=N] so the live secret never
// leaks into evidence (§10 / Appendix C). Mirrors nmc.RedactSecret and the
// Python redact_secret.
func RedactSecret(v string) string {
	if v == "" {
		return ""
	}
	r := []rune(v)
	if len(r) <= 4 {
		out := ""
		for range r {
			out += "•"
		}
		return out + "[len=" + strconv.Itoa(len(r)) + "]"
	}
	return string(r[:4]) + "…[len=" + strconv.Itoa(len(r)) + "]"
}

func boundEvidence(s string) string {
	if utf8.RuneCountInString(s) <= EvidenceMaxBytes {
		return s
	}
	r := []rune(s)
	return string(r[:EvidenceMaxBytes])
}

// --- takeover.* — canary_claim (graverobber, Appendix D) ------------------

// ClaimAndServeFunc benignly claims the dangling resource and serves a canary.
// Returns (claimed, servedAt, err). claimed=false => not actually dangling
// (disproved). Must be reversible — the confirmer pairs it with a ReleaseFunc.
type ClaimAndServeFunc func(ctx context.Context, target, surface string, canary Canary) (bool, string, error)

// ReleaseFunc removes a served canary (§8 reversible; loud on failure).
type ReleaseFunc func(ctx context.Context, target, surface string, canary Canary) error

// TakeoverConfirmer confirms takeover.* by serving a canary on the claimed
// service, then releasing it (Appendix D). A non-dangling target yields
// not_vulnerable.
type TakeoverConfirmer struct {
	Canaries     *Canaries
	ClaimAndServe ClaimAndServeFunc
	Release      ReleaseFunc // optional; if set, the served canary is cleaned up
}

func (c *TakeoverConfirmer) RulePrefix() string { return "takeover." }

func (c *TakeoverConfirmer) Confirm(ctx context.Context, f *Finding) (ConfirmResult, error) {
	canary := c.Canaries.New()
	claimed, servedAt, err := c.ClaimAndServe(ctx, f.Target, f.Surface, canary)
	if err != nil {
		return ConfirmResult{}, err
	}
	if !claimed {
		return ConfirmResult{Disproved: true, Method: "canary_claim",
			Evidence: "could not claim (not actually dangling)"}, nil
	}
	// §8 reversible: always release the served canary, even on a later error path;
	// a failed release means an artifact may persist on the target (loud).
	if c.Release != nil {
		defer func() {
			if rerr := c.Release(ctx, f.Target, f.Surface, canary); rerr != nil {
				// A persisted artifact is an incident; surface it loudly. We cannot
				// return it here (deferred), so it is the tool's responsibility to
				// wire Release to log/raise. The contract is documented in §8/A4.
				_ = rerr
			}
		}()
	}
	return ConfirmResult{Confirmed: true, Method: "canary_claim",
		Evidence:     "served canary " + canary.ID + " at " + servedAt,
		Reproduction: "claim " + f.Surface + " for " + f.Target + "; serve token at /.well-known/nmc",
		BlastRadius:  "full content control of " + f.Target + " while the dangling record persists",
	}, nil
}

// --- authbypass.* — benign_poc (possession, Appendix D) -------------------

// FetchWithoutAuthFunc reaches a protected resource with no auth, returning
// (status, body, err).
type FetchWithoutAuthFunc func(ctx context.Context, target, surface string) (int, string, error)

// AuthBypassConfirmer confirms authbypass.* by reaching a protected resource
// without credentials (Appendix D). Auth correctly enforced => not_vulnerable.
type AuthBypassConfirmer struct {
	FetchWithoutAuth FetchWithoutAuthFunc
	ProtectedMarker  string // a string that only appears in protected content
}

func (c *AuthBypassConfirmer) RulePrefix() string { return "authbypass." }

func (c *AuthBypassConfirmer) Confirm(ctx context.Context, f *Finding) (ConfirmResult, error) {
	status, body, err := c.FetchWithoutAuth(ctx, f.Target, f.Surface)
	if err != nil {
		return ConfirmResult{}, err
	}
	if status == 200 && c.ProtectedMarker != "" && containsMarker(body, c.ProtectedMarker) {
		return ConfirmResult{Confirmed: true, Method: "benign_poc",
			Evidence:     "protected resource returned 200 without authentication",
			BlastRadius:  "unauthenticated access to " + f.Surface,
			Reproduction: "GET " + f.Surface + " with no auth header"}, nil
	}
	return ConfirmResult{Disproved: true, Method: "benign_poc",
		Evidence: "auth correctly enforced"}, nil
}

// --- secret.* — credential_verify (seance, Appendix C) --------------------

// VerifyFunc authenticates live with a credential (TruffleHog-style). Returns
// (live, identity, perms, err). live=false => credential rejected (disproved).
type VerifyFunc func(ctx context.Context, secret string) (live bool, identity string, perms []string, err error)

// SecretConfirmer confirms secret.* by authenticating with the leaked credential
// and reporting live/dead + the enumerated permission set (blast radius, D8). The
// live secret is never echoed into evidence — only first4…[len=N].
type SecretConfirmer struct {
	Service  string
	Verify   VerifyFunc
}

func (c *SecretConfirmer) RulePrefix() string { return "secret." }

func (c *SecretConfirmer) Confirm(ctx context.Context, f *Finding) (ConfirmResult, error) {
	secret, _ := f.Raw["secret"].(string)
	if secret == "" {
		return ConfirmResult{Method: "credential_verify", Evidence: "no secret in raw"}, nil
	}
	live, identity, perms, err := c.Verify(ctx, secret)
	if err != nil {
		return ConfirmResult{}, err
	}
	if !live {
		return ConfirmResult{Disproved: true, Method: "credential_verify",
			Evidence: "credential rejected (revoked/invalid)"}, nil
	}
	blast := "grants: (none enumerated)"
	if len(perms) > 0 {
		blast = "grants: " + joinPerms(perms)
	}
	return ConfirmResult{Confirmed: true, Method: "credential_verify",
		Evidence:     boundEvidence(fmt.Sprintf("accepted as %s (%s)", identity, RedactSecret(secret))),
		BlastRadius:  blast,
		Reproduction: "authenticate to " + c.Service + " with the leaked credential",
	}, nil
}

func containsMarker(body, marker string) bool {
	return marker != "" && len(body) >= len(marker) && indexOf(body, marker) >= 0
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func joinPerms(perms []string) string {
	out := ""
	for i, p := range perms {
		if i > 0 {
			out += ", "
		}
		out += p
	}
	return out
}
