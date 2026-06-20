package patterns

import (
	"context"
	"strings"
	"testing"
)

// --- takeover.* (Appendix D) — confirm + reversible cleanup ---------------

func TestTakeoverConfirmsAndCleansUp(t *testing.T) {
	var released []string
	c := &TakeoverConfirmer{
		Canaries: NewCanaries(),
		ClaimAndServe: func(_ context.Context, target, _ string, canary Canary) (bool, string, error) {
			return true, "https://" + target + "/.well-known/nmc", nil
		},
		Release: func(_ context.Context, _, _ string, canary Canary) error {
			released = append(released, canary.ID)
			return nil
		},
	}
	r, err := c.Confirm(context.Background(), detected("takeover.github-pages", "assets.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Confirmed {
		t.Fatalf("expected confirmed, got %+v", r)
	}
	if !strings.Contains(r.Evidence, "served canary") {
		t.Fatalf("evidence missing canary: %q", r.Evidence)
	}
	if !strings.Contains(r.BlastRadius, "content control") {
		t.Fatalf("blast radius missing: %q", r.BlastRadius)
	}
	// the deferred Release ran (cleanup verified, §8 reversible).
	if len(released) != 1 {
		t.Fatalf("expected 1 released canary, got %d", len(released))
	}
}

func TestTakeoverNonDanglingIsNotVulnerable(t *testing.T) {
	c := &TakeoverConfirmer{
		Canaries: NewCanaries(),
		ClaimAndServe: func(_ context.Context, _, _ string, _ Canary) (bool, string, error) {
			return false, "", nil // not actually dangling
		},
	}
	r, _ := c.Confirm(context.Background(), detected("takeover.x", ""))
	if !r.Disproved || r.Confirmed {
		t.Fatalf("expected disproved, got %+v", r)
	}
}

// --- authbypass.* (Appendix D) --------------------------------------------

func TestAuthBypassConfirms(t *testing.T) {
	c := &AuthBypassConfirmer{
		ProtectedMarker: "SECRET_DASHBOARD",
		FetchWithoutAuth: func(_ context.Context, _, _ string) (int, string, error) {
			return 200, "<html>SECRET_DASHBOARD admin panel</html>", nil
		},
	}
	r, _ := c.Confirm(context.Background(), detected("authbypass.admin", ""))
	if !r.Confirmed {
		t.Fatalf("expected confirmed, got %+v", r)
	}
	if !strings.Contains(r.BlastRadius, "unauthenticated access") {
		t.Fatalf("blast radius missing: %q", r.BlastRadius)
	}
}

func TestAuthBypassEnforcedIsNotVulnerable(t *testing.T) {
	c := &AuthBypassConfirmer{
		ProtectedMarker: "SECRET_DASHBOARD",
		FetchWithoutAuth: func(_ context.Context, _, _ string) (int, string, error) {
			return 401, "Unauthorized", nil
		},
	}
	r, _ := c.Confirm(context.Background(), detected("authbypass.admin", ""))
	if !r.Disproved || r.Confirmed {
		t.Fatalf("expected disproved, got %+v", r)
	}
}

// --- secret.* (Appendix C) — verify + redaction ---------------------------

func TestSecretConfirmRedactsLiveSecret(t *testing.T) {
	const secret = "AKIAIOSFODNN7EXAMPLE"
	c := &SecretConfirmer{
		Service: "aws-sts",
		Verify: func(_ context.Context, s string) (bool, string, []string, error) {
			return true, "arn:aws:iam::1234:user/ci-deploy", []string{"s3:GetObject", "iam:ListUsers"}, nil
		},
	}
	f := detected("secret.aws-akia", "github.com")
	f.Raw = map[string]any{"secret": secret}
	r, _ := c.Confirm(context.Background(), f)
	if !r.Confirmed {
		t.Fatalf("expected confirmed, got %+v", r)
	}
	if strings.Contains(r.Evidence, secret) {
		t.Fatalf("LIVE SECRET LEAKED into evidence: %q", r.Evidence)
	}
	if !strings.Contains(r.Evidence, "AKIA…[len=20]") {
		t.Fatalf("expected redacted form, got %q", r.Evidence)
	}
	if !strings.Contains(r.BlastRadius, "s3:GetObject") {
		t.Fatalf("blast radius missing perms: %q", r.BlastRadius)
	}
}

func TestSecretRevokedIsNotVulnerable(t *testing.T) {
	c := &SecretConfirmer{
		Service: "aws-sts",
		Verify: func(_ context.Context, _ string) (bool, string, []string, error) {
			return false, "", nil, nil
		},
	}
	f := detected("secret.aws-akia", "github.com")
	f.Raw = map[string]any{"secret": "AKIAREVOKEDKEYEXAMPLE0"}
	r, _ := c.Confirm(context.Background(), f)
	if !r.Disproved || r.Confirmed {
		t.Fatalf("expected disproved, got %+v", r)
	}
}

func TestRedactSecret(t *testing.T) {
	cases := map[string]string{
		"AKIAIOSFODNN7EXAMPLE": "AKIA…[len=20]",
		"abc":                  "•••[len=3]",
		"":                     "",
	}
	for in, want := range cases {
		if got := RedactSecret(in); got != want {
			t.Errorf("RedactSecret(%q) = %q, want %q", in, got, want)
		}
	}
}

// --- end-to-end through the gate (Appendix H: ApplyConfirmResult parity) ---

func TestGateRunsSecretConfirmerEndToEnd(t *testing.T) {
	g := &Gate{}
	g.Register(&SecretConfirmer{
		Service: "aws-sts",
		Verify: func(_ context.Context, _ string) (bool, string, []string, error) {
			return true, "arn:aws:iam::1:user/svc", []string{"s3:GetObject"}, nil
		},
	})
	f := detected("secret.aws-akia", "assets.example.com")
	f.Raw = map[string]any{"secret": "AKIAIOSFODNN7EXAMPLE"}
	out := g.Run(context.Background(), f, true, allow)
	if out.State != StateConfirmed {
		t.Fatalf("state = %q, want confirmed", out.State)
	}
	if out.Confirmation.Method != "credential_verify" {
		t.Fatalf("method = %q", out.Confirmation.Method)
	}
}
