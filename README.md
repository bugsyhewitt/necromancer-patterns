# necromancer-patterns

Shared primitives for the [necromancer suite](https://github.com/bugsyhewitt):
the credential/secret **detection** patterns, and the suite-wide
**confirmation / validation gate**.

1. **Detection patterns** — the **single source of truth** for the
   credential/secret-detection regex rules used across necromancer tools. Tools
   that need to recognise leaked AWS keys, Stripe keys, or generic high-entropy
   secrets depend on this library instead of maintaining their own pattern lists.
   The ruleset was originally developed inside
   [`tombstone`](https://github.com/bugsyhewitt/tombstone) and extracted here so
   the whole suite can converge on one tested implementation.

2. **The confirmation gate** (`necromancer_patterns.confirm`, + a Go backend
   under `go/`) — the framework that turns a `detected` finding into `confirmed`
   (with **mandatory evidence**) or `not_vulnerable`. Detection is a commodity;
   **confirmation is the moat.** See [Confirmation gate](#confirmation-gate-the-moat).

## Install

```bash
pip install "necromancer-patterns @ git+https://github.com/bugsyhewitt/necromancer-patterns"
```

Or, for local suite development:

```bash
pip install -e /path/to/necromancer-patterns
```

## Usage

High-level: hand it text, get matches back.

```python
from necromancer_patterns import match

for m in match('export AWS_KEY=AKIAIOSFODNN7EXAMPLE'):
    print(m.rule_id, m.secret, m.start, m.end)
# aws-access-key-id AKIAIOSFODNN7EXAMPLE 15 35
```

`match(text, pattern_set="full")` returns a list of `Match` objects. Validators
(UUID / git-SHA exclusion, Shannon-entropy floor) are applied automatically, so
look-alikes and low-entropy strings are filtered out.

Low-level: iterate the rules yourself (this is what tombstone's line-by-line
git-history scanner does).

```python
from necromancer_patterns import get_rules

for rule in get_rules("full"):
    for hit in rule.regex.finditer(line):
        secret = hit.group(rule.secret_group)
        if rule.validator and not rule.validator(secret):
            continue
        ...  # report
```

## Pattern sets

| Set | Rules |
|---|---|
| `minimal` | AWS access key |
| `aws` | AWS access key |
| `cloud` | GitHub PAT, GCP service-account key, Azure DevOps PAT, OpenAI, Hugging Face, Anthropic |
| `full` | All of the above: AWS, Stripe, generic high-entropy, plus the six `cloud` rules |

```python
from necromancer_patterns import available_pattern_sets
available_pattern_sets()  # ['minimal', 'aws', 'cloud', 'full']
```

## Rules

Each rule carries a `severity` of `CRITICAL` (tokens granting broad account
access) or `HIGH` (scoped service/API tokens).

| `rule_id` | Severity | Detects |
|---|---|---|
| `aws-access-key-id` | CRITICAL | AWS access keys (`AKIA`/`ASIA`/… + 16 base32 chars) |
| `stripe-secret-key` | CRITICAL | Stripe secret keys (`sk_live_` / `sk_test_` + body) |
| `generic-high-entropy-secret` | HIGH | High-entropy values assigned to credential-like keys, excluding UUIDs and git SHAs, above a Shannon-entropy floor |
| `github-pat` | CRITICAL | GitHub PATs — classic (`ghp_` + 36) and fine-grained (`github_pat_` + 82) |
| `gcp-service-account-key` | CRITICAL | GCP service-account key JSON (`"type": "service_account"` co-located with `"private_key_id"`) |
| `azure-devops-pat` | CRITICAL | Azure DevOps PATs (84-char base64-like string with the `AZDO` marker at positions 76–79) |
| `openai-api-key` | HIGH | OpenAI keys — legacy (`sk-` + 48) and project-scoped (`sk-proj-` + 50+) |
| `huggingface-token` | HIGH | Hugging Face access tokens (`hf_` + 37) |
| `anthropic-api-key` | HIGH | Anthropic (Claude) API keys (`sk-ant-` + 93) |

Provider rules use strict prefixes/anchors and fixed lengths so placeholder
look-alikes do not match. The generic rule only inspects tokens presented as
secrets (assigned to a `secret`/`token`/`api_key`/… key) and entropy-validates
the value.

## Public API

```python
from necromancer_patterns import (
    match,                  # match(text, pattern_set="full") -> list[Match]
    match_rule,             # match_rule(rule, text) -> Iterator[Match]
    Match,                  # rule_id, description, secret, start, end + to_dict()
    Rule,                   # rule_id, description, regex, severity, validator, secret_group
    get_rules,              # get_rules(pattern_set) -> list[Rule]
    available_pattern_sets, # -> list[str]
    shannon_entropy,        # shannon_entropy(value) -> float
    SEVERITY_CRITICAL, SEVERITY_HIGH,
    AWS_ACCESS_KEY, STRIPE_SECRET_KEY, GENERIC_HIGH_ENTROPY,
    GITHUB_PAT, GCP_SERVICE_ACCOUNT_KEY, AZURE_DEVOPS_PAT,
    OPENAI_API_KEY, HUGGINGFACE_TOKEN, ANTHROPIC_API_KEY,
    CLOUD_RULES,            # ordered list of the six cloud/dev-platform rules
)
```

The confirmation framework is imported from the `confirm` subpackage (so
detection-only consumers don't pull in its dependency):

```python
from necromancer_patterns.confirm import (
    Gate, Confirmer, ConfirmResult,     # the framework
    Finding, Confirmation,              # the (interim) finding model
    Canaries, Collector,               # shared canary / OOB primitives
    must_active, load_allowlist,       # the active gate + fail-closed scope
    discover_confirmers,               # entry-point auto-discovery
    TakeoverConfirmer, SecretConfirmer, LFIConfirmer,   # per-class strategies
    SSTIConfirmer, SSRFConfirmer, SmugglingConfirmer, AuthBypassConfirmer,
)
```

## Confirmation gate (the moat)

`necromancer_patterns.confirm` is the suite-wide **confirmation / validation
gate**. Every LLM/recon/scanner floods you with "potential" findings; the ones
that get paid (or actioned) are the ones with *proof*. The gate makes
confirmation a first-class `state` and requires **mandatory evidence** for
anything marked `confirmed`.

### The state machine

```
                 detect (heuristic fires)
                         │
                         ▼
                    [ detected ]
                         │  confirm() — active, gated, benign
          ┌──────────────┼───────────────┐
          ▼              ▼                ▼
   effect observed   disproved      couldn't run
   + evidence        (benign test     (network/scope/
                      negative)        error)
          ▼              ▼                ▼
   [ confirmed ]   [ not_vulnerable ]  [ error ]
   + evidence      (real negative;     (retryable;
   + blast_radius   stops triage)       not a result)
```

* **`confirmed` requires evidence.** The gate will *downgrade* a confirm attempt
  that produced no evidence back to `detected` rather than lie. This single guard
  is the integrity of the whole gate.
* **`not_vulnerable` is valuable** — it's the suite saying "we checked, it's a
  false positive", which keeps the triage queue clean.
* **`error` is retryable** and never counts as a result.

### The `Confirmer` contract

A tool implements a `Confirmer` for its finding-class; the framework enforces the
invariants (evidence-mandatory, active-gating, allow-list, guardrails).

```python
from necromancer_patterns.confirm import Confirmer, ConfirmResult, Finding

class MyConfirmer:                       # implements the Confirmer protocol
    rule_prefix = "secret."              # dispatched on finding.rule prefix

    async def confirm(self, f: Finding) -> ConfirmResult:
        # benign / non-destructive / reversible / bounded / scoped / canary-tagged
        ...
        return ConfirmResult(
            confirmed=True, method="credential_verify",
            evidence="accepted as svc (AKIA…[len=20])",   # MANDATORY; secret redacted
            blast_radius="s3:GetObject on 2 buckets",      # what it grants
            reproduction="authenticate to aws-sts with the leaked credential",
        )
```

Run it through the gate (active + scoped):

```python
from necromancer_patterns.confirm import Gate

gate = Gate()
gate.register(MyConfirmer())
finding = await gate.run(finding, authorized=True, allowlist=["github.com/acme/*"])
# finding.state is now "confirmed" / "not_vulnerable" / "error",
# finding.confirmation carries method, evidence, reproduction, blast_radius.
```

### Per-class strategy registry

Confirmation is class-specific (you confirm a takeover differently than a
secret). The framework is shared; these are the class-specific proofs:

| Finding class | Method | Evidence | Blast radius |
|---|---|---|---|
| `takeover.*` | `canary_claim` | canary reflected at the host | content control of the host |
| `secret.*` | `credential_verify` | API accepted; identity returned (secret redacted) | enumerated permission set |
| `lfi.*` | `file_read` | bounded first-N bytes of `/etc/passwd` | readable file surface |
| `ssti.*` | `expr_eval` | `{{7*7}}` → `49` reflected | code-eval context |
| `ssrf.*` | `oob_callback` | local collector hit with the canary | reachable internal surface |
| `smuggling.*` | `desync_oracle` | benign timing/differential delta | request-queue poisoning scope |
| `authbypass.*` | `benign_poc` | protected content returned without auth | accessible privileged surface |

The per-class confirmers (`TakeoverConfirmer`, `SecretConfirmer`,
`LFIConfirmer`, `SSTIConfirmer`, `SSRFConfirmer`, `SmugglingConfirmer`,
`AuthBypassConfirmer`) ship the confirmation *contract* + guardrails and take the
tool-specific network I/O as **injected async actions** — the action signatures
*are* the per-class contract each tool fulfils. Deep exploitation lives in the
tool, not in this shared library.

### Safe-exploitation guardrails (enforced, not advisory)

Every confirmation is: **idempotent** (run twice == once), **non-destructive**
(read over write; never delete/overwrite/transfer), **reversible** (any planted
artifact is removed and tracked so a failed cleanup is *loud*), **bounded**
(first N bytes, one request — minimal proof), **scoped + authorized**
(`must_active` + a fail-closed allow-list), **canary-tagged** (artifacts carry an
`nmc-canary-` token so they're identifiable and removable), and **rate-limited**.
A confirmer that can't meet these for a class **doesn't confirm that class** — it
leaves the finding `detected`. Better an honest `detected` than a destructive
`confirmed`.

### Shared canary / OOB primitives

`Canaries` + a local-by-default `Collector` (promoted from ouija) are the shared
mechanism for classes whose effect is observed out-of-band:

```python
from necromancer_patterns.confirm import Canaries, Collector

with Collector() as collector:          # binds 127.0.0.1 on an ephemeral port
    canaries = Canaries(collector)
    canary = canaries.new()             # 64-bit token, "nmc-canary-<id>"
    url = canary.oob_path(canaries.oob_url)   # plant this; local by default
    ...                                 # trigger the SSRF/agentic effect
    assert canaries.fired(canary, wait=1.0)   # callback arrived → confirmed
```

Confirmation OOB hits a **local** collector unless an authorized engagement
explicitly opts into a public one — a confirm step never exfiltrates to a public
endpoint by default.

### `nmc-confirm` CLI

The batch front end. It auto-discovers each tool's confirmer from the
`necromancer.confirmers` entry-point group, so adding a tool needs no CLI change.

```bash
nmc-confirm findings.jsonl --authorized --allowlist scope.txt -o confirmed.jsonl
```

`--authorized` is a **hard gate**: without it the CLI exits non-zero before
touching any finding. The allow-list is **fail-closed**: no `--allowlist` (or an
empty one) means nothing is in scope, so every confirm is refused. Only
`detected` findings are confirmed; `confirmed` / `not_vulnerable` / `error` are
terminal for the run.

A tool registers its confirmer in its own `pyproject.toml`:

```toml
[project.entry-points."necromancer.confirmers"]
secret = "seance.confirm:SecretConfirmer"
```

### Go backend

The same contract is available to the suite's Go tools (graverobber, possession)
under `go/` — `github.com/bugsyhewitt/necromancer-patterns/go`, package
`patterns`: the same `Confirmer`/`Gate`/`ConfirmResult`, the same D2 evidence
invariant, the same fail-closed allow-list, built against the suite's MCP
active-gate (`MustActive`).

```bash
cd go && go test ./...
```

> **Note on schema/MCP dependencies.** The confirmation framework writes into the
> suite's canonical finding schema (Packet 03) and gates via the suite's MCP
> active-gate (Packet 01). The Python sides of those packages were not yet built
> when this shipped, so the framework carries a self-contained, schema-compatible
> `Finding`/`Confirmation` model and a local `must_active` behind a documented
> seam — see
> [`necromancer_patterns/confirm/CONFIRMATION_NOTES.md`](./necromancer_patterns/confirm/CONFIRMATION_NOTES.md).

## Development

```bash
pip install -e ".[dev]"
pytest

# Go backend
cd go && go test ./...
```

## Attribution

Patterns are adapted (not copied) from the gitleaks public ruleset (Apache-2.0).
See [`NOTICE`](./NOTICE) and [`vendor/gitleaks-LICENSE`](./vendor/gitleaks-LICENSE).

## License

MIT — see [`LICENSE`](./LICENSE).
