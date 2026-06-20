package patterns

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"sync"
)

// canaryTag is the prefix every served/planted canary value carries so the
// artifact is identifiable as the suite's and therefore removable (§8).
const canaryTag = "nmc-canary-"

// Canary is a single planted canary (§7). ID is a 64-bit CSPRNG hex token;
// Value is the human-recognizable tagged form suitable for serving/planting.
type Canary struct {
	ID    string
	Value string
}

// OOBPath returns baseURL + "/" + ID — the URL to plant for an OOB callback.
func (c Canary) OOBPath(baseURL string) string {
	return strings.TrimRight(baseURL, "/") + "/" + c.ID
}

// Canaries is a per-run canary registry (§7). It issues unique 64-bit tokens for
// in-band classes (takeover, LFI, SSTI) that observe the token in the
// response/file. An OOB collector is the Python side's concern; the Go tools that
// need OOB embed a collector and pass URLs explicitly.
type Canaries struct {
	mu     sync.Mutex
	issued map[string]Canary
}

// NewCanaries constructs an empty registry.
func NewCanaries() *Canaries {
	return &Canaries{issued: make(map[string]Canary)}
}

// New issues a fresh, unique canary (64-bit token).
func (cs *Canaries) New() Canary {
	var b [8]byte
	_, _ = rand.Read(b[:])
	id := hex.EncodeToString(b[:])
	c := Canary{ID: id, Value: canaryTag + id}
	cs.mu.Lock()
	cs.issued[id] = c
	cs.mu.Unlock()
	return c
}
