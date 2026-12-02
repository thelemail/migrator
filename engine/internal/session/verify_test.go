package session

import (
	"strings"
	"testing"

	"github.com/thelemail/trust"
)

func TestImportsAreCheckedAgainstTheKeyNewMailUses(t *testing.T) {
	external := trust.StatementKey{Scope: trust.ScopeExternal, KeyFingerprint: strings.Repeat("cd", 32)}
	pq := trust.StatementKey{Scope: trust.ScopeInternalPQ, KeyFingerprint: strings.Repeat("ab", 32)}
	classic := trust.Statement{Type: trust.StatementTypeV2, Keys: []trust.StatementKey{external}}
	if got := writeKey(classic); got.KeyFingerprint != external.KeyFingerprint {
		t.Fatalf("classical account writes under %s", got.KeyFingerprint)
	}
	switched := trust.Statement{Type: trust.StatementTypeV2, Keys: []trust.StatementKey{external, pq}}
	if got := writeKey(switched); got.KeyFingerprint != pq.KeyFingerprint {
		t.Fatalf("switched account writes under %s", got.KeyFingerprint)
	}
	v1 := trust.Statement{KeyFingerprint: external.KeyFingerprint}
	if got := writeKey(v1); got.KeyFingerprint != external.KeyFingerprint {
		t.Fatalf("v1 statement writes under %s", got.KeyFingerprint)
	}
}
