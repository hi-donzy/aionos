package core_test

import (
	"errors"
	"testing"

	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/judge"
	"github.com/hi-donzy/aionos/internal/ring"
)

func TestImmutableBinding(t *testing.T) {
	s, d, _ := setupTestSpine(t)
	defer s.Close()
	goal := func() ring.Goal {
		return ring.Goal{ID: "g", IssuedByRing: d.RingID, AllowedHosts: []string{"example.org"}, Rules: judge.RuleSuite{ExplicitNA: true, ProtectedPaths: []string{"a"}, AllowedPrefixes: []string{"b"}}}
	}
	g := goal()
	if err := s.Bind(g); err != nil {
		t.Fatal(err)
	}
	n := s.Log.Len()
	g.AllowedHosts[0] = "changed"
	g.Rules.ProtectedPaths[0] = "changed"
	g.Rules.AllowedPrefixes[0] = "changed"
	if err := s.Bind(g); !errors.Is(err, core.ErrGoalConflict) {
		t.Fatalf("conflict: %v", err)
	}
	if err := s.Bind(goal()); err != nil || s.Log.Len() != n {
		t.Fatalf("rebind: %v", err)
	}
}

func TestSealContractIsolation(t *testing.T) {
	s, d, _ := setupTestSpine(t)
	defer s.Close()
	ctx := t.Context()
	proofs := map[string]*judge.Proof{}
	for _, id := range []string{"a", "b", "c", "d"} {
		rules := judge.RuleSuite{ID: "check", ExplicitNA: true}
		if id == "a" {
			rules.Command = "true"
			rules.ExplicitNA = false
		}
		g := ring.Goal{ID: id, IssuedByRing: d.RingID, Rules: rules}
		if err := s.Bind(g); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ForkBox(id, id, "default"); err != nil {
			t.Fatal(err)
		}
		p, scar, err := s.VerifyBranch(ctx, id)
		if err != nil || scar != nil || p.GoalDigest != g.ContractDigest() {
			t.Fatalf("verify %s: %v %v", id, err, scar)
		}
		proofs[id] = p
	}
	reject := func(a, b string) {
		t.Helper()
		p, q := proofs[a], proofs[b]
		if p.ProposalDigest != q.ProposalDigest || p.Brief.DisplayDigest != q.Brief.DisplayDigest || p.SignatureHex == q.SignatureHex {
			t.Fatal("expected distinct proofs for identical view and proposal")
		}
		if _, err := s.Collapse(b, d.SignSeal(*p)); !errors.Is(err, ring.ErrInvalidSeal) {
			t.Fatalf("seal transfer %s to %s: %v", a, b, err)
		}
	}
	reject("a", "b")
	reject("b", "c")
	compose := func(a, b string) {
		t.Helper()
		p, scar, err := s.Compose(ctx, a, b, a+b, []string{}, []string{})
		if err != nil || scar != nil {
			t.Fatalf("compose: %v %v", err, scar)
		}
		proofs[a+b] = p
	}
	compose("a", "b")
	compose("ab", "c")
	compose("ab", "d")
	if proofs["abc"].GoalID != "a+b+c" || proofs["abc"].GoalDigest != judge.ComputeCompositeGoalDigest([]string{proofs["a"].GoalDigest, proofs["b"].GoalDigest, proofs["c"].GoalDigest}) {
		t.Fatal("lost constituent contract")
	}
	reject("abc", "abd")
}
