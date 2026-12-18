package core_test

import (
	"errors"
	"testing"

	"github.com/hi-donzy/aionos/internal/core"
	"github.com/hi-donzy/aionos/internal/gate"
	"github.com/hi-donzy/aionos/internal/judge"
	aioslog "github.com/hi-donzy/aionos/internal/log"
	"github.com/hi-donzy/aionos/internal/ring"
	"github.com/hi-donzy/aionos/internal/tree"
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

func TestBindPublication(t *testing.T) {
	s, d, _ := setupTestSpine(t)
	defer s.Close()
	g := ring.Goal{IssuedByRing: d.RingID}
	for _, id := range []string{"", " \t\n"} {
		g.ID = id
		if err := s.Bind(g); !errors.Is(err, core.ErrInvalidGoal) {
			t.Fatalf("blank ID: %v", err)
		}
	}
	g.ID = "concurrent"
	n := s.Log.Len()
	results := make(chan error, 8)
	for range cap(results) {
		go func(goal ring.Goal) { results <- s.Bind(goal) }(g)
	}
	for range cap(results) {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if s.Log.Len() != n+1 {
		t.Fatal("expected exactly one binding")
	}
	if err := s.Log.Close(); err != nil {
		t.Fatal(err)
	}
	g.ID = "unlogged"
	g.AllowedHosts = []string{"unlogged.example"}
	for range 2 {
		if err := s.Bind(g); !errors.Is(err, aioslog.ErrLedgerClosed) {
			t.Fatalf("closed ledger: %v", err)
		}
	}
	if _, _, err := s.Gate.CheckAndSwapOutbound("box", g.AllowedHosts[0], ""); !errors.Is(err, gate.ErrEgressDenied) {
		t.Fatalf("host published: %v", err)
	}
}

func TestOrthogonalComposeBoundRules(t *testing.T) {
	s, d, _ := setupTestSpine(t)
	defer s.Close()
	fp := tree.PatchFootprint{Base: s.Tree.CurrentBase(), ReadSetKnown: true}
	for _, tc := range []struct {
		id           string
		bound, extra judge.RuleSuite
		path         string
	}{
		{"mandatory", judge.RuleSuite{Command: "false"}, judge.RuleSuite{ExplicitNA: true}, ""},
		{"shell", judge.RuleSuite{Command: "false"}, judge.RuleSuite{Command: "true) || (true"}, ""},
		{"protected", judge.RuleSuite{Command: "true", ProtectedPaths: []string{"check.sh"}}, judge.RuleSuite{ExplicitNA: true}, "check.sh"},
		{"prefix", judge.RuleSuite{Command: "true", AllowedPrefixes: []string{"src/"}}, judge.RuleSuite{ExplicitNA: true}, "other"},
		{"intersection", judge.RuleSuite{Command: "true", AllowedPrefixes: []string{"src/"}}, judge.RuleSuite{AllowedPrefixes: []string{"src/lib/", "other"}}, "src/app"},
	} {
		if err := s.Bind(ring.Goal{ID: tc.id, IssuedByRing: d.RingID, Rules: tc.bound}); err != nil {
			t.Fatal(err)
		}
		other := fp
		if tc.path != "" {
			other.FileDiffs = []tree.FileDiff{{Path: tc.path, Op: "add", Data: []byte("test")}}
		}
		p, scar, _, err := s.VerifyOrthogonalCompose(t.Context(), tc.id, fp, other, tc.extra)
		if err != nil || p != nil || scar == nil {
			t.Errorf("%s: expected rejection, got proof=%v scar=%v err=%v", tc.id, p != nil, scar, err)
		}
	}
}

func TestOrthogonalComposeMissingCommandAndDisjointPrefixes(t *testing.T) {
	s, d, _ := setupTestSpine(t)
	defer s.Close()
	g := ring.Goal{ID: "restricted", IssuedByRing: d.RingID, Rules: judge.RuleSuite{AllowedPrefixes: []string{"src/"}}}
	if err := s.Bind(g); err != nil {
		t.Fatal(err)
	}
	fp := tree.PatchFootprint{Base: s.Tree.CurrentBase(), ReadSetKnown: true}
	if _, _, _, err := s.VerifyOrthogonalCompose(t.Context(), g.ID, fp, fp, judge.RuleSuite{ExplicitNA: true}); !errors.Is(err, judge.ErrInconclusiveRule) {
		t.Fatalf("missing mandatory command: %v", err)
	}
	extra := judge.RuleSuite{Command: "true", AllowedPrefixes: []string{"docs/"}}
	if _, _, _, err := s.VerifyOrthogonalCompose(t.Context(), g.ID, fp, fp, extra); err == nil {
		t.Fatal("disjoint prefixes became unrestricted")
	}
}
