package judge

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hi-donzy/aionos/internal/tree"
)

func TestJudge_ThreeValuedVerdict(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "app.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseHash, err := tree.HashDirectory(baseDir)
	if err != nil {
		t.Fatal(err)
	}
	cleanDiff := []tree.FileDiff{
		{Path: "app.txt", Op: "modify", Data: []byte("v2\n"), SHA256: "deadbeef"},
	}

	v, err := New(func(_ context.Context, cleanDir, cmd string) (string, error) {
		if cmd == "pass" {
			data, err := os.ReadFile(filepath.Join(cleanDir, "app.txt"))
			if err != nil {
				return "", err
			}
			if string(data) != "v2\n" {
				return "mismatch", errors.New("unexpected content")
			}
			return "ok", nil
		}
		return "failed check", errors.New("exit status 1")
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Verified (1): mandatory command executes and passes.
	proof, scar, err := v.Verify(ctx, baseDir, baseHash, cleanDiff, nil, 0, RuleSuite{
		ID:      "r-pass",
		Command: "pass",
	})
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("Verified case: got proof=%v scar=%v err=%v", proof, scar, err)
	}
	if proof.Brief.PolicyVersion != DefaultPolicyVersion {
		t.Fatalf("PolicyVersion = %q, want %q", proof.Brief.PolicyVersion, DefaultPolicyVersion)
	}
	if err := v.VerifyProof(*proof); err != nil {
		t.Fatalf("VerifyProof failed: %v", err)
	}

	// 2. Rejected (0): command fails -> Scar (no Proof, no error).
	proof, scar, err = v.Verify(ctx, baseDir, baseHash, cleanDiff, nil, 0, RuleSuite{
		ID:      "r-fail",
		Command: "fail",
	})
	if err != nil || proof != nil || scar == nil {
		t.Fatalf("Rejected command case: got proof=%v scar=%v err=%v", proof, scar, err)
	}

	// 3. Rejected (0): protected path tampered -> Scar even when command is empty.
	proof, scar, err = v.Verify(ctx, baseDir, baseHash, cleanDiff, nil, 0, RuleSuite{
		ID:             "r-prot",
		ProtectedPaths: []string{"app.txt"},
	})
	if err != nil || proof != nil || scar == nil {
		t.Fatalf("Rejected protected-path case: got proof=%v scar=%v err=%v", proof, scar, err)
	}

	// 4. Rejected (0): unexplained residual outside AllowedPrefixes -> Scar.
	proof, scar, err = v.Verify(ctx, baseDir, baseHash, cleanDiff, nil, 0, RuleSuite{
		ID:              "r-res",
		Command:         "pass",
		AllowedPrefixes: []string{"src/"},
	})
	if err != nil || proof != nil || scar == nil {
		t.Fatalf("Rejected residual case: got proof=%v scar=%v err=%v", proof, scar, err)
	}

	// 5. Inconclusive (?): empty command without ExplicitNA -> ErrInconclusiveRule (neither Proof nor Scar).
	proof, scar, err = v.Verify(ctx, baseDir, baseHash, cleanDiff, nil, 0, RuleSuite{
		ID:      "r-empty",
		Command: "   ",
	})
	if !errors.Is(err, ErrInconclusiveRule) || proof != nil || scar != nil {
		t.Fatalf("Inconclusive empty-command case: got proof=%v scar=%v err=%v", proof, scar, err)
	}

	// 6. Verified (1) via ExplicitNA: empty command explicitly marked N/A produces Proof.
	proof, scar, err = v.Verify(ctx, baseDir, baseHash, cleanDiff, nil, 0, RuleSuite{
		ID:         "r-na",
		ExplicitNA: true,
	})
	if err != nil || scar != nil || proof == nil {
		t.Fatalf("ExplicitNA case: got proof=%v scar=%v err=%v", proof, scar, err)
	}

	// 7. Inconclusive (?): nil clean-room runner on executable command -> ErrNoIsolatedJudgeRunner.
	noRunnerV, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	proof, scar, err = noRunnerV.Verify(ctx, baseDir, baseHash, cleanDiff, nil, 0, RuleSuite{
		ID:      "r-norunner",
		Command: "pass",
	})
	if !errors.Is(err, ErrNoIsolatedJudgeRunner) || proof != nil || scar != nil {
		t.Fatalf("Inconclusive nil-runner case: got proof=%v scar=%v err=%v", proof, scar, err)
	}
}

func TestContractDigests(t *testing.T) {
	r := RuleSuite{ID: "test", Command: "true", ProtectedPaths: []string{"z", "a"}, AllowedPrefixes: []string{"y", "b"}}
	c := GoalContract{GoalID: "g", AllowedHosts: []string{"z", "a"}, Rules: r}
	rd, gd := ComputeRuleSuiteDigest(r), ComputeGoalContractDigest(c)
	if r.ProtectedPaths[0] != "z" || r.AllowedPrefixes[0] != "y" || c.AllowedHosts[0] != "z" {
		t.Fatal("mutated contract")
	}
	c.AllowedHosts = []string{"a", "z"}
	c.Rules.ProtectedPaths = []string{"a", "z"}
	c.Rules.AllowedPrefixes = []string{"b", "y"}
	c.Rules.PolicyVersion = DefaultPolicyVersion
	if rd != ComputeRuleSuiteDigest(c.Rules) || gd != ComputeGoalContractDigest(c) {
		t.Fatal("normalization changed digest")
	}
	c.MaxWallTimeNS++
	if gd == ComputeGoalContractDigest(c) {
		t.Fatal("quota omitted")
	}
	c.MaxWallTimeNS--
	c.Rules.Command = "false"
	if rd == ComputeRuleSuiteDigest(c.Rules) || gd == ComputeGoalContractDigest(c) {
		t.Fatal("command omitted")
	}
	if ComputeCompositeGoalDigest(nil) != "" || ComputeCompositeGoalDigest([]string{gd}) != gd {
		t.Fatal("invalid composite identity")
	}
}

func TestProofBindings(t *testing.T) {
	output := strings.Repeat("a", 513)
	v, err := New(func(context.Context, string, string) (string, error) { return output, nil })
	if err != nil {
		t.Fatal(err)
	}
	r := RuleSuite{Command: "true"}
	baseDir := t.TempDir()
	baseHash, err := tree.HashDirectory(baseDir)
	if err != nil {
		t.Fatal(err)
	}
	p, scar, err := v.VerifyWithContract(t.Context(), baseDir, "r1", baseHash, nil, nil, 0, r, "goal", "contract")
	if err != nil || scar != nil || v.VerifyProof(*p) != nil {
		t.Fatalf("proof failed: %v %v", err, scar)
	}
	if p.EvidenceDigest != ComputeEvidenceDigest(DefaultPolicyVersion, 0, 0, r, true, output, p.DraftDigest) {
		t.Fatal("raw output omitted")
	}
	for name, change := range map[string]func(*Proof){
		"draft":          func(q *Proof) { q.DraftDigest += "x" },
		"diff":           func(q *Proof) { q.DiffDigest += "x" },
		"base":           func(q *Proof) { q.Base += "x" },
		"judge":          func(q *Proof) { q.JudgeID += "x" },
		"goal id":        func(q *Proof) { q.GoalID += "x" },
		"goal":           func(q *Proof) { q.GoalDigest += "x" },
		"rules":          func(q *Proof) { q.RuleSuiteDigest += "x" },
		"evidence":       func(q *Proof) { q.EvidenceDigest += "x" },
		"empty rules":    func(q *Proof) { q.RuleSuiteDigest = "" },
		"empty evidence": func(q *Proof) { q.EvidenceDigest = "" },
		"display":        func(q *Proof) { q.Brief.DisplayDigest = "" },
		"files":          func(q *Proof) { q.Brief.FilesChanged = []string{"extra"} },
	} {
		q := *p
		change(&q)
		if !errors.Is(v.VerifyProof(q), ErrInvalidJudgeProof) {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestBytePreservingBindings(t *testing.T) {
	a, b := "\xff", "\xfe"
	if ComputeRuleSuiteDigest(RuleSuite{Command: a}) == ComputeRuleSuiteDigest(RuleSuite{Command: b}) ||
		ComputeGoalContractDigest(GoalContract{GoalID: a}) == ComputeGoalContractDigest(GoalContract{GoalID: b}) ||
		ComputeCompositeGoalDigest([]string{a, "g"}) == ComputeCompositeGoalDigest([]string{b, "g"}) ||
		ComputeEvidenceDigest(a, 0, 0, RuleSuite{}, false, "", "") == ComputeEvidenceDigest(b, 0, 0, RuleSuite{}, false, "", "") {
		t.Fatal("invalid UTF-8 bytes collapsed")
	}
	if string(proofSignBytes("j", "r", "p", "s", "a|b", "c", "r", "e")) == string(proofSignBytes("j", "r", "p", "s", "a", "b|c", "r", "e")) {
		t.Fatal("ambiguous proof field boundaries")
	}
}

func TestJudgeCanonicalDiffPaths(t *testing.T) {
	v, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	rules := RuleSuite{ProtectedPaths: []string{"foo_test.go"}, ExplicitNA: true}
	for _, name := range []string{"a/../foo_test.go", "./foo_test.go", "", ".", "a/..", "..", "a/../../x", "/x"} {
		want := "unexplained residual"
		if strings.HasSuffix(name, "foo_test.go") {
			want = ErrRuleTampered.Error()
		}
		// A missing base distinguishes preflight rejection from rebuild failure.
		diff := []tree.FileDiff{{Path: name, Op: "modify"}}
		proof, scar, err := v.Verify(t.Context(), "", "base", diff, nil, 0, rules)
		if err != nil || proof != nil || scar == nil || !strings.HasPrefix(scar.Reason, want) {
			t.Errorf("%q: proof=%v scar=%v err=%v", name, proof, scar, err)
		}
	}
	rules.AllowedPrefixes = []string{"./a/../src/"}
	for name, want := range map[string]int{"./src/x": 0, "src/../x": 1, "src2/x": 1} {
		if got := countResiduals([]tree.FileDiff{{Path: name}}, rules); got != want {
			t.Errorf("%q: residuals=%d, want %d", name, got, want)
		}
	}
}

func TestJudge_BaseDriftConflictIsErrorNotScar(t *testing.T) {
	baseDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "app.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := New(HostTestRunner)
	if err != nil {
		t.Fatal(err)
	}
	proof, scar, err := v.VerifyAtRevision(context.Background(), baseDir, "r0", "stale-base-hash", nil, nil, 0, RuleSuite{
		ID:         "r-drift",
		ExplicitNA: true,
	})
	if !errors.Is(err, tree.ErrBaseDriftConflict) || proof != nil || scar != nil {
		t.Fatalf("expected ErrBaseDriftConflict without Scar, got proof=%v scar=%v err=%v", proof, scar, err)
	}
}
