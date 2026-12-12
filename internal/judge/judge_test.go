package judge

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/hi-donzy/aionos/internal/tree"
)

func TestJudge_ThreeValuedVerdict(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "app.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseHash := "base-hash-001"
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
