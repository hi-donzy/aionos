package gate_test

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hi-donzy/aionos/internal/gate"
	aioslog "github.com/hi-donzy/aionos/internal/log"
)

func runGitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestGitConnector_ZeroKeyObserveBlocksAndSealedPush(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	tmp := t.TempDir()
	bareRemote := filepath.Join(tmp, "remote.git")
	workRepo := filepath.Join(tmp, "work")
	_ = os.MkdirAll(bareRemote, 0o755)
	_ = os.MkdirAll(workRepo, 0o755)

	runGitCmd(t, bareRemote, "init", "--bare")
	runGitCmd(t, workRepo, "init")
	runGitCmd(t, workRepo, "config", "user.name", "Test")
	runGitCmd(t, workRepo, "config", "user.email", "test@example.com")
	_ = os.WriteFile(filepath.Join(workRepo, "main.go"), []byte("package main\n"), 0o644)
	runGitCmd(t, workRepo, "add", "-A")
	runGitCmd(t, workRepo, "commit", "-m", "initial")

	lg, err := aioslog.Open(filepath.Join(tmp, "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer lg.Close()
	airlock, err := gate.New(lg, "")
	if err != nil {
		t.Fatal(err)
	}
	gitConn := gate.NewGitConnector(gate.GitConfig{
		AllowedRemotes:  []string{bareRemote},
		AllowedBranches: []string{"feature/bole-v2"},
		DefaultTaint:    gate.TaintInternal,
	})
	airlock.RegisterConnector(gitConn)

	// 1. Read-only Observe succeeds and elevates taint to Internal.
	out, prov, err := airlock.ObserveThroughConnector("box-git", "git", workRepo+"|log")
	if err != nil || !strings.Contains(string(out), "initial") || prov == "" {
		t.Fatalf("expected git log observe to succeed, got out=%q prov=%q err=%v", string(out), prov, err)
	}
	if airlock.BoxTaint("box-git") != gate.TaintInternal {
		t.Fatalf("expected box taint raised to Internal (1), got %d", airlock.BoxTaint("box-git"))
	}

	// 2. Option injection & mutating op inside Observe MUST fail closed!
	if _, _, err := airlock.ObserveThroughConnector("box-git", "git", workRepo+"|ls-remote|--upload-pack=evil"); !errors.Is(err, gate.ErrGitArgInjection) {
		t.Fatalf("expected ErrGitArgInjection, got %v", err)
	}
	if _, _, err := airlock.ObserveThroughConnector("box-git", "git", workRepo+"|push|"+bareRemote); !errors.Is(err, gate.ErrGitReadOnlyDenied) {
		t.Fatalf("expected ErrGitReadOnlyDenied on push in observe, got %v", err)
	}
	if _, _, err := airlock.ObserveThroughConnector("box-git", "git", workRepo+"|ls-remote|https://evil.invalid/repo.git"); !errors.Is(err, gate.ErrGitRemoteDenied) {
		t.Fatalf("expected ErrGitRemoteDenied, got %v", err)
	}

	mkPermit := func(id string) gate.ReleasePermit {
		return gate.ReleasePermit{
			ActionID: id, ProposalDigest: "prop-git", JudgeID: "judge-git",
			ProofSigHex: "psig", RingID: "ring-git", SealSigHex: "ssig",
			PolicyVersion: "policy-v2.1", DisplayDigest: "disp-git",
		}
	}

	// 3. Force push & unlisted branch MUST fail closed across Point-A!
	forceBody, _ := json.Marshal(gate.GitPayload{RepoDir: workRepo, Remote: bareRemote, Branch: "feature/bole-v2", Force: true})
	dForce, _ := airlock.StageDraft(gate.Draft{BoxID: "box-git", Connector: "git", Operation: "push", Target: bareRemote, Payload: forceBody})
	if _, err := airlock.ReleaseAcrossPointA(dForce.ID, mkPermit(dForce.ID)); !errors.Is(err, gate.ErrGitForcePushDenied) {
		t.Fatalf("expected ErrGitForcePushDenied, got %v", err)
	}

	badBranchBody, _ := json.Marshal(gate.GitPayload{RepoDir: workRepo, Remote: bareRemote, Branch: "main"})
	dMain, _ := airlock.StageDraft(gate.Draft{BoxID: "box-git", Connector: "git", Operation: "push", Target: bareRemote, Payload: badBranchBody})
	if _, err := airlock.ReleaseAcrossPointA(dMain.ID, mkPermit(dMain.ID)); !errors.Is(err, gate.ErrGitBranchDenied) {
		t.Fatalf("expected ErrGitBranchDenied on unlisted branch 'main', got %v", err)
	}

	// 4. Legitimate sealed commit + push to allowlisted branch lands on bare remote!
	_ = os.WriteFile(filepath.Join(workRepo, "feature.go"), []byte("package main\nfunc Bole() {}\n"), 0o644)
	pushBody, _ := json.Marshal(gate.GitPayload{
		RepoDir:       workRepo,
		Remote:        bareRemote,
		Branch:        "feature/bole-v2",
		CommitMessage: "feat: sealed bole commit",
	})
	dPush, _ := airlock.StageDraft(gate.Draft{
		BoxID: "box-git", Connector: "git", Operation: "push", Target: bareRemote, SlotKey: "git-push-once-1", Payload: pushBody,
	})
	if prev := gitConn.Preview(dPush); !strings.Contains(prev, "feature/bole-v2") || !strings.Contains(prev, "sealed bole commit") {
		t.Fatalf("unexpected git preview: %q", prev)
	}
	rcpt, err := airlock.ReleaseAcrossPointA(dPush.ID, mkPermit(dPush.ID))
	if err != nil || !strings.HasPrefix(rcpt, "git-pushed:") {
		t.Fatalf("expected sealed git push receipt, got rcpt=%q err=%v", rcpt, err)
	}

	// Confirm the bare remote received refs/heads/feature/bole-v2!
	remoteRefs := runGitCmd(t, bareRemote, "show-ref")
	if !strings.Contains(remoteRefs, "refs/heads/feature/bole-v2") {
		t.Fatalf("expected bare remote to contain refs/heads/feature/bole-v2, got:\n%s", remoteRefs)
	}
}
