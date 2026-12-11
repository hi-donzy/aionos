package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hi-donzy/aionos/internal/kernel"
	"github.com/hi-donzy/aionos/internal/mcp"
	"github.com/hi-donzy/aionos/internal/remote"
)

func remoteCommand(args []string) error {
	fs := flag.NewFlagSet("remote", flag.ExitOnError)
	endpoint := fs.String("remote", "http://127.0.0.1:49983", "Remote boled HTTP URL")
	token := fs.String("token", "", "API Bearer token (or set AGENTVM_TOKEN env var)")
	repoDir := fs.String("repo", ".", "Local workstation directory to upload and sync")
	probeCmd := fs.String("probe", "", "Optional remote clean-room probe command")
	autoApply := fs.Bool("auto-apply", false, "Automatically pull & apply verified clean changes back to local dir")
	autoRewind := fs.Bool("auto-rewind", false, "Automatically discard remote sandbox without pulling changes")
	timeout := fs.Duration("timeout", 180*time.Second, "Remote operation timeout")
	_ = fs.Parse(args)

	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		return fmt.Errorf("missing command (example: bole remote --remote http://127.0.0.1:49983 --repo . -- \"python3 -V\")")
	}

	absRepo, err := filepath.Abs(*repoDir)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	client := remote.NewClient(*endpoint)
	if *token != "" {
		client.Token = *token
	}

	// 1. Upload local directory to remote KVM host staging dir.
	fmt.Printf("[agentvm-remote] Uploading %s -> %s ...\n", absRepo, *endpoint)
	up, err := client.UploadDir(ctx, absRepo)
	if err != nil {
		return err
	}
	fmt.Printf("[agentvm-remote] Uploaded %d file(s) to %s\n", up.FileCount, up.RepoDir)

	// 2. Boot remote hardware MicroVM over uploaded directory.
	rawSbx, err := client.DoJSON(ctx, http.MethodPost, "/sandboxes", map[string]any{
		"templateID": "dev-alpine",
		"repoDir":    up.RepoDir,
	})
	if err != nil {
		return err
	}
	var sbx struct {
		SandboxID string `json:"sandboxID"`
		VsockCID  int    `json:"vsockCID"`
		BootMS    int64  `json:"bootMs"`
	}
	if err := json.Unmarshal(rawSbx, &sbx); err != nil {
		return err
	}
	defer func() {
		_, _ = client.DoJSON(context.Background(), http.MethodDelete, "/sandboxes/"+sbx.SandboxID, nil)
	}()
	fmt.Printf("[agentvm-remote] Remote KVM MicroVM %s ready in %dms (CID=%d)\n", sbx.SandboxID, sbx.BootMS, sbx.VsockCID)

	// 3. Execute command inside remote MicroVM.
	userCmd := strings.Join(cmdArgs, " ")
	rawExec, err := client.DoJSON(ctx, http.MethodPost, "/sandboxes/"+sbx.SandboxID+"/commands", map[string]any{
		"cmd": userCmd,
	})
	if err != nil {
		return err
	}
	var execRes struct {
		Stdout     string `json:"stdout"`
		DurationMS int64  `json:"durationMs"`
	}
	_ = json.Unmarshal(rawExec, &execRes)
	fmt.Printf("------------------------------------------------------------\n%s\n------------------------------------------------------------\n", strings.TrimRight(execRes.Stdout, "\n"))

	// 4. Run Clean-Room verification on remote KVM host.
	rawVer, err := client.DoJSON(ctx, http.MethodPost, "/sandboxes/"+sbx.SandboxID+"/verify", map[string]any{
		"probeCmd": *probeCmd,
	})
	if err != nil {
		return err
	}
	var ver struct {
		Delta    kernel.CleanDelta       `json:"delta"`
		Contract kernel.VerifiedContract `json:"contract"`
	}
	if err := json.Unmarshal(rawVer, &ver); err != nil {
		return err
	}

	if len(ver.Delta.Files) == 0 {
		fmt.Println("[agentvm-remote] No net file changes. Remote sandbox cleaned up.")
		return nil
	}

	printStateContract(sbx.SandboxID, time.Duration(sbx.BootMS)*time.Millisecond, ver.Delta, ver.Contract)

	ready := ver.Contract.HardChecksPassed() && ver.Contract.ResidualCount == 0
	decision := "r"
	if *autoRewind {
		decision = "r"
	} else if *autoApply {
		if ready {
			decision = "a"
		}
	} else {
		decision = promptRemoteDecision(ready)
	}

	if decision == "a" {
		exp, err := client.Export(ctx, sbx.SandboxID)
		if err != nil {
			return fmt.Errorf("export clean delta: %w", err)
		}
		if err := remote.ApplyExportToLocalDir(absRepo, exp); err != nil {
			return fmt.Errorf("apply exported delta to local dir: %w", err)
		}
		fmt.Printf("[agentvm-remote] PULLED & APPLIED %d clean file change(s) to %s (digest=%s)\n",
			len(exp.Files), absRepo, shortDigest(exp.DeltaDigest))
		return nil
	}

	fmt.Println("[agentvm-remote] Rewound & discarded remote sandbox (local workstation untouched).")
	return nil
}

func promptRemoteDecision(ready bool) string {
	reader := bufio.NewReader(os.Stdin)
	for {
		if ready {
			fmt.Print("Action: [A]pply & Pull to Local Dir   [R]ewind & Discard > ")
		} else {
			fmt.Print("Action: (Apply disabled: clean-room check failed)  [R]ewind & Discard > ")
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			return "r"
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "a":
			if ready {
				return "a"
			}
		case "r":
			return "r"
		}
	}
}

func mcpCommand(args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	endpoint := fs.String("remote", "http://127.0.0.1:49983", "agentvmd HTTP endpoint URL")
	token := fs.String("token", "", "API Bearer token (or set AGENTVM_TOKEN env var)")
	_ = fs.Parse(args)

	client := remote.NewClient(*endpoint)
	if *token != "" {
		client.Token = *token
	}
	srv := &mcp.Server{Client: client}
	return srv.ServeStdio(context.Background(), os.Stdin, os.Stdout)
}
