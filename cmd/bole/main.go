package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/hi-donzy/aionos/internal/hypervisor"
	"github.com/hi-donzy/aionos/internal/kernel"
	"github.com/hi-donzy/aionos/internal/proxy"
	"github.com/hi-donzy/aionos/internal/snapshot"
	"github.com/hi-donzy/aionos/internal/vsock"
)

const boleVersion = "0.1.0"

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			*s = append(*s, p)
		}
	}
	return nil
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "version", "--version", "-v":
		fmt.Println("bole " + boleVersion)
	case "evolve":
		if err := evolveCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "bole evolve failed: %v\n", err)
			os.Exit(1)
		}
	case "race":
		if err := raceCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "bole race failed: %v\n", err)
			os.Exit(1)
		}
	case "pending":
		if err := pendingCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "bole pending failed: %v\n", err)
			os.Exit(1)
		}
	case "compose":
		if err := composeCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "bole compose failed: %v\n", err)
			os.Exit(1)
		}
	case "collapse":
		if err := collapseCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "bole collapse failed: %v\n", err)
			os.Exit(1)
		}
	case "status":
		if err := statusCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "bole status failed: %v\n", err)
			fmt.Println("  bole version")
			os.Exit(1)
		}
	case "run":
		if err := runCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "bole run failed: %v\n", err)
			os.Exit(1)
		}
	case "exec":
		if err := execCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "bole exec failed: %v\n", err)
			os.Exit(1)
		}
	case "remote":
		if err := remoteCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "bole remote failed: %v\n", err)
			os.Exit(1)
		}
	case "mcp":
		if err := mcpCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "bole mcp failed: %v\n", err)
			os.Exit(1)
		}
	default:
		printUsage()
		os.Exit(1)
	}
}

func runCommand(args []string) error {
	home, _ := os.UserHomeDir()
	defaultImgDir := filepath.Join(home, "aionos-images")

	fs := flag.NewFlagSet("run", flag.ExitOnError)
	repoDir := fs.String("repo", ".", "Host repository directory to isolate via OverlayFS")
	kernelPath := fs.String("kernel", filepath.Join(defaultImgDir, "vmlinux"), "Path to guest vmlinux kernel")
	rootfsPath := fs.String("rootfs", filepath.Join(defaultImgDir, "rootfs.img"), "Path to guest rootfs.img")
	probeCmd := fs.String("probe", "", "Optional host deterministic verification command run on clean reconstruction")
	memoryFile := fs.String("memory", filepath.Join(os.TempDir(), "bole-dead-ends.json"), "Host file storing rollback failure notes")
	autoApply := fs.Bool("auto-apply", false, "Automatically apply if clean-room contract passes with 0 residuals")
	autoRewind := fs.Bool("auto-rewind", false, "Automatically rewind and discard sandbox changes")
	interactive := fs.Bool("it", false, "Attach interactive POSIX PTY (for bash, claude, pi, codex)")
	timeout := fs.Duration("timeout", 120*time.Second, "Total session timeout")

	var allowHosts stringList
	var inferenceHosts stringList
	var secretSpecs stringList
	fs.Var(&allowHosts, "allow-host", "Allowlisted read host (repeatable or comma-separated)")
	fs.Var(&inferenceHosts, "inference-host", "Allowlisted LLM inference host (permits POST with secret swap)")
	fs.Var(&secretSpecs, "secret", "Phantom secret rule: Header:Placeholder=RealValue@host1|host2")
	_ = fs.Parse(args)

	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		return fmt.Errorf("missing command to run inside MicroVM (example: bole run --repo . -- \"ls -la /workspace\")")
	}
	absRepo, err := filepath.Abs(*repoDir)
	if err != nil {
		return err
	}

	rules, err := parseSecretRules(secretSpecs)
	if err != nil {
		return err
	}
	gw := proxy.NewGateway(allowHosts, inferenceHosts, rules)

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	sessionID := fmt.Sprintf("sess-%d", time.Now().UnixNano())
	sessionDir := filepath.Join(os.TempDir(), "bole-"+sessionID)

	ws := &snapshot.OverlayWorkspace{
		SessionID:  sessionID,
		RepoDir:    absRepo,
		SessionDir: sessionDir,
	}
	store := &snapshot.OverlayStore{Workspace: ws}
	mem := &snapshot.FileMemoryStore{Path: *memoryFile}
	drv := &hypervisor.CloudHypervisorDriver{}
	probes := &snapshot.DeterministicProbes{
		VerifyCmd:      *probeCmd,
		ProtectedPaths: []string{".git", ".env"},
		IsolatedExec: func(pctx context.Context, cleanDir string, verifyCmd string) (string, int, error) {
			return hypervisor.RunInCleanRoomVM(pctx, drv, *kernelPath, *rootfsPath, cleanDir, verifyCmd)
		},
	}
	eng := &kernel.Engine{
		Store:  store,
		Probes: probes,
		Outbox: gw,
		Memory: mem,
	}

	// 1. Checkout isolated CoW workspace over read-only host repo.
	cursor, err := eng.Checkout(ctx)
	if err != nil {
		return fmt.Errorf("checkout CoW workspace: %w", err)
	}
	cleanedUp := false
	defer func() {
		if !cleanedUp {
			_ = ws.UnmountAndDiscard()
		}
	}()

	// 2. Start Host Zero-Trust Egress Gateway on <vsock_path>_8080 BEFORE booting VM.
	vsockPath := filepath.Join(sessionDir, "ch.vsock")
	stopGateway, err := gw.ServeUnixSocket(sessionID, vsockPath+"_8080")
	if err != nil {
		return fmt.Errorf("start zero-trust gateway: %w", err)
	}
	defer func() { _ = stopGateway(context.Background()) }()

	// 3. Boot hardware-isolated MicroVM with virtio-fs + AF_VSOCK (no network card inside VM).
	vmCfg := hypervisor.VMConfig{
		SessionID:      sessionID,
		KernelPath:     *kernelPath,
		RootfsPath:     *rootfsPath,
		SharedDir:      cursor.WorkDir,
		APISocketPath:  filepath.Join(sessionDir, "clh-api.sock"),
		VirtioFSSocket: filepath.Join(sessionDir, "virtiofs.sock"),
		VsockSocket:    vsockPath,
		ConsoleLogPath: filepath.Join(sessionDir, "console.log"),
		CPUs:           2,
		MemoryMB:       512,
		VsockCID:       3,
	}

	bootStart := time.Now()
	inst, err := drv.Start(ctx, vmCfg)
	if err != nil {
		return err
	}
	defer func() { _ = drv.Stop(context.Background(), inst) }()

	if err := drv.WaitReady(ctx, inst, "AGENTVM_GUEST_READY", 10*time.Second); err != nil {
		return fmt.Errorf("wait microvm ready: %w", err)
	}
	bootDur := time.Since(bootStart).Round(time.Millisecond)

	// 4. Execute command inside MicroVM over AF_VSOCK with loopback proxy env configured.
	userCmd := "export HTTP_PROXY=http://127.0.0.1:8080 http_proxy=http://127.0.0.1:8080 NO_PROXY=127.0.0.1,localhost BOLE_GATEWAY=http://127.0.0.1:8080 && cd /workspace && " + strings.Join(cmdArgs, " ")
	fmt.Printf("[bole] MicroVM ready in %s (session=%s | zero-trust gateway active)\n", bootDur, sessionID)
	fmt.Printf("[bole] Running inside VM: %s\n", strings.Join(cmdArgs, " "))
	fmt.Println("------------------------------------------------------------")
	vClient := &vsock.Client{SocketPath: vmCfg.VsockSocket}
	if *interactive {
		restoreTTY := enableRawTTYIfInteractive()
		err = vClient.ExecInteractive(ctx, 5001, userCmd, os.Stdin, os.Stdout)
		restoreTTY()
		if err != nil {
			return fmt.Errorf("vsock pty exec: %w", err)
		}
	} else {
		if err := vClient.Exec(ctx, 5000, userCmd, os.Stdout); err != nil {
			return fmt.Errorf("vsock exec: %w", err)
		}
	}
	fmt.Println("------------------------------------------------------------")

	_ = drv.Stop(context.Background(), inst)
	inst = nil

	// 5. Project clean delta (strip temp/cache noise, include staged Outbox actions).
	ignorePaths := []string{".git", "tmp", ".cache", "__pycache__", "node_modules"}
	delta, err := eng.Project(ctx, cursor, ignorePaths)
	if err != nil {
		return fmt.Errorf("project clean delta: %w", err)
	}

	if len(delta.Files) == 0 && len(delta.StagedActions) == 0 {
		fmt.Println("[bole] No net workspace or outbox changes detected. Cleaning up sandbox.")
		_ = ws.UnmountAndDiscard()
		cleanedUp = true
		return nil
	}

	// 6. Verify on a fresh clean-room reconstruction.
	contract, err := eng.VerifyClean(ctx, delta)
	if err != nil {
		return fmt.Errorf("clean-room verify: %w", err)
	}

	// 7. Display compact 5-Second Review Contract.
	printStateContract(sessionID, bootDur, delta, contract)

	// 8. Resolve Apply vs Rewind decision.
	decision := ""
	if *autoRewind {
		decision = "r"
	} else if *autoApply {
		if contract.ReadyToApply() {
			decision = "a"
		} else {
			decision = "r"
		}
	} else {
		decision = promptDecision(delta, contract)
	}

	if decision == "a" {
		proof := kernel.ApprovalProof{
			Approver:       "operator",
			DeltaDigest:    delta.Digest,
			ContractDigest: contract.ContractDigest,
			Signature:      "local-operator-confirmed",
			ApprovedAt:     time.Now().UTC(),
		}
		newRoot, err := eng.Apply(ctx, sessionID, delta, contract, proof)
		if err != nil {
			_ = eng.Rollback(ctx, cursor, "apply rejected: "+err.Error())
			cleanedUp = true
			return err
		}
		_ = ws.UnmountAndDiscard()
		cleanedUp = true
		fmt.Printf("[bole] APPLIED cleanly to host repo (%s -> %s)\n", delta.BaseRoot, newRoot)
		return nil
	}

	reason := "operator rewound session"
	if !contract.ReadyToApply() {
		reason = "clean-room contract failed or residual > 0"
	}
	if err := eng.Rollback(ctx, cursor, reason); err != nil {
		return err
	}
	cleanedUp = true
	fmt.Printf("[bole] REWOUND sandbox cleanly (host repo untouched; failure note saved to %s)\n", *memoryFile)
	return nil
}

// parseSecretRules parses "Header:Placeholder=RealValue@host1|host2".
func parseSecretRules(specs []string) ([]proxy.SecretRule, error) {
	var rules []proxy.SecretRule
	for _, spec := range specs {
		atIdx := strings.LastIndex(spec, "@")
		if atIdx < 0 {
			return nil, fmt.Errorf("invalid --secret %q (expected Header:Placeholder=RealValue@host)", spec)
		}
		left := spec[:atIdx]
		hostsPart := spec[atIdx+1:]

		colonIdx := strings.Index(left, ":")
		eqIdx := strings.Index(left, "=")
		if colonIdx <= 0 || eqIdx <= colonIdx+1 {
			return nil, fmt.Errorf("invalid --secret %q (expected Header:Placeholder=RealValue@host)", spec)
		}
		header := strings.TrimSpace(left[:colonIdx])
		placeholder := left[colonIdx+1 : eqIdx]
		realVal := left[eqIdx+1:]

		allowed := make(map[string]bool)
		for _, h := range strings.Split(hostsPart, "|") {
			if hn := strings.ToLower(strings.TrimSpace(h)); hn != "" {
				allowed[hn] = true
			}
		}
		if len(allowed) == 0 {
			return nil, fmt.Errorf("invalid --secret %q: at least one allowed host required", spec)
		}
		rules = append(rules, proxy.SecretRule{
			HeaderName:   header,
			Placeholder:  placeholder,
			RealValue:    realVal,
			AllowedHosts: allowed,
		})
	}
	return rules, nil
}

func printStateContract(sessionID string, bootDur time.Duration, delta kernel.CleanDelta, c kernel.VerifiedContract) {
	fmt.Printf("\n[BOLE STATE CONTRACT] Session: %s | Boot: %s\n", sessionID, bootDur)
	fmt.Printf("  Base Root      : %s\n", c.BaseRoot)
	fmt.Printf("  Delta Digest   : %s\n", shortDigest(c.DeltaDigest))
	for _, chk := range c.Checks {
		mark := "FAIL"
		if chk.Passed {
			mark = "PASS"
		}
		fmt.Printf("  Check [%-4s]   : %s (%s)\n", mark, chk.Name, chk.Summary)
	}
	fmt.Printf("  Net Files      : %d mutated\n", c.FilesMutated)
	for _, f := range delta.Files {
		fmt.Printf("    - [%-6s] %s\n", strings.ToUpper(f.Operation), f.Path)
	}
	fmt.Printf("  Outbox Staged  : %d external action(s)\n", c.StagedOutbox)
	for _, a := range delta.StagedActions {
		fmt.Printf("    - [%-6s] %s%s (sha256=%s)\n", a.Method, a.TargetHost, a.TargetPath, shortDigest(a.PayloadSum))
	}
	fmt.Printf("  Residual       : %d\n", c.ResidualCount)
}

func promptDecision(delta kernel.CleanDelta, c kernel.VerifiedContract) string {
	reader := bufio.NewReader(os.Stdin)
	for {
		if c.ReadyToApply() {
			fmt.Print("Action: [A]pply to Host   [R]ewind & Discard   [I]nspect Details > ")
		} else {
			fmt.Print("Action: (Apply disabled: checks failed or residual > 0)  [R]ewind & Discard   [I]nspect > ")
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			return "r"
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "a":
			if c.ReadyToApply() {
				return "a"
			}
			fmt.Println("  Apply is blocked until all checks pass and Residual == 0.")
		case "r":
			return "r"
		case "i":
			for _, f := range delta.Files {
				fmt.Printf("  * %-6s %s (sha256=%s)\n", f.Operation, f.Path, shortDigest(f.SHA256))
			}
			for _, a := range delta.StagedActions {
				fmt.Printf("  * OUTBOX %s %s%s (sha256=%s)\n", a.Method, a.TargetHost, a.TargetPath, shortDigest(a.PayloadSum))
			}
		}
	}
}

func execCommand(args []string) error {
	fs := flag.NewFlagSet("exec", flag.ExitOnError)
	sock := fs.String("vsock", "/tmp/ch.vsock", "Path to Cloud Hypervisor vsock unix socket")
	port := fs.Int("port", 5000, "Guest vsockd listening port")
	timeout := fs.Duration("timeout", 60*time.Second, "Command execution timeout")
	_ = fs.Parse(args)

	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		return fmt.Errorf("missing command to execute inside MicroVM")
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	client := &vsock.Client{SocketPath: *sock}
	return client.Exec(ctx, *port, strings.Join(cmdArgs, " "), os.Stdout)
}

func enableRawTTYIfInteractive() func() {
	info, err := os.Stdin.Stat()
	if err != nil || (info.Mode()&os.ModeCharDevice) == 0 {
		return func() {}
	}
	cmd := exec.Command("stty", "-F", "/dev/tty", "raw", "-echo")
	if err := cmd.Run(); err != nil {
		return func() {}
	}
	return func() {
		_ = exec.Command("stty", "-F", "/dev/tty", "sane").Run()
	}
}

func shortDigest(s string) string {
	if len(s) <= 12 {
		return s
	}
	return s[:12]
}

func printUsage() {
	fmt.Println("bole - AionOS Bole Kernel CLI")
	fmt.Println("Usage:")
	fmt.Println("  bole evolve   --repo <dir> [--rule <cmd> | --explicit-na] [--high-risk] -- <command...>")
	fmt.Println("  bole race     --repo <dir> [--count N | --cmd <c>...] [--keep-all] [--freeze] [--rule <cmd>] -- <command...>")
	fmt.Println("  bole pending  --repo <dir> [--proof <branch_id>]")
	fmt.Println("  bole compose  --repo <dir> --b1 <branch1> --b2 <branch2> [--into <merged_id>] [--read1 a,b] [--read2 c,d]")
	fmt.Println("  bole collapse --repo <dir> --branch <branch_id> --seal <file|-> [--tx <tx_id>]")
	fmt.Println("  bole status   [--repo <dir> --log]")
	fmt.Println("  bole mcp      [--remote http://127.0.0.1:49983]   # JSON-RPC 2.0 MCP server over stdio")
	fmt.Println("  bole remote   --remote http://127.0.0.1:49983 --repo <dir> [--probe <cmd>] -- <command...>")
	fmt.Println("  bole run      --repo <dir> [--it] [--allow-host h] [--secret H:P=R@h] [--probe <cmd>] -- <command...>")
	fmt.Println("  bole exec     [--vsock /tmp/ch.vsock] [--port 5000] <command...>")
}
