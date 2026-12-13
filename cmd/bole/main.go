package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/hi-donzy/aionos/internal/mcp"
	"github.com/hi-donzy/aionos/internal/remote"
	"github.com/hi-donzy/aionos/internal/vsock"
)

const boleVersion = "0.1.0"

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
			os.Exit(1)
		}
	case "mcp":
		if err := mcpCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "bole mcp failed: %v\n", err)
			os.Exit(1)
		}
	case "exec":
		if err := execCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "bole exec failed: %v\n", err)
			os.Exit(1)
		}
	default:
		printUsage()
		os.Exit(1)
	}
}

func mcpCommand(args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	endpoint := fs.String("remote", "http://127.0.0.1:49983", "boled HTTP endpoint URL")
	token := fs.String("token", "", "API Bearer token (or set BOLE_TOKEN env var)")
	_ = fs.Parse(args)

	client := remote.NewClient(*endpoint)
	if *token != "" {
		client.Token = *token
	}
	srv := &mcp.Server{Client: client}
	return srv.ServeStdio(context.Background(), os.Stdin, os.Stdout)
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
	fmt.Println("  bole version")
	fmt.Println("  bole mcp      [--remote http://127.0.0.1:49983]   # JSON-RPC 2.0 MCP server over stdio")
	fmt.Println("  bole exec     [--vsock /tmp/ch.vsock] [--port 5000] <command...>")
}
