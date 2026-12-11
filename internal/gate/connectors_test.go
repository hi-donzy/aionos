package gate_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/hi-donzy/aionos/internal/gate"
	aioslog "github.com/hi-donzy/aionos/internal/log"
)

// startLocalSMTPServer spins up a real minimal RFC 5321 TCP SMTP server for deterministic E2E tests.
func startLocalSMTPServer(t *testing.T) (host string, port int, received func() []string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var msgs []string

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				rw := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
				writeLine := func(s string) {
					_, _ = rw.WriteString(s + "\r\n")
					_ = rw.Flush()
				}
				writeLine("220 aios-test-smtp ESMTP")
				for {
					line, err := rw.ReadString('\n')
					if err != nil {
						return
					}
					cmd := strings.ToUpper(strings.TrimSpace(line))
					switch {
					case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
						writeLine("250-aios-test-smtp")
						writeLine("250 OK")
					case strings.HasPrefix(cmd, "MAIL FROM:"):
						writeLine("250 OK")
					case strings.HasPrefix(cmd, "RCPT TO:"):
						writeLine("250 OK")
					case cmd == "DATA":
						writeLine("354 End data with <CR><LF>.<CR><LF>")
						var body strings.Builder
						for {
							dl, err := rw.ReadString('\n')
							if err != nil {
								return
							}
							if strings.TrimRight(dl, "\r\n") == "." {
								break
							}
							body.WriteString(dl)
						}
						mu.Lock()
						msgs = append(msgs, body.String())
						mu.Unlock()
						writeLine("250 OK queued")
					case cmd == "QUIT":
						writeLine("221 Bye")
						return
					default:
						writeLine("250 OK")
					}
				}
			}(conn)
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", tcpAddr.Port, func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := make([]string, len(msgs))
		copy(out, msgs)
		return out
	}, func() { _ = ln.Close() }
}

func TestEmailConnector_TaintObserveAllowlistAndRealTCPSMTP(t *testing.T) {
	host, port, received, closeSMTP := startLocalSMTPServer(t)
	defer closeSMTP()

	tmp := t.TempDir()
	inbox := filepath.Join(tmp, "inbox")
	if err := os.MkdirAll(inbox, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inbox, "quote.txt"), []byte("内部文件：本季度项目报价为 50 万"), 0o600); err != nil {
		t.Fatal(err)
	}

	lg, err := aioslog.Open(filepath.Join(tmp, "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	airlock, err := gate.New(lg, filepath.Join(tmp, "cas"))
	if err != nil {
		t.Fatal(err)
	}
	airlock.AllowHost("translate.public.example", gate.TaintPublic)

	emailConn := gate.NewEmailConnector(gate.EmailConfig{
		SMTPHost:          host,
		SMTPPort:          port,
		From:              "aios@local.test",
		AllowedRecipients: []string{"client@partner.com"},
		MailboxDir:        inbox,
	})
	airlock.RegisterConnector(emailConn)

	// 1. Box observes inbox/quote.txt containing "报价" -> taint watermark automatically jumps to Confidential (2)!
	data, prov, err := airlock.ObserveThroughConnector("box-mail", "email", "quote.txt")
	if err != nil || !strings.Contains(string(data), "报价") || prov == "" {
		t.Fatalf("observe quote.txt failed: err=%v prov=%s", err, prov)
	}
	if airlock.BoxTaint("box-mail") != gate.TaintConfidential {
		t.Fatalf("expected Confidential taint (2), got %d", airlock.BoxTaint("box-mail"))
	}
	// Public translation service (clearance=0) is now hardware-blocked!
	if _, _, err := airlock.CheckAndSwapOutbound("box-mail", "translate.public.example", ""); !errors.Is(err, gate.ErrTaintClearanceBlock) {
		t.Fatalf("expected taint clearance block to public host, got %v", err)
	}

	testPermit := func(id string) gate.ReleasePermit {
		return gate.ReleasePermit{
			ActionID: id, ProposalDigest: "prop-test", JudgeID: "judge-test",
			ProofSigHex: "proof-sig", RingID: "ring-test", SealSigHex: "seal-sig",
			PolicyVersion: "policy-v2.1", DisplayDigest: "disp-test",
		}
	}

	// 2. Unauthorized recipient MUST fail closed even if Point-A is attempted.
	badPayload, _ := json.Marshal(gate.EmailPayload{To: "evil@attacker.io", Subject: "Leak", Body: "secret"})
	badDraft, _ := airlock.StageDraft(gate.Draft{BoxID: "box-mail", Connector: "email", Operation: "send", Target: "evil@attacker.io", Payload: badPayload})
	if _, err := airlock.ReleaseAcrossPointA(badDraft.ID, testPermit(badDraft.ID)); err == nil {
		t.Fatalf("expected unauthorized recipient to fail closed")
	}

	// 3. Authorized recipient -> real TCP SMTP delivery across Point-A + ONCE slot protection!
	goodPayload, _ := json.Marshal(gate.EmailPayload{
		To:              "client@partner.com",
		Subject:         "Weekly Report v3",
		Body:            "Attached is the approved report v3.",
		AttachmentLabel: "report-v3.pdf",
		AttachmentSHA:   "abc123def456",
	})
	d, _ := airlock.StageDraft(gate.Draft{
		BoxID:     "box-mail",
		Connector: "email",
		Operation: "send",
		Target:    "client@partner.com",
		SlotKey:   "weekly-partner-once",
		Payload:   goodPayload,
	})
	if prev := emailConn.Preview(d); !strings.Contains(prev, "client@partner.com") || !strings.Contains(prev, "report-v3.pdf") {
		t.Fatalf("Preview missing decision-injective details: %q", prev)
	}
	rcpt, err := airlock.ReleaseAcrossPointA(d.ID, testPermit(d.ID))
	if err != nil || !strings.HasPrefix(rcpt, "smtp-accepted:<aios-") {
		t.Fatalf("expected real TCP SMTP acceptance receipt, got rcpt=%q err=%v", rcpt, err)
	}
	got := received()
	if len(got) != 1 || !strings.Contains(got[0], "Weekly Report v3") {
		t.Fatalf("expected 1 delivered SMTP message, got %d: %v", len(got), got)
	}
	// Duplicate ONCE slot send MUST be blocked!
	dDup, _ := airlock.StageDraft(gate.Draft{
		BoxID: "box-mail", Connector: "email", Operation: "send", Target: "client@partner.com",
		SlotKey: "weekly-partner-once", Payload: goodPayload,
	})
	if _, err := airlock.ReleaseAcrossPointA(dDup.ID, testPermit(dDup.ID)); !errors.Is(err, gate.ErrSlotExhausted) {
		t.Fatalf("expected ONCE delivery slot exhaustion on duplicate email, got %v", err)
	}
}

func TestSSHConnector_ReadOnlyInjectionBlockAndSealedWrite(t *testing.T) {
	tmp := t.TempDir()
	lg, _ := aioslog.Open(filepath.Join(tmp, "ledger.jsonl"))
	airlock, _ := gate.New(lg, "")

	var executed []string
	mockExec := func(_ context.Context, host, user, idFile, command string) ([]byte, error) {
		executed = append(executed, fmt.Sprintf("%s@%s(%s):%s", user, host, idFile, command))
		return []byte("Linux prod-node 7.3.6"), nil
	}

	sshConn := gate.NewSSHConnector(gate.SSHConfig{
		IdentityFile: "/etc/aionos/keys/id_ed25519",
		DefaultUser:  "ops",
		AllowedHosts: []string{"prod-node"},
	}, mockExec)
	airlock.RegisterConnector(sshConn)

	// 1. Allowed read-only Observe succeeds using host key without key entering Box!
	out, _, err := airlock.ObserveThroughConnector("box-ssh", "ssh", "prod-node|uname -a")
	if err != nil || !strings.Contains(string(out), "prod-node") {
		t.Fatalf("expected read-only SSH observe to succeed: out=%q err=%v", string(out), err)
	}

	// 2. Shell injection smuggling inside Observe MUST BE BLOCKED!
	if _, _, err := airlock.ObserveThroughConnector("box-ssh", "ssh", "prod-node|uname -a; rm -rf /"); !errors.Is(err, gate.ErrSSHShellInjection) {
		t.Fatalf("expected ErrSSHShellInjection, got %v", err)
	}
	// 3. Mutating command inside Observe MUST BE BLOCKED!
	if _, _, err := airlock.ObserveThroughConnector("box-ssh", "ssh", "prod-node|systemctl restart nginx"); !errors.Is(err, gate.ErrSSHReadOnlyDenied) {
		t.Fatalf("expected ErrSSHReadOnlyDenied, got %v", err)
	}
	// 4. Unlisted host MUST BE BLOCKED!
	if _, _, err := airlock.ObserveThroughConnector("box-ssh", "ssh", "unknown-host|uname -a"); !errors.Is(err, gate.ErrSSHHostDenied) {
		t.Fatalf("expected ErrSSHHostDenied, got %v", err)
	}

	// 5. Mutating command staged as Draft executes ONLY upon Point-A release!
	mutPayload, _ := json.Marshal(gate.SSHPayload{Host: "prod-node", Command: "systemctl reload nginx"})
	d, _ := airlock.StageDraft(gate.Draft{
		BoxID: "box-ssh", Connector: "ssh", Operation: "exec", Target: "prod-node", Payload: mutPayload,
	})
	rcpt, err := airlock.ReleaseAcrossPointA(d.ID, gate.ReleasePermit{
		ActionID: d.ID, ProposalDigest: "prop-ssh", JudgeID: "judge-ssh",
		ProofSigHex: "psig", RingID: "ring-ssh", SealSigHex: "ssig",
		PolicyVersion: "policy-v2.1", DisplayDigest: "disp-ssh",
	})
	if err != nil || !strings.HasPrefix(rcpt, "ssh-ok:prod-node:") {
		t.Fatalf("expected sealed SSH write receipt, got rcpt=%q err=%v", rcpt, err)
	}
	if len(executed) != 2 || !strings.Contains(executed[1], "systemctl reload nginx") {
		t.Fatalf("unexpected executed SSH calls: %v", executed)
	}
}
