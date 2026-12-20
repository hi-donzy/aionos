package log_test

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	aioslog "github.com/hi-donzy/aionos/internal/log"
)

func TestLedger_BudgetSchemaV4RoundTripAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ledger.jsonl")

	lg, err := aioslog.Open(path)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	started := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	deadline := started.Add(5 * time.Minute)
	appended, err := lg.Append(aioslog.Entry{
		Kind:      aioslog.KindBudget,
		TaskID:    "goal-v4",
		BaseState: "base-0",
		Summary:   "bound goal-v4",
		Budget: &aioslog.BudgetEvent{
			Op:                "bind",
			ContractDigest:    "digest-abc123",
			MaxSteps:          4,
			MaxTokens:         1000,
			MaxCostMicros:     5000,
			MaxWallTimeNS:     int64(5 * time.Minute),
			MaxDiskBytes:      1024 * 1024,
			StartedAtUnixNano: started.UnixNano(),
			DeadlineUnixNano:  deadline.UnixNano(),
		},
	})
	if err != nil {
		t.Fatalf("Append bind failed: %v", err)
	}
	if appended.SchemaVersion != 4 {
		t.Fatalf("SchemaVersion = %d, want 4", appended.SchemaVersion)
	}

	resEntry, err := lg.Append(aioslog.Entry{
		Kind:      aioslog.KindBudget,
		TaskID:    "goal-v4",
		BaseState: "base-0",
		Summary:   "reserve step-1",
		Budget: &aioslog.BudgetEvent{
			Op:         "reserve",
			StepID:     "step-1",
			Steps:      1,
			Tokens:     100,
			CostMicros: 250,
		},
	})
	if err != nil {
		t.Fatalf("Append reserve failed: %v", err)
	}
	if resEntry.SchemaVersion != 4 {
		t.Fatalf("reserve SchemaVersion = %d, want 4", resEntry.SchemaVersion)
	}
	if err := lg.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	reopened, err := aioslog.Open(path)
	if err != nil {
		t.Fatalf("reopen intact v4 ledger failed: %v", err)
	}
	entries := reopened.List()
	if len(entries) != 2 {
		t.Fatalf("len(entries) = %d, want 2", len(entries))
	}
	if entries[0].Budget == nil || entries[0].Budget.ContractDigest != "digest-abc123" ||
		entries[0].Budget.DeadlineUnixNano != deadline.UnixNano() {
		t.Fatalf("unexpected replayed bind budget: %+v", entries[0].Budget)
	}
	if entries[1].Budget == nil || entries[1].Budget.CostMicros != 250 || entries[1].Budget.StepID != "step-1" {
		t.Fatalf("unexpected replayed reserve budget: %+v", entries[1].Budget)
	}
	if err := reopened.Close(); err != nil {
		t.Fatalf("Close reopened failed: %v", err)
	}

	origRaw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}

	tamperCases := []struct {
		name string
		old  string
		new  string
	}{
		{
			name: "CostMicros",
			old:  `"cost_micros":250`,
			new:  `"cost_micros":251`,
		},
		{
			name: "DeadlineUnixNano",
			old:  `"deadline_unix_nano":` + strconv.FormatInt(deadline.UnixNano(), 10),
			new:  `"deadline_unix_nano":` + strconv.FormatInt(deadline.Add(time.Minute).UnixNano(), 10),
		},
		{
			name: "ContractDigest",
			old:  `"contract_digest":"digest-abc123"`,
			new:  `"contract_digest":"digest-tamper"`,
		},
	}

	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(string(origRaw), tc.old) {
				t.Fatalf("expected ledger to contain %q", tc.old)
			}
			tampered := strings.Replace(string(origRaw), tc.old, tc.new, 1)
			tPath := filepath.Join(t.TempDir(), "ledger.jsonl")
			if err := os.WriteFile(tPath, []byte(tampered), 0o600); err != nil {
				t.Fatalf("WriteFile tampered failed: %v", err)
			}
			if _, err := aioslog.Open(tPath); err == nil {
				t.Fatalf("expected Open to fail hash verification after tampering %s", tc.name)
			}
		})
	}
}
