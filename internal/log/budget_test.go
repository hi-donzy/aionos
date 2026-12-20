package log_test

import (
	"encoding/json"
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

func TestLedger_V4HashInjectivityAndCreatedAtTamper(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ledger.jsonl")

	lg, err := aioslog.Open(path)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	// Supply a non-UTC timestamp to also verify UTC normalization on Append.
	loc := time.FixedZone("UTC+8", 8*3600)
	created := time.Date(2026, 12, 20, 20, 0, 0, 123456789, loc)
	appended, err := lg.Append(aioslog.Entry{
		Kind:      aioslog.KindBudget,
		TaskID:    "g1|x",
		TxID:      "",
		BaseState: "base-0",
		Summary:   "delimiter shift test",
		CreatedAt: created,
		Budget: &aioslog.BudgetEvent{
			Op:         "consume",
			Steps:      1,
			Tokens:     10,
			CostMicros: 20,
		},
	})
	if err != nil {
		t.Fatalf("Append failed: %v", err)
	}
	if appended.CreatedAt.Location() != time.UTC {
		t.Fatalf("CreatedAt location = %v, want UTC", appended.CreatedAt.Location())
	}
	if err := lg.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Intact ledger must reopen cleanly.
	reopened, err := aioslog.Open(path)
	if err != nil {
		t.Fatalf("Open intact v4 ledger failed: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatalf("Close reopened failed: %v", err)
	}

	origRaw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}

	var baseEntry aioslog.Entry
	if err := json.Unmarshal(origRaw, &baseEntry); err != nil {
		t.Fatalf("Unmarshal entry failed: %v", err)
	}

	// 1. Delimiter-shift rewrite: TaskID "g1|x", TxID "" -> TaskID "g1", TxID "x" keeping EntryHash unchanged.
	t.Run("DelimiterShiftTaskIDToTxID", func(t *testing.T) {
		shifted := baseEntry
		shifted.TaskID = "g1"
		shifted.TxID = "x"
		raw, err := json.Marshal(shifted)
		if err != nil {
			t.Fatalf("Marshal shifted entry: %v", err)
		}
		tPath := filepath.Join(t.TempDir(), "ledger.jsonl")
		if err := os.WriteFile(tPath, append(raw, '\n'), 0o600); err != nil {
			t.Fatalf("WriteFile shifted failed: %v", err)
		}
		if _, err := aioslog.Open(tPath); err == nil {
			t.Fatal("expected Open to reject delimiter-shifted v4 entry")
		}
	})

	// 2. Mutating CreatedAt while keeping EntryHash unchanged must fail hash verification.
	t.Run("MutateCreatedAt", func(t *testing.T) {
		mutated := baseEntry
		mutated.CreatedAt = baseEntry.CreatedAt.Add(time.Nanosecond)
		raw, err := json.Marshal(mutated)
		if err != nil {
			t.Fatalf("Marshal mutated entry: %v", err)
		}
		tPath := filepath.Join(t.TempDir(), "ledger.jsonl")
		if err := os.WriteFile(tPath, append(raw, '\n'), 0o600); err != nil {
			t.Fatalf("WriteFile mutated failed: %v", err)
		}
		if _, err := aioslog.Open(tPath); err == nil {
			t.Fatal("expected Open to reject v4 entry with mutated CreatedAt")
		}
	})
}

func TestLedger_SchemaVersionBoundsAndAntiDowngrade(t *testing.T) {
	t.Run("AppendRejectsInvalidSchemas", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "ledger.jsonl")
		lg, err := aioslog.Open(path)
		if err != nil {
			t.Fatalf("Open failed: %v", err)
		}
		defer func() { _ = lg.Close() }()

		badEntries := []struct {
			name  string
			entry aioslog.Entry
		}{
			{
				name: "V3WithBudgetPayload",
				entry: aioslog.Entry{
					SchemaVersion: 3,
					Kind:          aioslog.KindFact,
					TaskID:        "g1",
					Summary:       "downgraded budget payload",
					Budget:        &aioslog.BudgetEvent{Op: "halt", HaltReason: "test"},
				},
			},
			{
				name: "V3WithKindBudget",
				entry: aioslog.Entry{
					SchemaVersion: 3,
					Kind:          aioslog.KindBudget,
					TaskID:        "g1",
					Summary:       "downgraded kind budget",
				},
			},
			{
				name: "OutOfRangeV5",
				entry: aioslog.Entry{
					SchemaVersion: 5,
					Kind:          aioslog.KindFact,
					TaskID:        "g1",
					Summary:       "future schema",
				},
			},
			{
				name: "NegativeSchema",
				entry: aioslog.Entry{
					SchemaVersion: -1,
					Kind:          aioslog.KindFact,
					TaskID:        "g1",
					Summary:       "negative schema",
				},
			},
		}

		for _, tc := range badEntries {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := lg.Append(tc.entry); err == nil {
					t.Fatalf("expected Append to reject %s", tc.name)
				}
			})
		}

		if lg.Len() != 0 {
			t.Fatalf("lg.Len() = %d, want 0 after rejected appends", lg.Len())
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat failed: %v", err)
		}
		if info.Size() != 0 {
			t.Fatalf("ledger file size = %d, want 0 after rejected appends", info.Size())
		}
	})

	t.Run("OpenRejectsInvalidSchemas", func(t *testing.T) {
		// Craft a valid v3 entry first, then rewrite fields to test Open's schema guard.
		seedDir := t.TempDir()
		seedPath := filepath.Join(seedDir, "seed.jsonl")
		seedLg, err := aioslog.Open(seedPath)
		if err != nil {
			t.Fatalf("Open seed failed: %v", err)
		}
		v3Entry, err := seedLg.Append(aioslog.Entry{
			SchemaVersion: 3,
			Kind:          aioslog.KindFact,
			TaskID:        "g1",
			Summary:       "valid v3 fact",
		})
		if err != nil {
			t.Fatalf("Append seed failed: %v", err)
		}
		if err := seedLg.Close(); err != nil {
			t.Fatalf("Close seed failed: %v", err)
		}

		badCases := []struct {
			name   string
			mutate func(e *aioslog.Entry)
		}{
			{
				name: "V3WithBudgetPayload",
				mutate: func(e *aioslog.Entry) {
					e.Budget = &aioslog.BudgetEvent{Op: "halt", HaltReason: "downgraded"}
				},
			},
			{
				name: "V3WithKindBudget",
				mutate: func(e *aioslog.Entry) {
					e.Kind = aioslog.KindBudget
				},
			},
			{
				name: "OutOfRangeV5",
				mutate: func(e *aioslog.Entry) {
					e.SchemaVersion = 5
				},
			},
			{
				name: "NegativeSchema",
				mutate: func(e *aioslog.Entry) {
					e.SchemaVersion = -1
				},
			},
		}

		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				e := v3Entry
				tc.mutate(&e)
				raw, err := json.Marshal(e)
				if err != nil {
					t.Fatalf("Marshal failed: %v", err)
				}
				tPath := filepath.Join(t.TempDir(), "ledger.jsonl")
				if err := os.WriteFile(tPath, append(raw, '\n'), 0o600); err != nil {
					t.Fatalf("WriteFile failed: %v", err)
				}
				if _, err := aioslog.Open(tPath); err == nil {
					t.Fatalf("expected Open to reject %s", tc.name)
				}
			})
		}
	})
}
