package box

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubDriver struct {
	execFn func(ctx context.Context, spec Spec, command string, out io.Writer) error
}

func (d *stubDriver) Kind() Kind { return KindContainer }
func (d *stubDriver) Exec(ctx context.Context, spec Spec, command string, out io.Writer) error {
	if d.execFn != nil {
		return d.execFn(ctx, spec, command, out)
	}
	return nil
}
func (d *stubDriver) Freeze(context.Context, string, string) error { return nil }
func (d *stubDriver) Wake(context.Context, string, string) error   { return nil }
func (d *stubDriver) Destroy(context.Context, string) error        { return nil }

func TestMeter_ReserveSettleAndReplayIdempotency(t *testing.T) {
	m := NewMeter(Quota{
		MaxSteps:      4,
		MaxTokens:     1000,
		MaxCostMicros: 1000,
		MaxWallTime:   time.Minute,
		MaxDiskBytes:  1024 * 1024,
	})

	replayed, err := m.Reserve("step-1", 400, 600)
	if err != nil || replayed {
		t.Fatalf("Reserve(step-1) = (%v, %v), want (false, nil)", replayed, err)
	}
	steps, _, tok, _, cost, _ := m.Usage()
	if steps != 1 || tok != 400 || cost != 600 {
		t.Fatalf("Usage after reserve = (%d, %d, %d), want (1, 400, 600)", steps, tok, cost)
	}

	// Replaying the same stepID must be idempotent without double-charging.
	replayed, err = m.Reserve("step-1", 400, 600)
	if err != nil || !replayed {
		t.Fatalf("Reserve replay(step-1) = (%v, %v), want (true, nil)", replayed, err)
	}
	steps, _, tok, _, cost, _ = m.Usage()
	if steps != 1 || tok != 400 || cost != 600 {
		t.Fatalf("Usage after replay = (%d, %d, %d), want (1, 400, 600)", steps, tok, cost)
	}

	// Settle with actual <= reserved releases the unused delta.
	if err := m.Settle("step-1", 150, 250, 128); err != nil {
		t.Fatalf("Settle(step-1) error: %v", err)
	}
	steps, _, tok, _, cost, _ = m.Usage()
	if steps != 1 || tok != 150 || cost != 250 {
		t.Fatalf("Usage after settle = (%d, %d, %d), want (1, 150, 250)", steps, tok, cost)
	}

	// Replaying an already-settled stepID remains idempotent.
	replayed, err = m.Reserve("step-1", 900, 900)
	if err != nil || !replayed {
		t.Fatalf("Reserve replay after settle = (%v, %v), want (true, nil)", replayed, err)
	}
}

func TestMeter_ConcurrentReservationsRespectCap(t *testing.T) {
	m := NewMeter(Quota{
		MaxSteps:      10,
		MaxTokens:     1000,
		MaxCostMicros: 500,
		MaxWallTime:   time.Minute,
		MaxDiskBytes:  1024 * 1024,
	})

	var wg sync.WaitGroup
	var admitted atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			_, err := m.Reserve(fmt.Sprintf("c-%d", id), 100, 200)
			if err == nil {
				admitted.Add(1)
			}
		}(i)
	}
	wg.Wait()

	if admitted.Load() > 2 {
		t.Fatalf("concurrent admissions = %d, exceeded cost cap (max 2 * 200 <= 500)", admitted.Load())
	}
	_, _, _, _, cost, maxCost := m.Usage()
	if cost > maxCost {
		t.Fatalf("Usage cost %d exceeded maxCost %d", cost, maxCost)
	}
}

func TestMeter_UnsettledDisconnectRetainsCharge(t *testing.T) {
	workDir := t.TempDir()
	m := NewMeter(Quota{
		MaxSteps:      5,
		MaxTokens:     1000,
		MaxCostMicros: 1000,
		MaxWallTime:   time.Minute,
		MaxDiskBytes:  1024 * 1024,
	})
	var execCalls atomic.Int32
	drv := &stubDriver{
		execFn: func(ctx context.Context, _ Spec, _ string, _ io.Writer) error {
			execCalls.Add(1)
			return ctx.Err()
		},
	}
	inst := NewInstanceWithMeter(Spec{ID: "box-disc", WorkDir: workDir}, drv, m)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = inst.StepWithID(ctx, "step-drop", "echo hi", 600, 700)

	// Unsettled reservation must stay charged in Usage().
	_, _, tok, _, cost, _ := m.Usage()
	if tok != 600 || cost != 700 {
		t.Fatalf("Usage after disconnect = (tok=%d, cost=%d), want (600, 700)", tok, cost)
	}
	// A subsequent reservation pushing total over 1000 must fail closed.
	if _, err := m.Reserve("step-next", 500, 400); !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("expected ErrQuotaExhausted after retained disconnect charge, got %v", err)
	}

	// Replaying step-drop via StepWithID must not re-run Driver.Exec.
	if _, err := inst.StepWithID(context.Background(), "step-drop", "echo hi", 600, 700); err != nil {
		t.Fatalf("idempotent replay of step-drop failed: %v", err)
	}
	if execCalls.Load() != 1 {
		t.Fatalf("execCalls = %d, want 1", execCalls.Load())
	}
}

func TestMeter_SettleOverrunTripsHalted(t *testing.T) {
	m := NewMeter(Quota{
		MaxSteps:      5,
		MaxTokens:     1000,
		MaxCostMicros: 1000,
		MaxWallTime:   time.Minute,
		MaxDiskBytes:  1024 * 1024,
	})
	if _, err := m.Reserve("step-ov", 200, 300); err != nil {
		t.Fatalf("Reserve failed: %v", err)
	}
	if err := m.Settle("step-ov", 250, 300, 0); !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("expected ErrQuotaExhausted on settlement overrun, got %v", err)
	}
	if halted, _ := m.Halted(); !halted {
		t.Fatalf("expected meter to be halted after overrun")
	}
	if _, err := m.Reserve("step-after", 1, 1); !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("expected ErrQuotaExhausted after halt, got %v", err)
	}
}

func TestMeter_OverflowSafeQuotaMath(t *testing.T) {
	t.Run("ReserveFromZero", func(t *testing.T) {
		m := NewMeter(Quota{
			MaxSteps:      5,
			MaxTokens:     1000,
			MaxCostMicros: 1000,
			MaxWallTime:   time.Minute,
			MaxDiskBytes:  1024 * 1024,
		})
		if _, err := m.Reserve("ov-tok", math.MaxInt, 0); !errors.Is(err, ErrQuotaExhausted) {
			t.Fatalf("Reserve(MaxInt tokens) = %v, want ErrQuotaExhausted", err)
		}
		steps, _, tok, _, cost, _ := m.Usage()
		if steps != 0 || tok != 0 || cost != 0 {
			t.Fatalf("Usage mutated on overflow: (%d, %d, %d)", steps, tok, cost)
		}

		m2 := NewMeter(Quota{
			MaxSteps:      5,
			MaxTokens:     1000,
			MaxCostMicros: 1000,
			MaxWallTime:   time.Minute,
			MaxDiskBytes:  1024 * 1024,
		})
		if _, err := m2.Reserve("ov-cost", 0, math.MaxInt64); !errors.Is(err, ErrQuotaExhausted) {
			t.Fatalf("Reserve(MaxInt64 cost) = %v, want ErrQuotaExhausted", err)
		}
		steps, _, tok, _, cost, _ = m2.Usage()
		if steps != 0 || tok != 0 || cost != 0 {
			t.Fatalf("Usage mutated on cost overflow: (%d, %d, %d)", steps, tok, cost)
		}
	})

	t.Run("ReserveFromNonZero", func(t *testing.T) {
		m := NewMeter(Quota{
			MaxSteps:      5,
			MaxTokens:     1000,
			MaxCostMicros: 1000,
			MaxWallTime:   time.Minute,
			MaxDiskBytes:  1024 * 1024,
		})
		if _, err := m.Reserve("s1", 10, 20); err != nil {
			t.Fatalf("Reserve(s1) failed: %v", err)
		}
		if _, err := m.Reserve("s2", math.MaxInt, 0); !errors.Is(err, ErrQuotaExhausted) {
			t.Fatalf("Reserve(MaxInt tokens from non-zero) = %v, want ErrQuotaExhausted", err)
		}
		steps, _, tok, _, cost, _ := m.Usage()
		if steps != 1 || tok != 10 || cost != 20 {
			t.Fatalf("Usage after overflow = (%d, %d, %d), want (1, 10, 20)", steps, tok, cost)
		}

		m2 := NewMeter(Quota{
			MaxSteps:      5,
			MaxTokens:     1000,
			MaxCostMicros: 1000,
			MaxWallTime:   time.Minute,
			MaxDiskBytes:  1024 * 1024,
		})
		if _, err := m2.Reserve("s1", 10, 20); err != nil {
			t.Fatalf("Reserve(s1) failed: %v", err)
		}
		if _, err := m2.Reserve("s2", 0, math.MaxInt64); !errors.Is(err, ErrQuotaExhausted) {
			t.Fatalf("Reserve(MaxInt64 cost from non-zero) = %v, want ErrQuotaExhausted", err)
		}
		steps, _, tok, _, cost, _ = m2.Usage()
		if steps != 1 || tok != 10 || cost != 20 {
			t.Fatalf("Usage after cost overflow = (%d, %d, %d), want (1, 10, 20)", steps, tok, cost)
		}
	})

	t.Run("ConsumeOverflowAndNegative", func(t *testing.T) {
		m := NewMeter(Quota{
			MaxSteps:      5,
			MaxTokens:     1000,
			MaxCostMicros: 1000,
			MaxWallTime:   time.Minute,
			MaxDiskBytes:  1024 * 1024,
		})
		if err := m.Consume(1, 10, 20, 0); err != nil {
			t.Fatalf("Consume baseline failed: %v", err)
		}
		if err := m.Consume(1, -1, 0, 0); err == nil {
			t.Fatal("expected error for negative tokens in Consume")
		}
		if err := m.Consume(1, 0, -1, 0); err == nil {
			t.Fatal("expected error for negative cost in Consume")
		}
		if err := m.Consume(1, 0, 0, -1); err == nil {
			t.Fatal("expected error for negative diskBytes in Consume")
		}
		if err := m.Consume(math.MaxInt, 0, 0, 0); !errors.Is(err, ErrQuotaExhausted) {
			t.Fatalf("Consume(MaxInt steps) = %v, want ErrQuotaExhausted", err)
		}
		steps, _, tok, _, cost, _ := m.Usage()
		if steps != 1 || tok != 10 || cost != 20 {
			t.Fatalf("Usage wrapped or mutated after Consume steps overflow: (%d, %d, %d)", steps, tok, cost)
		}

		m2 := NewMeter(Quota{
			MaxSteps:      5,
			MaxTokens:     1000,
			MaxCostMicros: 1000,
			MaxWallTime:   time.Minute,
			MaxDiskBytes:  1024 * 1024,
		})
		if err := m2.Consume(1, 10, 20, 0); err != nil {
			t.Fatalf("Consume baseline failed: %v", err)
		}
		if err := m2.Consume(1, math.MaxInt, 0, 0); !errors.Is(err, ErrQuotaExhausted) {
			t.Fatalf("Consume(MaxInt tokens) = %v, want ErrQuotaExhausted", err)
		}
		steps, _, tok, _, cost, _ = m2.Usage()
		if steps != 1 || tok != 10 || cost != 20 {
			t.Fatalf("Usage wrapped or mutated after Consume tokens overflow: (%d, %d, %d)", steps, tok, cost)
		}

		m3 := NewMeter(Quota{
			MaxSteps:      5,
			MaxTokens:     1000,
			MaxCostMicros: 1000,
			MaxWallTime:   time.Minute,
			MaxDiskBytes:  1024 * 1024,
		})
		if err := m3.Consume(1, 10, 20, 0); err != nil {
			t.Fatalf("Consume baseline failed: %v", err)
		}
		if err := m3.Consume(1, 0, math.MaxInt64, 0); !errors.Is(err, ErrQuotaExhausted) {
			t.Fatalf("Consume(MaxInt64 cost) = %v, want ErrQuotaExhausted", err)
		}
		steps, _, tok, _, cost, _ = m3.Usage()
		if steps != 1 || tok != 10 || cost != 20 {
			t.Fatalf("Usage wrapped or mutated after Consume cost overflow: (%d, %d, %d)", steps, tok, cost)
		}
	})

	t.Run("SettleNegativeDiskBytes", func(t *testing.T) {
		m := NewMeter(Quota{
			MaxSteps:      5,
			MaxTokens:     1000,
			MaxCostMicros: 1000,
			MaxWallTime:   time.Minute,
			MaxDiskBytes:  1024 * 1024,
		})
		if _, err := m.Reserve("s1", 10, 20); err != nil {
			t.Fatalf("Reserve failed: %v", err)
		}
		if err := m.Settle("s1", 5, 10, -1); err == nil {
			t.Fatal("expected error for negative diskBytes in Settle")
		}
	})
}

func TestMeter_SharedMeterReusedSpecIDExecutesBothInstances(t *testing.T) {
	workDir := t.TempDir()
	m := NewMeter(Quota{
		MaxSteps:      4,
		MaxTokens:     1000,
		MaxCostMicros: 1000,
		MaxWallTime:   time.Minute,
		MaxDiskBytes:  1024 * 1024,
	})
	var execCalls atomic.Int32
	drv := &stubDriver{
		execFn: func(_ context.Context, _ Spec, command string, out io.Writer) error {
			execCalls.Add(1)
			_, _ = fmt.Fprint(out, command)
			return nil
		},
	}

	inst1 := NewInstanceWithMeter(Spec{ID: "b1", BranchGen: 1, WorkDir: workDir}, drv, m)
	inst2 := NewInstanceWithMeter(Spec{ID: "b1", BranchGen: 2, WorkDir: workDir}, drv, m)

	out1, err := inst1.Step(context.Background(), "cmd-1", 10, 10)
	if err != nil || out1 != "cmd-1" {
		t.Fatalf("inst1.Step = (%q, %v), want (%q, nil)", out1, err, "cmd-1")
	}
	out2, err := inst2.Step(context.Background(), "cmd-2", 10, 10)
	if err != nil || out2 != "cmd-2" {
		t.Fatalf("inst2.Step = (%q, %v), want (%q, nil)", out2, err, "cmd-2")
	}
	if execCalls.Load() != 2 {
		t.Fatalf("execCalls = %d, want 2", execCalls.Load())
	}
	steps, _, tok, _, cost, _ := m.Usage()
	if steps != 2 || tok != 20 || cost != 20 {
		t.Fatalf("Usage = (%d, %d, %d), want (2, 20, 20)", steps, tok, cost)
	}
}

func TestMeter_PersistFailureKeepsRAMConsistent(t *testing.T) {
	persistErr := errors.New("disk full")
	failNext := true

	m := NewMeter(Quota{
		MaxSteps:      5,
		MaxTokens:     1000,
		MaxCostMicros: 1000,
		MaxWallTime:   time.Minute,
		MaxDiskBytes:  1024 * 1024,
	})
	m.SetPersistHook(func(ev MeterEvent) error {
		if failNext {
			return persistErr
		}
		return nil
	})

	// Failing Reserve must not mutate steps/tokens/cost or mark stepID admitted.
	if _, err := m.Reserve("step-1", 200, 300); !errors.Is(err, persistErr) {
		t.Fatalf("Reserve err = %v, want %v", err, persistErr)
	}
	steps, _, tok, _, cost, _ := m.Usage()
	if steps != 0 || tok != 0 || cost != 0 {
		t.Fatalf("Usage mutated after failed Reserve: (%d, %d, %d)", steps, tok, cost)
	}

	// Retry Reserve after persistence recovers must admit (not replay).
	failNext = false
	replayed, err := m.Reserve("step-1", 200, 300)
	if err != nil || replayed {
		t.Fatalf("Reserve retry = (%v, %v), want (false, nil)", replayed, err)
	}

	// Failing Settle must leave reservation charged in RAM (no phantom refund).
	failNext = true
	if err := m.Settle("step-1", 50, 60, 128); !errors.Is(err, persistErr) {
		t.Fatalf("Settle err = %v, want %v", err, persistErr)
	}
	steps, _, tok, _, cost, _ = m.Usage()
	if steps != 1 || tok != 200 || cost != 300 {
		t.Fatalf("Usage after failed Settle = (%d, %d, %d), want (1, 200, 300)", steps, tok, cost)
	}

	// Retrying Settle succeeds and applies actual usage.
	failNext = false
	if err := m.Settle("step-1", 50, 60, 128); err != nil {
		t.Fatalf("Settle retry failed: %v", err)
	}
	steps, _, tok, _, cost, _ = m.Usage()
	if steps != 1 || tok != 50 || cost != 60 {
		t.Fatalf("Usage after Settle retry = (%d, %d, %d), want (1, 50, 60)", steps, tok, cost)
	}
}

func TestMeter_ReplayRestoresStateAnonSeqAndImmutableDeadline(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	started := now
	deadline := now.Add(30 * time.Second)
	clock := func() time.Time { return now }

	m := NewMeterAt(Quota{
		MaxSteps:      5,
		MaxTokens:     1000,
		MaxCostMicros: 1000,
		MaxWallTime:   30 * time.Second,
		MaxDiskBytes:  1024 * 1024,
	}, started, deadline, clock)

	if err := m.ReplayReserve("__anon:7:1:b1", 1, 200, 300); err != nil {
		t.Fatalf("ReplayReserve 1 failed: %v", err)
	}
	if err := m.ReplaySettle("__anon:7:1:b1", 100, 150, 64); err != nil {
		t.Fatalf("ReplaySettle failed: %v", err)
	}
	// Leave second reservation unsettled.
	if err := m.ReplayReserve("step-unsettled", 1, 400, 500); err != nil {
		t.Fatalf("ReplayReserve 2 failed: %v", err)
	}

	// NextAnonStepID must advance past seq 7.
	nextID := m.NextAnonStepID("b1", 1)
	if nextID != "__anon:8:1:b1" {
		t.Fatalf("NextAnonStepID = %q, want %q", nextID, "__anon:8:1:b1")
	}

	// Already-admitted stepIDs must replay idempotently.
	if replayed, err := m.Reserve("step-unsettled", 400, 500); err != nil || !replayed {
		t.Fatalf("Reserve(step-unsettled) = (%v, %v), want (true, nil)", replayed, err)
	}

	// Settled + unsettled reservation totals must both be reflected.
	steps, _, tok, _, cost, _ := m.Usage()
	if steps != 2 || tok != 500 || cost != 650 {
		t.Fatalf("Usage after replay = (%d, %d, %d), want (2, 500, 650)", steps, tok, cost)
	}

	// Immutable deadline is enforced against UTC wall clock.
	if !m.Deadline().Equal(deadline) {
		t.Fatalf("Deadline = %v, want %v", m.Deadline(), deadline)
	}
	now = deadline.Add(time.Second)
	if err := m.CheckWallClock(); !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("CheckWallClock past deadline = %v, want ErrQuotaExhausted", err)
	}

	// ReplayHalt restores halted state on a fresh meter.
	m2 := NewMeterAt(Quota{MaxSteps: 5, MaxTokens: 1000, MaxCostMicros: 1000, MaxWallTime: time.Minute, MaxDiskBytes: 1024}, started, deadline, clock)
	m2.ReplayHalt("disk delta exceeded")
	if halted, reason := m2.Halted(); !halted || reason != "disk delta exceeded" {
		t.Fatalf("Halted = (%v, %q), want (true, %q)", halted, reason, "disk delta exceeded")
	}
	if _, err := m2.Reserve("after-halt", 1, 1); !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("Reserve after ReplayHalt = %v, want ErrQuotaExhausted", err)
	}
}

func TestMeter_NewMeterAtStripsMonotonicClockAndUsesWallClock(t *testing.T) {
	startedWithMono := time.Now()
	cur := startedWithMono
	clock := func() time.Time { return cur }

	m := NewMeterAt(Quota{
		MaxSteps:      4,
		MaxTokens:     1000,
		MaxCostMicros: 1000,
		MaxWallTime:   10 * time.Second,
		MaxDiskBytes:  1024 * 1024,
	}, startedWithMono, time.Time{}, clock)

	if m.Deadline().IsZero() {
		t.Fatal("expected non-zero Deadline")
	}
	if m.startedAt.String() != m.startedAt.Round(0).String() {
		t.Fatalf("startedAt retained monotonic reading: %q", m.startedAt.String())
	}
	if m.Deadline().String() != m.Deadline().Round(0).String() {
		t.Fatalf("Deadline retained monotonic reading: %q", m.Deadline().String())
	}

	// Still before deadline on wall clock.
	if err := m.CheckWallClock(); err != nil {
		t.Fatalf("CheckWallClock before deadline = %v, want nil", err)
	}

	// Advance pure UTC wall clock past deadline (even though startedAt originated from time.Now()).
	cur = m.Deadline().Add(time.Millisecond)
	if err := m.CheckWallClock(); !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("CheckWallClock past wall-clock deadline = %v, want ErrQuotaExhausted", err)
	}

	// Also verify explicit deadline from time.Now() has monotonic reading stripped.
	explicitDeadline := time.Now().Add(5 * time.Second)
	cur2 := startedWithMono
	m2 := NewMeterAt(Quota{
		MaxSteps:      4,
		MaxTokens:     1000,
		MaxCostMicros: 1000,
		MaxWallTime:   5 * time.Second,
		MaxDiskBytes:  1024 * 1024,
	}, startedWithMono, explicitDeadline, func() time.Time { return cur2 })
	if m2.Deadline().String() != m2.Deadline().Round(0).String() {
		t.Fatalf("explicit Deadline retained monotonic reading: %q", m2.Deadline().String())
	}
	cur2 = m2.Deadline().Add(time.Millisecond)
	if _, err := m2.Reserve("after-wall-advance", 1, 1); !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("Reserve past wall-clock deadline = %v, want ErrQuotaExhausted", err)
	}
}
