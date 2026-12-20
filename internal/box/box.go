package box

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrQuotaExhausted = errors.New("box: hard physical quota exhausted (halted to bottom state ⊥)")
	ErrBoxFrozen      = errors.New("box: instance is frozen in 46ms Snap state")
	ErrBoxHalted      = errors.New("box: instance permanently halted")
	ErrUnisolatedFS   = errors.New("box: refusing untrusted execution without isolated filesystem root (use MicroVM or opt-in test mode)")
)

// Kind identifies the execution driver tier.
type Kind string

const (
	KindContainer Kind = "container"
	KindMicroVM   Kind = "vm"
	KindRemote    Kind = "remote"
)

// Quota specifies the 4D physical hard budget enforced by Core on every Box (Axiom 2).
type Quota struct {
	MaxSteps      int           `json:"max_steps"`
	MaxTokens     int           `json:"max_tokens"`
	MaxCostMicros int64         `json:"max_cost_micros"` // USD micro-dollars (1e-6 USD)
	MaxWallTime   time.Duration `json:"max_wall_time"`
	MaxDiskBytes  int64         `json:"max_disk_bytes"`
}

// DefaultQuota returns a conservative non-infinite physical quota so no Box is ever unbounded.
func DefaultQuota() Quota {
	return Quota{
		MaxSteps:      32,
		MaxTokens:     128_000,
		MaxCostMicros: 1_000_000, // $1.00
		MaxWallTime:   5 * time.Minute,
		MaxDiskBytes:  256 * 1024 * 1024, // 256 MiB
	}
}

// NormalizeQuota fills non-positive quota fields with DefaultQuota bounds.
func NormalizeQuota(q Quota) Quota {
	def := DefaultQuota()
	if q.MaxSteps <= 0 {
		q.MaxSteps = def.MaxSteps
	}
	if q.MaxTokens <= 0 {
		q.MaxTokens = def.MaxTokens
	}
	if q.MaxCostMicros <= 0 {
		q.MaxCostMicros = def.MaxCostMicros
	}
	if q.MaxWallTime <= 0 {
		q.MaxWallTime = def.MaxWallTime
	}
	if q.MaxDiskBytes <= 0 {
		q.MaxDiskBytes = def.MaxDiskBytes
	}
	return q
}

// MeterEvent describes one durable budget state transition emitted by Meter.
type MeterEvent struct {
	Op         string // "reserve", "settle", "consume", "halt"
	StepID     string
	Steps      int
	Tokens     int
	CostMicros int64
	DiskBytes  int64
	HaltReason string
}

// MeterPersistFunc durably persists a MeterEvent before in-memory state advances.
type MeterPersistFunc func(MeterEvent) error

type quotaReservation struct {
	tokens     int
	costMicros int64
}

// Meter tracks resource dissipation inside a Box and trips an irreversible ⊥ fuse upon exhaustion.
type Meter struct {
	mu             sync.Mutex
	limit          Quota
	startedAt      time.Time
	deadline       time.Time
	now            func() time.Time
	persistHook    MeterPersistFunc
	stepsUsed      int
	tokensUsed     int
	costMicros     int64
	reservedTokens int
	reservedCost   int64
	reservations   map[string]quotaReservation
	admittedSteps  map[string]bool
	anonSeq        uint64
	diskBytes      int64
	halted         bool
	haltReason     string
}

func exceedsIntCap(used, reserved, add, limit int) bool {
	if used < 0 || reserved < 0 || add < 0 || limit < 0 {
		return true
	}
	rem := limit - used
	if rem < 0 || reserved > rem {
		return true
	}
	return add > rem-reserved
}

func exceedsInt64Cap(used, reserved, add, limit int64) bool {
	if used < 0 || reserved < 0 || add < 0 || limit < 0 {
		return true
	}
	rem := limit - used
	if rem < 0 || reserved > rem {
		return true
	}
	return add > rem-reserved
}

// NewMeter creates a bounded dissipation meter from q (zero fields fall back to DefaultQuota).
func NewMeter(q Quota) *Meter {
	return NewMeterAt(q, time.Now().UTC(), time.Time{}, nil)
}

// NewMeterAt creates a bounded dissipation meter with an explicit start time, immutable UTC deadline, and clock.
func NewMeterAt(q Quota, startedAt, deadline time.Time, clock func() time.Time) *Meter {
	q = NormalizeQuota(q)
	if clock == nil {
		clock = func() time.Time { return time.Now().Round(0).UTC() }
	}
	if startedAt.IsZero() {
		startedAt = clock().Round(0).UTC()
	} else {
		startedAt = startedAt.Round(0).UTC()
	}
	if deadline.IsZero() {
		deadline = startedAt.Add(q.MaxWallTime).Round(0).UTC()
	} else {
		deadline = deadline.Round(0).UTC()
	}
	return &Meter{
		limit:         q,
		startedAt:     startedAt,
		deadline:      deadline,
		now:           clock,
		reservations:  make(map[string]quotaReservation),
		admittedSteps: make(map[string]bool),
	}
}

// SetPersistHook installs the durability callback invoked under m.mu before mutating budget state.
func (m *Meter) SetPersistHook(fn MeterPersistFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.persistHook = fn
}

func (m *Meter) nowUTC() time.Time {
	if m.now != nil {
		return m.now().Round(0).UTC()
	}
	return time.Now().Round(0).UTC()
}

func (m *Meter) deadlineExpiredLocked(now time.Time) bool {
	return now.Round(0).UTC().After(m.deadline.Round(0).UTC())
}

func (m *Meter) persistLocked(ev MeterEvent) error {
	if m.persistHook == nil {
		return nil
	}
	return m.persistHook(ev)
}

func (m *Meter) tripAndPersistLocked(reason string) error {
	m.trip(reason)
	if err := m.persistLocked(MeterEvent{
		Op:         "halt",
		HaltReason: reason,
	}); err != nil {
		return fmt.Errorf("%w: %s (persist halt: %w)", ErrQuotaExhausted, reason, err)
	}
	return fmt.Errorf("%w: %s", ErrQuotaExhausted, reason)
}

// Reserve atomically admits one step and reserves worst-case tokens and cost before execution (A2).
// Replaying an already-admitted non-empty stepID returns (true, nil) without charging again.
func (m *Meter) Reserve(stepID string, tokens int, costMicros int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.reservations == nil {
		m.reservations = make(map[string]quotaReservation)
	}
	if m.admittedSteps == nil {
		m.admittedSteps = make(map[string]bool)
	}
	if stepID != "" && m.admittedSteps[stepID] {
		return true, nil
	}
	if m.halted {
		return false, fmt.Errorf("%w: %s", ErrQuotaExhausted, m.haltReason)
	}
	if tokens < 0 || costMicros < 0 {
		return false, errors.New("box: negative quota reservation")
	}

	now := m.nowUTC()
	var tripReason string
	switch {
	case m.deadlineExpiredLocked(now):
		tripReason = fmt.Sprintf("wall time %s > max %s", now.Sub(m.startedAt), m.limit.MaxWallTime)
	case exceedsIntCap(m.stepsUsed, 0, 1, m.limit.MaxSteps):
		tripReason = fmt.Sprintf("steps %d + 1 > max %d", m.stepsUsed, m.limit.MaxSteps)
	case exceedsIntCap(m.tokensUsed, m.reservedTokens, tokens, m.limit.MaxTokens):
		tripReason = fmt.Sprintf("tokens %d + %d + %d > max %d", m.tokensUsed, m.reservedTokens, tokens, m.limit.MaxTokens)
	case exceedsInt64Cap(m.costMicros, m.reservedCost, costMicros, m.limit.MaxCostMicros):
		tripReason = fmt.Sprintf("cost %d + %d + %d micros > max %d", m.costMicros, m.reservedCost, costMicros, m.limit.MaxCostMicros)
	}
	if tripReason != "" {
		return false, m.tripAndPersistLocked(tripReason)
	}

	if err := m.persistLocked(MeterEvent{
		Op:         "reserve",
		StepID:     stepID,
		Steps:      1,
		Tokens:     tokens,
		CostMicros: costMicros,
	}); err != nil {
		return false, err
	}

	m.stepsUsed++
	m.reservedTokens += tokens
	m.reservedCost += costMicros
	if stepID != "" {
		m.admittedSteps[stepID] = true
		m.reservations[stepID] = quotaReservation{tokens: tokens, costMicros: costMicros}
	}
	return false, nil
}

// Settle replaces an active reservation with verified actual usage (actual <= reserved, A2).
// Unsettled reservations remain charged in reservedTokens/reservedCost.
func (m *Meter) Settle(stepID string, actualTokens int, actualCostMicros, diskBytes int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	r, ok := m.reservations[stepID]
	if !ok {
		return fmt.Errorf("box: reservation %q not active", stepID)
	}
	if actualTokens < 0 || actualCostMicros < 0 || diskBytes < 0 {
		return errors.New("box: negative settlement usage")
	}
	if actualTokens > r.tokens || actualCostMicros > r.costMicros {
		return m.tripAndPersistLocked(fmt.Sprintf("settlement overrun for %s: actual (%d tok, %d micros) > reserved (%d tok, %d micros)",
			stepID, actualTokens, actualCostMicros, r.tokens, r.costMicros))
	}
	nextDisk := m.diskBytes
	if diskBytes > nextDisk {
		nextDisk = diskBytes
	}
	if nextDisk > m.limit.MaxDiskBytes {
		return m.tripAndPersistLocked(fmt.Sprintf("disk delta %d > max %d", nextDisk, m.limit.MaxDiskBytes))
	}

	if err := m.persistLocked(MeterEvent{
		Op:         "settle",
		StepID:     stepID,
		Tokens:     actualTokens,
		CostMicros: actualCostMicros,
		DiskBytes:  diskBytes,
	}); err != nil {
		return err
	}

	delete(m.reservations, stepID)
	m.reservedTokens -= r.tokens
	m.reservedCost -= r.costMicros
	m.tokensUsed += actualTokens
	m.costMicros += actualCostMicros
	m.diskBytes = nextDisk
	return nil
}

// Consume deducts strictly positive step dissipation (≥ 1 step) and trips ⊥ if any dimension overflows (A2).
func (m *Meter) Consume(steps, tokens int, costMicros, diskBytes int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.halted {
		return fmt.Errorf("%w: %s", ErrQuotaExhausted, m.haltReason)
	}
	if tokens < 0 || costMicros < 0 || diskBytes < 0 {
		return errors.New("box: negative quota consumption")
	}
	if steps <= 0 {
		steps = 1
	}
	nextDisk := m.diskBytes
	if diskBytes > nextDisk {
		nextDisk = diskBytes
	}
	now := m.nowUTC()

	var tripReason string
	switch {
	case exceedsIntCap(m.stepsUsed, 0, steps, m.limit.MaxSteps):
		tripReason = fmt.Sprintf("steps %d + %d > max %d", m.stepsUsed, steps, m.limit.MaxSteps)
	case exceedsIntCap(m.tokensUsed, m.reservedTokens, tokens, m.limit.MaxTokens):
		tripReason = fmt.Sprintf("tokens %d + %d + %d > max %d", m.tokensUsed, m.reservedTokens, tokens, m.limit.MaxTokens)
	case exceedsInt64Cap(m.costMicros, m.reservedCost, costMicros, m.limit.MaxCostMicros):
		tripReason = fmt.Sprintf("cost %d + %d + %d micros > max %d", m.costMicros, m.reservedCost, costMicros, m.limit.MaxCostMicros)
	case m.deadlineExpiredLocked(now):
		tripReason = fmt.Sprintf("wall time %s > max %s", now.Sub(m.startedAt), m.limit.MaxWallTime)
	case nextDisk > m.limit.MaxDiskBytes:
		tripReason = fmt.Sprintf("disk delta %d > max %d", nextDisk, m.limit.MaxDiskBytes)
	}
	if tripReason != "" {
		return m.tripAndPersistLocked(tripReason)
	}

	if err := m.persistLocked(MeterEvent{
		Op:         "consume",
		Steps:      steps,
		Tokens:     tokens,
		CostMicros: costMicros,
		DiskBytes:  diskBytes,
	}); err != nil {
		return err
	}

	m.stepsUsed += steps
	m.tokensUsed += tokens
	m.costMicros += costMicros
	m.diskBytes = nextDisk
	return nil
}

func (m *Meter) observeAnonStepLocked(stepID string) {
	if !strings.HasPrefix(stepID, "__anon:") {
		return
	}
	rest := stepID[len("__anon:"):]
	idx := strings.IndexByte(rest, ':')
	if idx <= 0 {
		return
	}
	if seq, err := strconv.ParseUint(rest[:idx], 10, 64); err == nil && seq > m.anonSeq {
		m.anonSeq = seq
	}
}

// ReplayReserve reconstructs a persisted reservation without invoking the persistence hook.
func (m *Meter) ReplayReserve(stepID string, steps, tokens int, costMicros int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.reservations == nil {
		m.reservations = make(map[string]quotaReservation)
	}
	if m.admittedSteps == nil {
		m.admittedSteps = make(map[string]bool)
	}
	if steps <= 0 || tokens < 0 || costMicros < 0 {
		return errors.New("box: invalid replay reserve arguments")
	}
	if stepID != "" && m.admittedSteps[stepID] {
		return fmt.Errorf("box: duplicate replay reserve for step %q", stepID)
	}
	if exceedsIntCap(m.stepsUsed, 0, steps, m.limit.MaxSteps) ||
		exceedsIntCap(m.tokensUsed, m.reservedTokens, tokens, m.limit.MaxTokens) ||
		exceedsInt64Cap(m.costMicros, m.reservedCost, costMicros, m.limit.MaxCostMicros) {
		return errors.New("box: replay reserve exceeds quota limits")
	}

	m.stepsUsed += steps
	m.reservedTokens += tokens
	m.reservedCost += costMicros
	if stepID != "" {
		m.admittedSteps[stepID] = true
		m.reservations[stepID] = quotaReservation{tokens: tokens, costMicros: costMicros}
		m.observeAnonStepLocked(stepID)
	}
	return nil
}

// ReplaySettle reconstructs a persisted settlement without invoking the persistence hook.
func (m *Meter) ReplaySettle(stepID string, actualTokens int, actualCostMicros, diskBytes int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if stepID == "" || actualTokens < 0 || actualCostMicros < 0 || diskBytes < 0 {
		return errors.New("box: invalid replay settle arguments")
	}
	r, ok := m.reservations[stepID]
	if !ok {
		return fmt.Errorf("box: replay settle for unknown reservation %q", stepID)
	}
	if actualTokens > r.tokens || actualCostMicros > r.costMicros {
		return fmt.Errorf("box: replay settle overrun for step %q", stepID)
	}
	nextDisk := m.diskBytes
	if diskBytes > nextDisk {
		nextDisk = diskBytes
	}
	if nextDisk > m.limit.MaxDiskBytes {
		return errors.New("box: replay settle exceeds disk limit")
	}

	delete(m.reservations, stepID)
	m.reservedTokens -= r.tokens
	m.reservedCost -= r.costMicros
	m.tokensUsed += actualTokens
	m.costMicros += actualCostMicros
	m.diskBytes = nextDisk
	return nil
}

// ReplayConsume reconstructs a persisted direct consumption without invoking the persistence hook.
func (m *Meter) ReplayConsume(steps, tokens int, costMicros, diskBytes int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if steps <= 0 || tokens < 0 || costMicros < 0 || diskBytes < 0 {
		return errors.New("box: invalid replay consume arguments")
	}
	nextDisk := m.diskBytes
	if diskBytes > nextDisk {
		nextDisk = diskBytes
	}
	if exceedsIntCap(m.stepsUsed, 0, steps, m.limit.MaxSteps) ||
		exceedsIntCap(m.tokensUsed, m.reservedTokens, tokens, m.limit.MaxTokens) ||
		exceedsInt64Cap(m.costMicros, m.reservedCost, costMicros, m.limit.MaxCostMicros) ||
		nextDisk > m.limit.MaxDiskBytes {
		return errors.New("box: replay consume exceeds quota limits")
	}

	m.stepsUsed += steps
	m.tokensUsed += tokens
	m.costMicros += costMicros
	m.diskBytes = nextDisk
	return nil
}

// ReplayHalt reconstructs a persisted halt state without invoking the persistence hook.
func (m *Meter) ReplayHalt(reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if reason == "" {
		reason = "halted"
	}
	m.trip(reason)
}

// NextAnonStepID allocates a unique meter-scoped anonymous step ID that cannot collide
// with any previously admitted step on this Meter.
func (m *Meter) NextAnonStepID(branchID string, branchGen uint64) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	for {
		m.anonSeq++
		key := fmt.Sprintf("__anon:%d:%d:%s", m.anonSeq, branchGen, branchID)
		if !m.admittedSteps[key] {
			return key
		}
	}
}

// MaxDiskBytes returns the configured disk delta limit.
func (m *Meter) MaxDiskBytes() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.limit.MaxDiskBytes
}

// Halted reports whether the Box has collapsed to the absorbing failure state ⊥.
func (m *Meter) Halted() (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.halted, m.haltReason
}

// Usage returns settled + reserved usage and maximum bounds for .aios/memory/budget.json.
func (m *Meter) Usage() (stepsUsed, maxSteps, tokensUsed, maxTokens int, costUsed, maxCost int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stepsUsed, m.limit.MaxSteps, m.tokensUsed + m.reservedTokens, m.limit.MaxTokens, m.costMicros + m.reservedCost, m.limit.MaxCostMicros
}

// Deadline returns the absolute wall-clock cutoff for this meter.
func (m *Meter) Deadline() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.deadline
}

// CheckWallClock verifies whether the wall-clock quota expired during execution and trips ⊥ if so.
func (m *Meter) CheckWallClock() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.halted {
		return fmt.Errorf("%w: %s", ErrQuotaExhausted, m.haltReason)
	}
	if now := m.nowUTC(); m.deadlineExpiredLocked(now) {
		return m.tripAndPersistLocked(fmt.Sprintf("wall time %s > max %s", now.Sub(m.startedAt), m.limit.MaxWallTime))
	}
	return nil
}

func (m *Meter) trip(reason string) {
	m.halted = true
	m.haltReason = reason
}

// Spec configures a disposable Box instance.
type Spec struct {
	ID             string
	BranchGen      uint64
	ImageName      string // Sealed read-only Tree.Image layer name (e.g., "pi-agent", "dev-alpine")
	WorkDir        string
	GateURL        string // e.g., "http://127.0.0.1:8080"
	GateToken      string // Optional per-Box loopback Gate proxy session credential
	HighRisk       bool   // Selects MicroVM over Container when available
	Quota          Quota
	ExtraEnv       map[string]string
	TaintWatermark func(boxID string) int // Per-Spine live Gate taint watermark callback
}

// PhantomEnv constructs the strictly secret-free environment variables for tools like Claude Code and Codex.
func PhantomEnv(gateURL string, extra map[string]string) []string {
	return PhantomEnvForBox(gateURL, "", extra)
}

// PhantomEnvForBox constructs strictly secret-free environment variables for a Box.
// When gateToken is non-empty, HTTP_PROXY carries Basic proxy credentials and reverse-proxy
// base URLs are scoped under /box/<token> so the shared loopback Gate proxy attributes
// egress and taint strictly to this Box session.
func PhantomEnvForBox(gateURL, gateToken string, extra map[string]string) []string {
	gateURL = strings.TrimRight(strings.TrimSpace(gateURL), "/")
	if gateURL == "" {
		gateURL = "http://127.0.0.1:8080"
	}
	gateToken = strings.TrimSpace(gateToken)
	proxyURL := gateURL
	scopedBase := gateURL
	if gateToken != "" {
		if parsed, err := url.Parse(gateURL); err == nil && parsed.Host != "" {
			parsed.User = url.UserPassword("bole", gateToken)
			proxyURL = strings.TrimRight(parsed.String(), "/")
		}
		scopedBase = gateURL + "/box/" + gateToken
	}
	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/tmp",
		"HTTP_PROXY=" + proxyURL,
		"http_proxy=" + proxyURL,
		"NO_PROXY=127.0.0.1,localhost",
		"BOLE_GATE=" + scopedBase,
		"AIOS_MEMORY_DIR=.aios/memory",
		"ANTHROPIC_BASE_URL=" + scopedBase + "/https/api.anthropic.com",
		"ANTHROPIC_AUTH_TOKEN=PHANTOM_CLAUDE",
		"OPENAI_BASE_URL=" + scopedBase + "/https/api.openai.com/v1",
		"OPENAI_API_KEY=PHANTOM_LLM_KEY",
		"DEEPSEEK_BASE_URL=" + scopedBase + "/https/api.deepseek.com/v1",
		"DEEPSEEK_API_KEY=PHANTOM_DEEPSEEK_KEY",
	}
	if gateToken != "" {
		env = append(env, "BOLE_GATE_TOKEN="+gateToken)
	}
	for k, v := range extra {
		env = append(env, k+"="+v)
	}
	return env
}

// Driver abstracts Container, MicroVM, and Remote execution backends behind a single OS interface.
type Driver interface {
	Kind() Kind
	Exec(ctx context.Context, spec Spec, command string, out io.Writer) error
	Freeze(ctx context.Context, boxID, snapDir string) error
	Wake(ctx context.Context, boxID, snapDir string) error
	Destroy(ctx context.Context, boxID string) error
}

// SelectDriver implements fail-closed driver tier selection:
// highRisk workloads REQUIRE hardware vmDriver (never silently downgraded to host-FS Container).
func SelectDriver(highRisk bool, vmDriver, containerDriver Driver) Driver {
	if highRisk {
		return vmDriver
	}
	if containerDriver != nil {
		return containerDriver
	}
	return vmDriver
}

// Instance binds a Box branch to its Quota Meter, Driver, and Freeze/Halt state.
type Instance struct {
	Spec   Spec
	Meter  *Meter
	Driver Driver

	mu        sync.Mutex
	frozen    bool
	snap      string
	readSet   map[string]struct{}
	readKnown bool
}

// NewInstance creates a quota-guarded Box instance with its own fresh Meter.
func NewInstance(spec Spec, driver Driver) *Instance {
	return NewInstanceWithMeter(spec, driver, NewMeter(spec.Quota))
}

// NewInstanceWithMeter creates a Box sharing an existing Goal-level Meter so handoffs cannot reset budget.
func NewInstanceWithMeter(spec Spec, driver Driver, meter *Meter) *Instance {
	if meter == nil {
		meter = NewMeter(spec.Quota)
	}
	return &Instance{
		Spec:      spec,
		Meter:     meter,
		Driver:    driver,
		readSet:   make(map[string]struct{}),
		readKnown: canTrackReads(driver),
	}
}

// Step runs one bounded command inside the Box using Reserve/Settle accounting (A2).
func (b *Instance) Step(ctx context.Context, command string, estTokens int, estCostMicros int64) (string, error) {
	return b.StepWithID(ctx, "", command, estTokens, estCostMicros)
}

// StepWithID reserves worst-case quota for stepID before Exec and settles on clean completion.
// If Exec panics or disconnects (context canceled/deadline exceeded), the reservation remains charged.
func (b *Instance) StepWithID(ctx context.Context, stepID, command string, reserveTokens int, reserveCost int64) (string, error) {
	b.mu.Lock()
	if b.frozen {
		b.mu.Unlock()
		return "", ErrBoxFrozen
	}
	b.mu.Unlock()

	resKey := stepID
	if resKey == "" {
		resKey = b.Meter.NextAnonStepID(b.Spec.ID, b.Spec.BranchGen)
	}

	maxDisk := b.Meter.MaxDiskBytes()
	if preDisk := measureDirBytes(b.Spec.WorkDir); preDisk > maxDisk {
		_ = b.Meter.Consume(0, 0, 0, preDisk)
		_ = b.Driver.Destroy(ctx, b.Spec.ID)
		return "", fmt.Errorf("%w: disk delta %d > max %d", ErrQuotaExhausted, preDisk, maxDisk)
	}

	replayed, err := b.Meter.Reserve(resKey, reserveTokens, reserveCost)
	if err != nil {
		_ = b.Driver.Destroy(ctx, b.Spec.ID)
		return "", err
	}
	if replayed {
		return "", nil
	}

	stepCtx, cancel := context.WithDeadline(ctx, b.Meter.Deadline())
	defer cancel()

	b.mu.Lock()
	trackReads := b.readKnown && canTrackReads(b.Driver)
	if !canTrackReads(b.Driver) {
		b.readKnown = false
		b.readSet = nil
	}
	b.mu.Unlock()

	var tracker *workspaceReadTracker
	if trackReads {
		tracker = startWorkspaceReadTracker(b.Spec.WorkDir)
	}

	var buf bytes.Buffer
	err = b.Driver.Exec(stepCtx, b.Spec, command, &buf)
	if tracker != nil {
		stepReads, stepKnown := tracker.Stop()
		b.mu.Lock()
		if !stepKnown {
			b.readKnown = false
			b.readSet = nil
		} else if b.readKnown {
			if b.readSet == nil {
				b.readSet = make(map[string]struct{}, len(stepReads))
			}
			for _, p := range stepReads {
				b.readSet[p] = struct{}{}
			}
		}
		b.mu.Unlock()
	}
	if wallErr := b.Meter.CheckWallClock(); wallErr != nil {
		_ = b.Driver.Destroy(context.Background(), b.Spec.ID)
		return buf.String(), wallErr
	}
	if stepCtx.Err() != nil {
		// Disconnected or canceled with unknown actual cost: keep reservation charged.
		return buf.String(), err
	}

	postDisk := measureDirBytes(b.Spec.WorkDir)
	if settleErr := b.Meter.Settle(resKey, reserveTokens, reserveCost, postDisk); settleErr != nil {
		_ = b.Driver.Destroy(context.Background(), b.Spec.ID)
		return buf.String(), settleErr
	}
	return buf.String(), err
}

// ReadFootprint returns the sorted workspace-relative paths read across all steps
// executed in this Box instance and whether tracking stayed fail-closed intact.
// Returns (nil, false) when read tracking is unsupported, disabled, or poisoned.
func (b *Instance) ReadFootprint() ([]string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.readKnown {
		return nil, false
	}
	out := make([]string, 0, len(b.readSet))
	for p := range b.readSet {
		out = append(out, p)
	}
	sort.Strings(out)
	return out, true
}

// PoisonReadFootprint permanently marks this Box instance's read footprint as unknown (fail-closed).
func (b *Instance) PoisonReadFootprint() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.readKnown = false
	b.readSet = nil
}

// Freeze transitions the Box into 0-CPU/0-RAM Snap state.
func (b *Instance) Freeze(ctx context.Context, snapDir string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.frozen {
		return nil
	}
	if err := b.Driver.Freeze(ctx, b.Spec.ID, snapDir); err != nil {
		return err
	}
	b.frozen = true
	b.snap = snapDir
	return nil
}

// Wake restores the Box from its Snap state.
func (b *Instance) Wake(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.frozen {
		return nil
	}
	if err := b.Driver.Wake(ctx, b.Spec.ID, b.snap); err != nil {
		return err
	}
	b.frozen = false
	return nil
}

// ContainerDriver implements lightweight Tier-2 Linux container execution.
// Axiom 3 / Theorem A:
//   - When RootFSPath is provided on Linux, Exec runs inside isolated mount/PID/net/UTS/IPC namespaces
//     with OverlayFS (or RO bind) + pivot_root + cgroups v2, completely hiding the host filesystem.
//   - Otherwise, Exec fails closed with ErrUnisolatedFS unless AllowHostFS is explicitly opted in (unit tests only).
type ContainerDriver struct {
	RootFSPath   string // Immutable read-only rootfs directory (e.g. /usr/share/aionos/container-rootfs)
	MemoryBytes  int64  // Optional cgroups v2 memory.max cap (default 256 MiB when root)
	MaxPIDs      int    // Optional cgroups v2 pids.max cap (default 64 when root)
	AllowHostFS  bool
	TrackReads   bool // Opt-in read-footprint tracking when AllowHostFS is true (pivot_root mode always tracks automatically)
	ForceUnshare bool
}

func (d *ContainerDriver) Kind() Kind { return KindContainer }

func (d *ContainerDriver) Exec(ctx context.Context, spec Spec, command string, out io.Writer) error {
	if d.RootFSPath != "" {
		return execIsolatedContainer(ctx, d, spec, command, out)
	}
	if !d.AllowHostFS {
		return ErrUnisolatedFS
	}
	var cmd *exec.Cmd
	if runtime.GOOS == "linux" && hasLinuxUnshare() {
		// Isolate network (--net has no eth0, zero internet bypass), PID, and user namespaces.
		cmd = exec.CommandContext(ctx, "unshare", "--user", "--map-root-user", "--net", "--pid", "--fork", "--kill-child", "sh", "-c", command)
	} else if d.ForceUnshare {
		return errors.New("linux unshare unavailable for strict container isolation")
	} else {
		cmd = exec.CommandContext(ctx, "sh", "-c", command)
	}
	configureProcGroup(cmd)
	cmd.Dir = spec.WorkDir
	// Scrub all host environment variables (Axiom 3: zero host secrets leaked into Box).
	cmd.Env = PhantomEnvForBox(spec.GateURL, spec.GateToken, spec.ExtraEnv)
	cmd.Stdout = out
	cmd.Stderr = out
	return cmd.Run()
}

func (d *ContainerDriver) Freeze(_ context.Context, _, snapDir string) error {
	if snapDir != "" {
		return os.MkdirAll(snapDir, 0o700)
	}
	return nil
}

func (d *ContainerDriver) Wake(_ context.Context, _, _ string) error { return nil }

func (d *ContainerDriver) Destroy(_ context.Context, _ string) error { return nil }

func hasLinuxUnshare() bool {
	if _, err := exec.LookPath("unshare"); err != nil {
		return false
	}
	// Quick capability probe: verify unprivileged user+net namespace creation is permitted by kernel sysctl.
	probe := exec.Command("unshare", "--user", "--map-root-user", "--net", "true")
	return probe.Run() == nil
}

func measureDirBytes(dir string) int64 {
	var total int64
	_ = filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total
}
