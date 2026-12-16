package proxy

import (
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultEventRingCapacity is the default bounded capacity of the in-memory Gate audit ring.
	DefaultEventRingCapacity = 1024

	// Allowed structured Gate egress decision values.
	DecisionAllow         = "ALLOW"
	DecisionPhantomInject = "PHANTOM_INJECT"
	DecisionTaintBlock    = "TAINT_BLOCK"
	DecisionHostDeny      = "HOST_DENY"
	DecisionApprovalHold  = "APPROVAL_HOLD"
)

// GateEvent is one structured, secret-free Gate proxy egress audit record.
// It intentionally excludes raw secrets, Authorization/Proxy-Authorization headers,
// query strings, and request/response bodies.
type GateEvent struct {
	Seq        uint64 `json:"seq"`
	Timestamp  string `json:"timestamp"`
	BoxID      string `json:"box_id"`
	Method     string `json:"method"`
	Host       string `json:"host"`
	TaintLevel int    `json:"taint_level"`
	Decision   string `json:"decision"`
	Reason     string `json:"reason"`
}

// EventRing is a thread-safe bounded in-memory ring buffer for Gate egress audit events.
// Sequence numbers are monotonic starting at 1; wrap-around evictions increment Dropped.
type EventRing struct {
	mu      sync.RWMutex
	buf     []GateEvent
	cap     int
	head    int
	count   int
	nextSeq uint64
	dropped uint64
}

// NewEventRing allocates a bounded Gate egress audit ring buffer.
// Non-positive capacity defaults to DefaultEventRingCapacity.
func NewEventRing(capacity int) *EventRing {
	if capacity <= 0 {
		capacity = DefaultEventRingCapacity
	}
	return &EventRing{
		buf:     make([]GateEvent, capacity),
		cap:     capacity,
		nextSeq: 1,
	}
}

// Capacity returns the maximum number of events retained in the ring buffer.
func (r *EventRing) Capacity() int {
	if r == nil {
		return 0
	}
	return r.cap
}

// Record appends ev to the ring buffer, assigning a monotonic sequence number starting at 1
// and UTC RFC3339 timestamp when empty. Returns the assigned sequence number.
func (r *EventRing) Record(ev GateEvent) uint64 {
	if r == nil {
		return 0
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	r.mu.Lock()
	ev.Seq = r.nextSeq
	r.nextSeq++
	if r.count == r.cap {
		r.dropped++
	} else {
		r.count++
	}
	r.buf[r.head] = ev
	r.head = (r.head + 1) % r.cap
	r.mu.Unlock()
	return ev.Seq
}

// Query returns up to limit events in ascending seq order matching seq > sinceSeq and
// optional exact boxID filter, along with the cursor nextSeq and cumulative dropped count.
// The returned slice is always non-nil (serializes as [] in JSON).
func (r *EventRing) Query(sinceSeq uint64, limit int, boxID string) (events []GateEvent, nextSeq uint64, dropped uint64) {
	if r == nil {
		return []GateEvent{}, 0, 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	if limit <= 0 || limit > r.cap {
		limit = r.cap
	}
	dropped = r.dropped
	latestSeq := r.nextSeq - 1
	events = make([]GateEvent, 0)

	start := (r.head - r.count + r.cap) % r.cap
	for i := 0; i < r.count; i++ {
		ev := r.buf[(start+i)%r.cap]
		if ev.Seq <= sinceSeq {
			continue
		}
		if boxID != "" && ev.BoxID != boxID {
			continue
		}
		events = append(events, ev)
		if len(events) >= limit {
			break
		}
	}

	switch {
	case len(events) > 0:
		nextSeq = events[len(events)-1].Seq
	case latestSeq > sinceSeq:
		nextSeq = latestSeq
	default:
		nextSeq = sinceSeq
	}
	return events, nextSeq, dropped
}

func safeAuditHost(u *url.URL) string {
	if u == nil {
		return ""
	}
	h := strings.ToLower(strings.TrimSpace(u.Host))
	if h != "" && validateProxyTargetHost(h) == nil {
		return h
	}
	hn := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if hn != "" && validateProxyTargetHost(hn) == nil {
		return hn
	}
	return ""
}

func safeAuditMethod(method string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if len(m) > 16 {
		m = m[:16]
	}
	var b strings.Builder
	b.Grow(len(m))
	for i := 0; i < len(m); i++ {
		c := m[i]
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	return b.String()
}
