package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sort"
	"sync"
	"time"
)

var (
	ErrApprovalNotFound = errors.New("approval request not found or already resolved")
	ErrApprovalDenied   = errors.New("egress request denied by operator")
	ErrApprovalTimeout  = errors.New("egress approval timed out")
)

// ApprovalRequest represents a live blocked outbound request waiting for operator decision.
type ApprovalRequest struct {
	ID         string    `json:"id"`
	SessionID  string    `json:"sessionID"`
	Method     string    `json:"method"`
	TargetHost string    `json:"targetHost"`
	TargetPath string    `json:"targetPath"`
	Reason     string    `json:"reason"`
	CreatedAt  time.Time `json:"createdAt"`
}

type pendingApproval struct {
	scopeKey string
	req      ApprovalRequest
	ch       chan bool
}

// ApprovalBroker coordinates real-time human-in-the-loop decisions for non-allowlisted egress.
type ApprovalBroker struct {
	Timeout time.Duration

	mu      sync.Mutex
	pending map[string]*pendingApproval
}

// NewApprovalBroker creates a broker with a default 60-second operator response window.
func NewApprovalBroker(timeout time.Duration) *ApprovalBroker {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	return &ApprovalBroker{
		Timeout: timeout,
		pending: make(map[string]*pendingApproval),
	}
}

// Request blocks the caller until an operator approves/denies the request or timeout expires.
func (b *ApprovalBroker) Request(ctx context.Context, sessionID, method, host, path, reason string) (bool, error) {
	return b.RequestWithScope(ctx, sessionID, sessionID, method, host, path, reason)
}

// RequestWithScope blocks the caller until an operator approves/denies the request or timeout expires,
// tagging the pending hold with scopeKey for isolated cancellation while preserving sessionID in ApprovalRequest.
func (b *ApprovalBroker) RequestWithScope(ctx context.Context, scopeKey, sessionID, method, host, path, reason string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if scopeKey == "" {
		scopeKey = sessionID
	}
	id := "apr-" + randHex(5)
	pa := &pendingApproval{
		scopeKey: scopeKey,
		req: ApprovalRequest{
			ID:         id,
			SessionID:  sessionID,
			Method:     method,
			TargetHost: host,
			TargetPath: path,
			Reason:     reason,
			CreatedAt:  time.Now().UTC(),
		},
		ch: make(chan bool, 1),
	}

	b.mu.Lock()
	b.pending[id] = pa
	b.mu.Unlock()

	defer func() {
		b.mu.Lock()
		delete(b.pending, id)
		b.mu.Unlock()
	}()

	timer := time.NewTimer(b.Timeout)
	defer timer.Stop()

	select {
	case allow := <-pa.ch:
		if !allow {
			return false, ErrApprovalDenied
		}
		return true, nil
	case <-timer.C:
		return false, ErrApprovalTimeout
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// Pending returns all currently waiting approval requests sorted oldest-first.
func (b *ApprovalBroker) Pending() []ApprovalRequest {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]ApprovalRequest, 0, len(b.pending))
	for _, p := range b.pending {
		out = append(out, p.req)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// Decide resolves a pending approval request immediately.
func (b *ApprovalBroker) Decide(id string, allow bool) error {
	b.mu.Lock()
	pa, ok := b.pending[id]
	if ok {
		delete(b.pending, id)
	}
	b.mu.Unlock()
	if !ok {
		return ErrApprovalNotFound
	}
	select {
	case pa.ch <- allow:
	default:
	}
	return nil
}

// CancelScope removes and denies all pending approval requests matching scopeKey,
// immediately unblocking any waiting RequestWithScope calls without affecting other scopes.
func (b *ApprovalBroker) CancelScope(scopeKey string) int {
	if scopeKey == "" {
		return 0
	}
	b.mu.Lock()
	var canceled []*pendingApproval
	for id, p := range b.pending {
		if p.scopeKey == scopeKey {
			canceled = append(canceled, p)
			delete(b.pending, id)
		}
	}
	b.mu.Unlock()
	for _, p := range canceled {
		select {
		case p.ch <- false:
		default:
		}
	}
	return len(canceled)
}

// CancelSession removes and denies all pending approval requests for sessionID,
// immediately unblocking any waiting Request calls.
func (b *ApprovalBroker) CancelSession(sessionID string) int {
	if sessionID == "" {
		return 0
	}
	b.mu.Lock()
	var canceled []*pendingApproval
	for id, p := range b.pending {
		if p.req.SessionID == sessionID {
			canceled = append(canceled, p)
			delete(b.pending, id)
		}
	}
	b.mu.Unlock()
	for _, p := range canceled {
		select {
		case p.ch <- false:
		default:
		}
	}
	return len(canceled)
}

func randHex(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}
