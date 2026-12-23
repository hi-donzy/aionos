package gate

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	aioslog "github.com/hi-donzy/aionos/internal/log"
)

// Taint security levels forming a bounded lattice: Public < Internal < Confidential < LocalOnly.
const (
	TaintPublic       = 0
	TaintInternal     = 1
	TaintConfidential = 2
	TaintLocalOnly    = 3
	// TaintExternal is the default taint level for untrusted external connector content.
	TaintExternal = TaintConfidential
)

var (
	ErrEgressDenied        = errors.New("gate: host not allowlisted")
	ErrTaintClearanceBlock = errors.New("gate: sandbox taint watermark exceeds destination clearance")
	ErrActionCancelled     = errors.New("gate: draft cancelled before Point-A")
	ErrAlreadyAttempted    = errors.New("gate: Point-A already crossed; cannot cancel or blind-retry")
	ErrSlotExhausted       = errors.New("gate: ONCE delivery slot already consumed or unknown in-flight")
	ErrUnknownAction       = errors.New("gate: unknown draft action")
	ErrUnreconciledAttempt = errors.New("gate: unresolved legacy Point-A attempt without slot metadata; release halted pending reconciliation")
	ErrUnauthorizedRelease = errors.New("gate: Point-A release requires verified Judge Proof + Ring Seal permit for this exact action")
	ErrTargetMismatch      = errors.New("gate: draft target does not match payload destination")
	ErrPayloadIntegrity    = errors.New("gate: draft payload SHA-256 mismatch")
	ErrMissingConnector    = errors.New("gate: missing connector")
)

// ReleasePermit binds a specific staged Draft ActionID to verified dual-custody Proof + Seal.
type ReleasePermit struct {
	ActionID       string
	ProposalDigest string
	JudgeID        string
	ProofSigHex    string
	RingID         string
	SealSigHex     string
	PolicyVersion  string
	DisplayDigest  string
}

// Draft represents an intercepted symbolic external write action staged prior to Point-A.
type Draft struct {
	ID             string            `json:"id"`
	Seq            uint64            `json:"seq,omitempty"`
	BoxID          string            `json:"box_id"`
	Connector      string            `json:"connector"` // "http" | "email" | "ssh" | "git" | "github" | "webhook"
	Operation      string            `json:"operation"`
	Target         string            `json:"target"`
	SlotKey        string            `json:"slot_key,omitempty"` // Single-use delivery slot identifier
	IdempotencyKey string            `json:"idempotency_key,omitempty"`
	Payload        []byte            `json:"-"`
	PayloadSHA256  string            `json:"payload_sha256"`
	Metadata       map[string]string `json:"metadata,omitempty"`
	Status         string            `json:"status"` // "DRAFT" | "CANCELLED" | "ATTEMPTED" | "UNKNOWN" | "ACKED"
	Receipt        string            `json:"receipt,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
}

// ConnectorSummary is a redacted, read-only view of a registered Connector.
// It never exposes raw tokens, passwords, private key paths, or usernames.
type ConnectorSummary struct {
	Name             string   `json:"name"`
	Source           string   `json:"source,omitempty"`
	AllowedTargets   []string `json:"allowed_targets,omitempty"`
	AllowedMethods   []string `json:"allowed_methods,omitempty"`
	AllowedBranches  []string `json:"allowed_branches,omitempty"`
	ReadOnlyPrefixes []string `json:"read_only_prefixes,omitempty"`
	HasCredentials   bool     `json:"has_credentials"`
	SMTPHost         string   `json:"smtp_host,omitempty"`
	SMTPPort         int      `json:"smtp_port,omitempty"`
	From             string   `json:"from,omitempty"`
	AuthorName       string   `json:"author_name,omitempty"`
	PublicRepo       bool     `json:"public_repo,omitempty"`
	DefaultTaint     int      `json:"default_taint,omitempty"`
	APIBaseURL       string   `json:"api_base_url,omitempty"`
}

// ConnectorDescriber is an optional interface implemented by Connectors that provide a redacted summary.
type ConnectorDescriber interface {
	Summary() ConnectorSummary
}

// DraftValidator is an optional interface implemented by Connectors that enforce
// connector-specific policy (allowlisted targets/methods/headers/repos) before Point-A.
type DraftValidator interface {
	ValidateDraft(d Draft) error
}

// Connector is the unified capability connector interface for external observations and Point-A sends.
type Connector interface {
	Name() string
	Observe(target string) (data []byte, provenanceSHA256 string, taintLevel int, err error)
	Preview(d Draft) string
	Send(d Draft) (receipt string, err error)
	QueryReceipt(actionID string) (status string, receipt string, err error)
}

// SecretBinding stays strictly inside Gate's host memory (Axiom 3: Mem(Box) ∩ K_real = ∅).
type SecretBinding struct {
	Host         string // Exact allowed upstream origin
	HeaderName   string // e.g., "Authorization" or "x-api-key"
	PhantomToken string // Dummy token visible inside Box (e.g., "PHANTOM_CLAUDE")
	RealValue    string // Full header value injected on wire (e.g., "Bearer sk-..." or raw key)
}

// CachedBlob tracks a SHA-256 content-addressed external file download in Gate.
type CachedBlob struct {
	SHA256     string    `json:"sha256"`
	SourceURL  string    `json:"source_url"`
	TaintLevel int       `json:"taint_level"`
	LocalPath  string    `json:"local_path"`
	CachedAt   time.Time `json:"cached_at"`
}

// Airlock implements Gate: secret vault, monotonic taint high-water mark, CAS download cache, and Point-A Outbox fence.
type Airlock struct {
	mu                 sync.Mutex
	ledger             *aioslog.Ledger
	cacheDir           string
	hostClearance      map[string]int
	secrets            map[string]SecretBinding // key: host + "|" + phantomToken
	boxTaint           map[string]int
	connectors         map[string]Connector
	drafts             map[string]*Draft
	nextDraftSeq       uint64
	usedSlots          map[string]string // slotKey -> actionID holding ONCE permit
	unreconciledLegacy bool              // true if ledger holds an older unresolved ATTEMPTED record without slot metadata
	cacheIndex         map[string]CachedBlob
	// VerifyPermit, when set by Core, cryptographically confirms that actionID belongs to a Judge-verified & Ring-sealed proposal (Axiom 6.1).
	VerifyPermit func(actionID string, permit ReleasePermit) error
}

// New creates a Gate airlock backed by durable Log and replays all Point-A entries on startup (Axiom 6.3).
func New(ledger *aioslog.Ledger, cacheDir string) (*Airlock, error) {
	if cacheDir != "" {
		if err := os.MkdirAll(cacheDir, 0o700); err != nil {
			return nil, fmt.Errorf("create gate cache dir: %w", err)
		}
	}
	g := &Airlock{
		ledger:        ledger,
		cacheDir:      cacheDir,
		hostClearance: make(map[string]int),
		secrets:       make(map[string]SecretBinding),
		boxTaint:      make(map[string]int),
		connectors:    make(map[string]Connector),
		drafts:        make(map[string]*Draft),
		nextDraftSeq:  1,
		usedSlots:     make(map[string]string),
		cacheIndex:    make(map[string]CachedBlob),
	}
	if ledger != nil {
		g.recoverFromLedger(ledger.List())
	}
	return g, nil
}

// recoverFromLedger reconstructs COMMITTED pending obligations, Point-A ownership,
// and locks unresolved ATTEMPTED actions to UNKNOWN on restart (A6).
func (g *Airlock) recoverFromLedger(entries []aioslog.Entry) {
	legacyUnknown := make(map[string]bool)
	for _, e := range entries {
		if e.Kind == aioslog.KindCommitted {
			for _, ob := range e.Obligations {
				if ob.ActionID == "" {
					continue
				}
				if seq := uint64(parseDraftSeq(ob.ActionID)); seq >= g.nextDraftSeq {
					g.nextDraftSeq = seq + 1
				}
				var payload []byte
				if ob.PayloadB64 != "" {
					if dec, err := base64.StdEncoding.DecodeString(ob.PayloadB64); err == nil {
						payload = dec
					}
				}
				d, exists := g.drafts[ob.ActionID]
				if !exists {
					ord := g.nextDraftSeq
					g.nextDraftSeq++
					g.drafts[ob.ActionID] = &Draft{
						ID:            ob.ActionID,
						Seq:           ord,
						Connector:     ob.Connector,
						Operation:     ob.Operation,
						Target:        ob.Target,
						SlotKey:       ob.SlotKey,
						Payload:       payload,
						PayloadSHA256: ob.PayloadSHA256,
						Status:        "PENDING",
						CreatedAt:     e.CreatedAt,
					}
				} else if d.Status == "" || d.Status == "DRAFT" {
					d.Connector = ob.Connector
					d.Operation = ob.Operation
					d.Target = ob.Target
					if d.SlotKey == "" {
						d.SlotKey = ob.SlotKey
					}
					d.Payload = payload
					d.PayloadSHA256 = ob.PayloadSHA256
					d.Status = "PENDING"
				}
			}
			continue
		}
		if e.Kind != aioslog.KindPointA || e.ActionID == "" {
			continue
		}
		if seq := uint64(parseDraftSeq(e.ActionID)); seq >= g.nextDraftSeq {
			g.nextDraftSeq = seq + 1
		}
		d, exists := g.drafts[e.ActionID]
		if !exists {
			ord := g.nextDraftSeq
			g.nextDraftSeq++
			d = &Draft{
				ID:        e.ActionID,
				Seq:       ord,
				SlotKey:   e.SlotKey,
				CreatedAt: e.CreatedAt,
			}
			g.drafts[e.ActionID] = d
		}
		if e.SlotKey != "" && d.SlotKey == "" {
			d.SlotKey = e.SlotKey
		}
		switch e.Status {
		case "CANCELLED":
			d.Status = "CANCELLED"
		case "ATTEMPTED":
			d.Status = "UNKNOWN" // Post-crash unresolved ATTEMPTED locks to UNKNOWN (Axiom 6.3)
			if d.SlotKey != "" {
				g.usedSlots[d.SlotKey] = e.ActionID
				delete(legacyUnknown, e.ActionID)
			} else if !e.SlotKnown {
				// Older Point-A record without slot metadata: hard-abort releases pending reconciliation.
				legacyUnknown[e.ActionID] = true
			}
		case "UNKNOWN":
			d.Status = "UNKNOWN"
			if d.SlotKey != "" {
				g.usedSlots[d.SlotKey] = e.ActionID
				delete(legacyUnknown, e.ActionID)
			} else if !e.SlotKnown {
				legacyUnknown[e.ActionID] = true
			}
		case "ACKED":
			d.Status = "ACKED"
			if idx := strings.Index(e.Summary, "receipt="); idx >= 0 {
				d.Receipt = strings.TrimSpace(e.Summary[idx+len("receipt="):])
			}
			delete(legacyUnknown, e.ActionID)
			if d.SlotKey != "" {
				g.usedSlots[d.SlotKey] = e.ActionID
			}
		}
	}
	g.unreconciledLegacy = len(legacyUnknown) > 0
}

func parseDraftSeq(actionID string) int {
	if !strings.HasPrefix(actionID, "act-") {
		return 0
	}
	rest := strings.TrimPrefix(actionID, "act-")
	idx := strings.IndexByte(rest, '-')
	if idx <= 0 {
		return 0
	}
	n, err := strconv.Atoi(rest[:idx])
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// AllowHost registers an allowed destination host and its maximum taint clearance level.
func (g *Airlock) AllowHost(host string, clearance int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.hostClearance[strings.ToLower(strings.TrimSpace(host))] = clearance
}

// BindSecret registers a host-bound phantom-to-real credential mapping inside the Vault.
func (g *Airlock) BindSecret(b SecretBinding) {
	g.mu.Lock()
	defer g.mu.Unlock()
	host := strings.ToLower(strings.TrimSpace(b.Host))
	if b.HeaderName == "" {
		b.HeaderName = "Authorization"
	}
	b.Host = host
	g.secrets[host+"|"+b.PhantomToken] = b
}

// RegisterConnector attaches an external capability connector (HTTP, Email, SSH, Git).
func (g *Airlock) RegisterConnector(c Connector) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.connectors[c.Name()] = c
}

// ListConnectors returns redacted summaries for all registered connectors sorted by Name.
func (g *Airlock) ListConnectors() []ConnectorSummary {
	g.mu.Lock()
	conns := make([]Connector, 0, len(g.connectors))
	for _, c := range g.connectors {
		if c != nil {
			conns = append(conns, c)
		}
	}
	g.mu.Unlock()

	out := make([]ConnectorSummary, 0, len(conns))
	for _, c := range conns {
		if desc, ok := c.(ConnectorDescriber); ok {
			sum := desc.Summary()
			if sum.Name == "" {
				sum.Name = c.Name()
			}
			out = append(out, sum)
			continue
		}
		out = append(out, ConnectorSummary{Name: c.Name()})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

// ListDrafts returns defensive copies of drafts matching optional boxID and case-insensitive statusFilter, sorted by Seq.
func (g *Airlock) ListDrafts(boxID, statusFilter string) []Draft {
	wantBox := strings.TrimSpace(boxID)
	wantStatus := strings.ToUpper(strings.TrimSpace(statusFilter))

	g.mu.Lock()
	out := make([]Draft, 0, len(g.drafts))
	for _, d := range g.drafts {
		if wantBox != "" && d.BoxID != wantBox {
			continue
		}
		if wantStatus != "" && !strings.EqualFold(d.Status, wantStatus) {
			continue
		}
		out = append(out, cloneDraft(*d))
	}
	g.mu.Unlock()

	sortDraftsBySeq(out)
	return out
}

// PreviewDraft renders a connector-specific preview for d if the connector is registered, or "" otherwise.
func (g *Airlock) PreviewDraft(d Draft) string {
	g.mu.Lock()
	c := g.connectors[d.Connector]
	g.mu.Unlock()
	if c == nil {
		return ""
	}
	return c.Preview(d)
}

// RaiseTaint monotonically elevates a Box's taint watermark: τ' = τ ⊔ level (Axiom 3.2).
func (g *Airlock) RaiseTaint(boxID string, level int) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	cur := g.boxTaint[boxID]
	if level > cur {
		cur = level
		g.boxTaint[boxID] = cur
	}
	return cur
}

// BoxTaint returns the current taint high-water mark of boxID.
func (g *Airlock) BoxTaint(boxID string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.boxTaint[boxID]
}

// MaxBoxTaint returns the highest taint watermark recorded across all Boxes on this Airlock.
func (g *Airlock) MaxBoxTaint() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	maxTaint := 0
	for _, level := range g.boxTaint {
		if level > maxTaint {
			maxTaint = level
		}
	}
	return maxTaint
}

// ClearBoxTaint removes the taint watermark for a terminated Box after its drafts have been purged/settled.
func (g *Airlock) ClearBoxTaint(boxID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.boxTaint, boxID)
}

// CheckAndSwapOutbound enforces host allowlist, monotonic taint clearance, and final-hop phantom credential swap.
func (g *Airlock) CheckAndSwapOutbound(boxID, host, headerValue string) (headerName string, swappedValue string, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	normHost := strings.ToLower(strings.TrimSpace(host))
	clearance, allowed := g.hostClearance[normHost]
	if !allowed {
		return "", "", fmt.Errorf("%w: %s", ErrEgressDenied, normHost)
	}
	taint := g.boxTaint[boxID]
	if taint > clearance {
		return "", "", fmt.Errorf("%w: box taint %d > host %s clearance %d", ErrTaintClearanceBlock, taint, normHost, clearance)
	}
	for _, sb := range g.secrets {
		if sb.Host == normHost && strings.Contains(headerValue, sb.PhantomToken) {
			return sb.HeaderName, sb.RealValue, nil
		}
	}
	// Strip any phantom token sent toward an unbound host so even phantom markers do not cross domains.
	if strings.Contains(headerValue, "PHANTOM_") {
		return "Authorization", "", nil
	}
	return "Authorization", headerValue, nil
}

// ObserveThroughConnector reads external data via a Connector, caching provenance and elevating Box taint.
func (g *Airlock) ObserveThroughConnector(boxID, connectorName, target string) ([]byte, string, error) {
	g.mu.Lock()
	c, ok := g.connectors[connectorName]
	g.mu.Unlock()
	if !ok {
		return nil, "", fmt.Errorf("unknown connector %q", connectorName)
	}
	data, prov, taint, err := c.Observe(target)
	if err != nil {
		return nil, "", err
	}
	newTaint := g.RaiseTaint(boxID, taint)
	if g.ledger != nil {
		_, _ = g.ledger.RecordFact(boxID, "", fmt.Sprintf("observed %s:%s", connectorName, redactTargetForLog(target)), prov, newTaint)
	}
	return data, prov, nil
}

// CachePut stores downloaded content by SHA-256 so parallel Box branches reuse identical verified bytes.
func (g *Airlock) CachePut(sourceURL string, data []byte, taintLevel int) (CachedBlob, error) {
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])

	g.mu.Lock()
	if existing, ok := g.cacheIndex[digest]; ok {
		g.mu.Unlock()
		return existing, nil
	}
	cacheDir := g.cacheDir
	g.mu.Unlock()

	var localPath string
	if cacheDir != "" {
		localPath = filepath.Join(cacheDir, digest)
		if err := os.WriteFile(localPath, data, 0o400); err != nil {
			return CachedBlob{}, fmt.Errorf("write CAS blob: %w", err)
		}
	}
	blob := CachedBlob{
		SHA256:     digest,
		SourceURL:  sourceURL,
		TaintLevel: taintLevel,
		LocalPath:  localPath,
		CachedAt:   time.Now().UTC(),
	}
	g.mu.Lock()
	g.cacheIndex[digest] = blob
	g.mu.Unlock()
	return blob, nil
}

// CacheGet retrieves a previously cached download by SHA-256 and elevates the reader Box's taint watermark.
func (g *Airlock) CacheGet(boxID, digest string) ([]byte, CachedBlob, bool) {
	g.mu.Lock()
	blob, ok := g.cacheIndex[digest]
	g.mu.Unlock()
	if !ok {
		return nil, CachedBlob{}, false
	}
	g.RaiseTaint(boxID, blob.TaintLevel)
	if blob.LocalPath == "" {
		return nil, blob, true
	}
	data, err := os.ReadFile(blob.LocalPath)
	if err != nil {
		return nil, CachedBlob{}, false
	}
	return data, blob, true
}

// redactTargetForLog sanitizes HTTP(S) URL targets (stripping userinfo, query, and fragment)
// before they are formatted into durable ledger summaries; non-URL targets pass through untouched.
func redactTargetForLog(target string) string {
	trimmed := strings.TrimSpace(target)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return redactURLString(trimmed)
	}
	return target
}

// ValidateDraftTarget ensures structured connector payloads cannot diverge from the canonical
// Draft.Target displayed in the Ring Brief, failing closed on malformed or unsupported drafts.
func ValidateDraftTarget(d Draft) error {
	target := strings.TrimSpace(d.Target)
	switch strings.ToLower(strings.TrimSpace(d.Connector)) {
	case "email":
		if target == "" {
			return fmt.Errorf("%w: email draft target is empty", ErrTargetMismatch)
		}
		if len(d.Payload) > 0 {
			var p EmailPayload
			if err := json.Unmarshal(d.Payload, &p); err == nil {
				if pTo := strings.TrimSpace(p.To); pTo != "" && !strings.EqualFold(pTo, target) {
					return fmt.Errorf("%w: email target %q != payload to %q", ErrTargetMismatch, target, pTo)
				}
			}
		}
	case "ssh":
		if target == "" {
			return fmt.Errorf("%w: ssh draft target is empty", ErrTargetMismatch)
		}
		if len(d.Payload) > 0 {
			var p SSHPayload
			if err := json.Unmarshal(d.Payload, &p); err == nil {
				if pHost := strings.TrimSpace(p.Host); pHost != "" && !strings.EqualFold(pHost, target) {
					return fmt.Errorf("%w: ssh target %q != payload host %q", ErrTargetMismatch, target, pHost)
				}
			}
		}
	case "github":
		if target == "" {
			return fmt.Errorf("%w: github draft target is empty", ErrTargetMismatch)
		}
		op := strings.ToLower(strings.TrimSpace(d.Operation))
		switch op {
		case "comment":
			owner, repo, _, ok := parseGitHubRepoIssueTarget(target)
			if !ok {
				return fmt.Errorf("%w: github comment target must be owner/repo#number", ErrTargetMismatch)
			}
			var p GitHubCommentPayload
			if err := decodeStrictJSON(d.Payload, &p); err != nil {
				return fmt.Errorf("%w: github comment payload is invalid: %v", ErrTargetMismatch, err)
			}
			if strings.TrimSpace(p.Body) == "" {
				return fmt.Errorf("%w: github comment payload body is required", ErrTargetMismatch)
			}
			repoName := owner + "/" + repo
			if p.Repo != "" && !strings.EqualFold(p.Repo, repoName) {
				return fmt.Errorf("%w: github target %q != payload repo %q", ErrTargetMismatch, repoName, p.Repo)
			}
		case "status":
			owner, repo, _, ok := parseGitHubStatusTarget(target)
			if !ok {
				return fmt.Errorf("%w: github status target must be owner/repo@<sha>", ErrTargetMismatch)
			}
			var p GitHubStatusPayload
			if err := decodeStrictJSON(d.Payload, &p); err != nil {
				return fmt.Errorf("%w: github status payload is invalid: %v", ErrTargetMismatch, err)
			}
			repoName := owner + "/" + repo
			if p.Repo != "" && !strings.EqualFold(p.Repo, repoName) {
				return fmt.Errorf("%w: github target %q != payload repo %q", ErrTargetMismatch, repoName, p.Repo)
			}
			switch p.State {
			case "success", "failure", "pending", "error":
			default:
				return fmt.Errorf("%w: invalid github status state %q", ErrTargetMismatch, p.State)
			}
			if targetURL := strings.TrimSpace(p.TargetURL); targetURL != "" {
				if _, err := parseStrictTargetURL(targetURL); err != nil {
					return fmt.Errorf("%w: github status target_url: %v", ErrTargetMismatch, err)
				}
			}
		default:
			return fmt.Errorf("%w: unsupported github operation %q", ErrTargetMismatch, op)
		}
	case "webhook":
		if target == "" {
			return fmt.Errorf("%w: webhook draft target is empty", ErrTargetMismatch)
		}
		switch strings.ToUpper(strings.TrimSpace(d.Operation)) {
		case "POST", "PUT", "PATCH", "SEND":
		default:
			return fmt.Errorf("%w: webhook operation must be POST, PUT, PATCH, or SEND", ErrTargetMismatch)
		}
		if _, err := parseStrictTargetURL(target); err != nil {
			return fmt.Errorf("%w: webhook target %s is invalid: %v", ErrTargetMismatch, redactURLString(target), err)
		}
		var p WebhookPayload
		if err := decodeStrictJSON(d.Payload, &p); err != nil {
			return fmt.Errorf("%w: webhook payload is invalid: %v", ErrTargetMismatch, err)
		}
		if err := validateWebhookPayload(target, p, ""); err != nil {
			if errors.Is(err, ErrTargetMismatch) {
				return err
			}
			return fmt.Errorf("%w: %v", ErrTargetMismatch, err)
		}
	}
	return nil
}

func cloneDraft(d Draft) Draft {
	cp := d
	if d.Payload != nil {
		cp.Payload = append([]byte(nil), d.Payload...)
	}
	if d.Metadata != nil {
		cp.Metadata = make(map[string]string, len(d.Metadata))
		for k, v := range d.Metadata {
			cp.Metadata[k] = v
		}
	}
	return cp
}

// StageDraft traps an irreversible external write into Outbox prior to Point-A (Axiom 6.1: WorldEffect = 0).
func (g *Airlock) StageDraft(d Draft) (Draft, error) {
	d = cloneDraft(d)
	if err := ValidateDraftTarget(d); err != nil {
		return Draft{}, err
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	// Enforce connector-specific policy (allowlists, methods, headers) BEFORE mutating
	// g.drafts or g.nextDraftSeq so rejected drafts leave zero stored state.
	conn := g.connectors[strings.ToLower(strings.TrimSpace(d.Connector))]
	if conn == nil {
		conn = g.connectors[d.Connector]
	}
	if conn != nil {
		if v, ok := conn.(DraftValidator); ok {
			if err := v.ValidateDraft(d); err != nil {
				return Draft{}, err
			}
		}
	}

	sum := sha256.Sum256(d.Payload)
	d.PayloadSHA256 = hex.EncodeToString(sum[:])
	if d.ID == "" {
		for {
			seq := g.nextDraftSeq
			g.nextDraftSeq++
			cand := fmt.Sprintf("act-%d-%s", seq, d.PayloadSHA256[:8])
			if _, exists := g.drafts[cand]; !exists {
				d.ID = cand
				d.Seq = seq
				break
			}
		}
	} else {
		if _, exists := g.drafts[d.ID]; exists {
			return Draft{}, fmt.Errorf("%w: draft ID %q already exists", ErrAlreadyAttempted, d.ID)
		}
		d.Seq = g.nextDraftSeq
		g.nextDraftSeq++
		if parsed := uint64(parseDraftSeq(d.ID)); parsed >= g.nextDraftSeq {
			g.nextDraftSeq = parsed + 1
		}
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now().UTC()
	}
	d.Status = "DRAFT"
	stored := cloneDraft(d)
	g.drafts[d.ID] = &stored
	return cloneDraft(stored), nil
}

// DraftsForBox returns staged Drafts created by boxID in monotonic staging order.
func (g *Airlock) DraftsForBox(boxID string) []Draft {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []Draft
	for _, d := range g.drafts {
		if d.BoxID == boxID && d.Status == "DRAFT" {
			out = append(out, cloneDraft(*d))
		}
	}
	sortDraftsBySeq(out)
	return out
}

// PromoteCommitted atomically promotes all committed drafts of a transaction from DRAFT to PENDING at linearization M.
func (g *Airlock) PromoteCommitted(actionIDs []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, id := range actionIDs {
		if d, ok := g.drafts[id]; ok && (d.Status == "" || d.Status == "DRAFT") {
			d.Status = "PENDING"
		}
	}
}

// PurgeBoxDrafts removes uncommitted DRAFT actions owned by boxID when a branch is discarded or replaced.
// Committed (PENDING) and post-Point-A (ATTEMPTED/UNKNOWN/ACKED/CANCELLED) actions are never purged.
func (g *Airlock) PurgeBoxDrafts(boxID string) {
	if boxID == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for id, d := range g.drafts {
		if d.BoxID == boxID && d.Status == "DRAFT" {
			delete(g.drafts, id)
		}
	}
}

func sortDraftsBySeq(drafts []Draft) {
	sort.Slice(drafts, func(i, j int) bool {
		if drafts[i].Seq != drafts[j].Seq {
			return drafts[i].Seq < drafts[j].Seq
		}
		return drafts[i].ID < drafts[j].ID
	})
}

// CancelPrePointA atomically cancels a Draft iff Point-A has NOT been crossed (Axiom 6.2 mutex).
func (g *Airlock) CancelPrePointA(actionID string) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	d, ok := g.drafts[actionID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownAction, actionID)
	}
	if d.Status == "ATTEMPTED" || d.Status == "UNKNOWN" || d.Status == "ACKED" {
		return fmt.Errorf("%w: action %s status=%s", ErrAlreadyAttempted, actionID, d.Status)
	}
	if d.Status == "CANCELLED" {
		return nil
	}
	if g.ledger != nil {
		_, err := g.ledger.Append(aioslog.Entry{
			Kind:     aioslog.KindPointA,
			ActionID: actionID,
			Status:   "CANCELLED",
			Summary:  fmt.Sprintf("cancelled %s:%s before Point-A", d.Connector, redactTargetForLog(d.Target)),
		})
		if err != nil {
			return fmt.Errorf("persist Point-A cancellation: %w", err)
		}
	}
	d.Status = "CANCELLED"
	return nil
}

// ReleaseAcrossPointA verifies dual-custody authorization (Axiom 6.1), durably records ATTEMPTED (Point-A)
// in Log BEFORE invoking Connector.Send, and locks to UNKNOWN with zero auto-retry on uncertain send (Axiom 6.3).
func (g *Airlock) ReleaseAcrossPointA(actionID string, permit ReleasePermit) (string, error) {
	if permit.ActionID != actionID ||
		permit.ProposalDigest == "" ||
		permit.JudgeID == "" ||
		permit.ProofSigHex == "" ||
		permit.RingID == "" ||
		permit.SealSigHex == "" ||
		permit.DisplayDigest == "" {
		return "", fmt.Errorf("%w: incomplete or mismatched permit for %s", ErrUnauthorizedRelease, actionID)
	}
	if g.VerifyPermit != nil {
		if err := g.VerifyPermit(actionID, permit); err != nil {
			return "", fmt.Errorf("%w: %v", ErrUnauthorizedRelease, err)
		}
	}

	g.mu.Lock()
	if g.unreconciledLegacy {
		g.mu.Unlock()
		return "", ErrUnreconciledAttempt
	}
	d, ok := g.drafts[actionID]
	if !ok {
		g.mu.Unlock()
		return "", fmt.Errorf("%w: %s", ErrUnknownAction, actionID)
	}
	if d.Status == "CANCELLED" {
		g.mu.Unlock()
		return "", fmt.Errorf("%w: %s", ErrActionCancelled, actionID)
	}
	if d.Status == "ATTEMPTED" || d.Status == "UNKNOWN" || d.Status == "ACKED" {
		st := d.Status
		g.mu.Unlock()
		return "", fmt.Errorf("%w: %s (status=%s)", ErrAlreadyAttempted, actionID, st)
	}
	if d.PayloadSHA256 != "" {
		sum := sha256.Sum256(d.Payload)
		if hex.EncodeToString(sum[:]) != d.PayloadSHA256 {
			g.mu.Unlock()
			return "", fmt.Errorf("%w: action %s", ErrPayloadIntegrity, actionID)
		}
	}
	if err := ValidateDraftTarget(*d); err != nil {
		g.mu.Unlock()
		return "", err
	}
	conn, hasConn := g.connectors[d.Connector]
	if !hasConn {
		connName := d.Connector
		g.mu.Unlock()
		return "", fmt.Errorf("%w: %q", ErrMissingConnector, connName)
	}
	if d.SlotKey != "" {
		if holder, taken := g.usedSlots[d.SlotKey]; taken {
			slotKey := d.SlotKey
			g.mu.Unlock()
			return "", fmt.Errorf("%w: slot %q already held by %s", ErrSlotExhausted, slotKey, holder)
		}
		g.usedSlots[d.SlotKey] = actionID
	}
	// Durable Point-A fence BEFORE releasing mutex to talk to external service.
	if g.ledger != nil {
		if _, err := g.ledger.Append(aioslog.Entry{
			Kind:      aioslog.KindPointA,
			ActionID:  actionID,
			SlotKey:   d.SlotKey,
			SlotKnown: true,
			Status:    "ATTEMPTED",
			Summary:   fmt.Sprintf("Point-A crossed for %s -> %s", d.Connector, redactTargetForLog(d.Target)),
		}); err != nil {
			if d.SlotKey != "" {
				delete(g.usedSlots, d.SlotKey)
			}
			g.mu.Unlock()
			return "", fmt.Errorf("persist Point-A fence: %w", err)
		}
	}
	d.Status = "ATTEMPTED"
	snapshot := cloneDraft(*d)
	g.mu.Unlock()

	receipt, err := conn.Send(snapshot)
	if err != nil {
		// Axiom 6.3: Lock to UNKNOWN rather than blind retry.
		g.lockUnknown(actionID, err.Error())
		return "", fmt.Errorf("post-Point-A send uncertain (locked UNKNOWN): %w", err)
	}

	g.mu.Lock()
	if g.ledger != nil {
		if _, err := g.ledger.Append(aioslog.Entry{
			Kind:      aioslog.KindPointA,
			ActionID:  actionID,
			SlotKey:   snapshot.SlotKey,
			SlotKnown: true,
			Status:    "ACKED",
			Summary:   fmt.Sprintf("acked %s receipt=%s", redactTargetForLog(snapshot.Target), receipt),
		}); err != nil {
			if cur, exists := g.drafts[actionID]; exists {
				cur.Status = "UNKNOWN"
			}
			g.mu.Unlock()
			return "", fmt.Errorf("persist Point-A receipt (locked UNKNOWN): %w", err)
		}
	}
	if cur, exists := g.drafts[actionID]; exists {
		cur.Status = "ACKED"
		cur.Receipt = receipt
	}
	g.mu.Unlock()
	return receipt, nil
}

// GetDraft returns a defensive copy of the current state of an action ID.
func (g *Airlock) GetDraft(actionID string) (Draft, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	d, ok := g.drafts[actionID]
	if !ok {
		return Draft{}, false
	}
	return cloneDraft(*d), true
}

// PendingObligations returns a monotonically ordered snapshot of obligations awaiting or halted at Point-A.
func (g *Airlock) PendingObligations() []Draft {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]Draft, 0)
	for _, d := range g.drafts {
		switch d.Status {
		case "PENDING", "ATTEMPTED", "UNKNOWN":
			out = append(out, cloneDraft(*d))
		}
	}
	sortDraftsBySeq(out)
	return out
}

func (g *Airlock) lockUnknown(actionID, reason string) {
	var slot string
	g.mu.Lock()
	if cur, exists := g.drafts[actionID]; exists {
		cur.Status = "UNKNOWN"
		slot = cur.SlotKey
	}
	g.mu.Unlock()
	if g.ledger != nil {
		_, _ = g.ledger.Append(aioslog.Entry{
			Kind:      aioslog.KindPointA,
			ActionID:  actionID,
			SlotKey:   slot,
			SlotKnown: true,
			Status:    "UNKNOWN",
			Summary:   "post-Point-A outcome unknown (auto-retry forbidden): " + reason,
		})
	}
}
