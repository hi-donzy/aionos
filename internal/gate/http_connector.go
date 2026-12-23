package gate

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	// maxConnectorResponseBytes bounds every connector Observe/Send response body read to 2 MiB.
	maxConnectorResponseBytes = 2 << 20
	defaultConnectorTimeout   = 15 * time.Second
)

var (
	ErrUnsafeTargetURL     = errors.New("gate/http: unsafe or disallowed URL")
	ErrRedirectRefused     = errors.New("gate/http: HTTP redirect refused")
	ErrResponseTooLarge    = errors.New("gate/http: response exceeds 2 MiB limit")
	ErrSSRFBlocked         = errors.New("gate/http: destination is not a public unicast address")
	ErrWebhookTargetDenied = errors.New("gate/webhook: URL not in allowed_url_prefixes")
	ErrWebhookMethodDenied = errors.New("gate/webhook: method not allowed")
)

// hasControlOrSpace reports whether s contains any ASCII control character, space, or DEL.
func hasControlOrSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// hasControlChars reports whether s contains any ASCII control character or DEL.
func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// containsEncodedTraversal rejects percent-encoded dots, slashes, backslashes,
// double-encoding markers, and NUL bytes (case-insensitive).
func containsEncodedTraversal(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "%2e") ||
		strings.Contains(lower, "%2f") ||
		strings.Contains(lower, "%5c") ||
		strings.Contains(lower, "%25") ||
		strings.Contains(lower, "%00")
}

// hasDotSegment reports whether any slash-separated path segment is "." or "..".
func hasDotSegment(path string) bool {
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// rawURLPath extracts the raw (still percent-encoded) path portion of a raw URL string.
func rawURLPath(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return ""
	}
	rest := raw[i+3:]
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return ""
	}
	p := rest[slash:]
	if q := strings.IndexAny(p, "?#"); q >= 0 {
		p = p[:q]
	}
	return p
}

// parseStrictTargetURL validates an outbound target URL fail-closed:
// https only, non-empty host, no userinfo, no control chars/CRLF/backslashes/fragments,
// and no dot-segments or encoded path traversal.
func parseStrictTargetURL(raw string) (*url.URL, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return nil, fmt.Errorf("%w: empty or padded URL", ErrUnsafeTargetURL)
	}
	if hasControlOrSpace(raw) || strings.Contains(raw, "\\") {
		return nil, fmt.Errorf("%w: control characters, spaces, or backslashes forbidden", ErrUnsafeTargetURL)
	}
	if !strings.HasPrefix(raw, "https://") {
		return nil, fmt.Errorf("%w: https scheme required", ErrUnsafeTargetURL)
	}
	if strings.Contains(raw, "#") {
		return nil, fmt.Errorf("%w: URL fragments forbidden", ErrUnsafeTargetURL)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed URL", ErrUnsafeTargetURL)
	}
	if u.Scheme != "https" || u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("%w: https host required", ErrUnsafeTargetURL)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: userinfo forbidden", ErrUnsafeTargetURL)
	}
	if u.Fragment != "" {
		return nil, fmt.Errorf("%w: URL fragments forbidden", ErrUnsafeTargetURL)
	}
	rawPath := rawURLPath(raw)
	if containsEncodedTraversal(rawPath) {
		return nil, fmt.Errorf("%w: encoded path separators or dots forbidden", ErrUnsafeTargetURL)
	}
	if hasDotSegment(u.Path) || hasDotSegment(rawPath) {
		return nil, fmt.Errorf("%w: dot segments forbidden", ErrUnsafeTargetURL)
	}
	if strings.Contains(u.Path, "//") || strings.Contains(rawPath, "//") {
		return nil, fmt.Errorf("%w: empty path segments forbidden", ErrUnsafeTargetURL)
	}
	return u, nil
}

// parseStrictBaseURL validates an API base URL or allowed URL prefix: strict https target rules
// plus no query string, fragment, or encoded traversal anywhere in the raw string.
func parseStrictBaseURL(raw string) (*url.URL, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return nil, fmt.Errorf("%w: empty or padded URL", ErrUnsafeTargetURL)
	}
	if strings.ContainsAny(raw, "?#") {
		return nil, fmt.Errorf("%w: query strings and fragments forbidden", ErrUnsafeTargetURL)
	}
	if containsEncodedTraversal(raw) {
		return nil, fmt.Errorf("%w: encoded path separators or dots forbidden", ErrUnsafeTargetURL)
	}
	return parseStrictTargetURL(raw)
}

// redactURL strips userinfo, query string, and fragment from a parsed URL.
func redactURL(u *url.URL) string {
	if u == nil {
		return "<invalid-url>"
	}
	cp := *u
	cp.User = nil
	cp.RawQuery = ""
	cp.ForceQuery = false
	cp.Fragment = ""
	cp.RawFragment = ""
	return cp.String()
}

// redactURLString strips userinfo, query string, and fragment from a raw URL string,
// falling back to best-effort string surgery if the URL cannot be parsed.
func redactURLString(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if u, err := url.Parse(trimmed); err == nil && u.Scheme != "" && u.Host != "" {
		return redactURL(u)
	}
	s := trimmed
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "://"); i >= 0 {
		rest := s[i+3:]
		limit := len(rest)
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			limit = slash
		}
		if at := strings.IndexByte(rest[:limit], '@'); at >= 0 {
			s = s[:i+3] + rest[at+1:]
		}
	}
	return s
}

// normalizedHostPort returns a lowercase host with the default HTTPS port 443 stripped.
func normalizedHostPort(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" || port == "443" {
		return host
	}
	return net.JoinHostPort(host, port)
}

// pathMatchesPrefix enforces segment-boundary prefix matching so "/v1" never matches "/v1-admin".
func pathMatchesPrefix(prefixPath, targetPath string) bool {
	if prefixPath == "" || prefixPath == "/" {
		return true
	}
	if strings.Contains(prefixPath, "//") || strings.Contains(targetPath, "//") {
		return false
	}
	if targetPath == prefixPath {
		return true
	}
	trimmed := strings.TrimRight(prefixPath, "/")
	if trimmed == "" {
		return false
	}
	return strings.HasPrefix(targetPath, trimmed+"/")
}

// nonPublicUnicastPrefixes enumerates IANA special-purpose and non-globally-routable
// IPv4/IPv6 prefixes that must never be dialed by an outbound connector.
var nonPublicUnicastPrefixes = []netip.Prefix{
	// IPv4 special-purpose ranges.
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.31.196.0/24"),
	netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("192.175.48.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	// IPv6 special-purpose ranges.
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("5f00::/16"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2620:4f:8000::/48"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// isPublicUnicastAddr reports whether addr is a globally routable unicast address,
// rejecting invalid, zoned, loopback, private, link-local, CGNAT, multicast, and
// all IANA special-purpose ranges. Zones are rejected before unmapping so scoped
// IPv4-mapped IPv6 literals cannot bypass the denylist.
func isPublicUnicastAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	if !addr.IsGlobalUnicast() {
		return false
	}
	for _, prefix := range nonPublicUnicastPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

// safeDialContext resolves DNS and dials only verified public unicast IPs directly,
// preventing DNS rebinding between lookup and connection while preserving TLS ServerName.
func safeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("%w: invalid dial address", ErrSSRFBlocked)
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var lastErr error
	for _, ipAddr := range ips {
		ip, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if !isPublicUnicastAddr(ip) {
			lastErr = ErrSSRFBlocked
			continue
		}
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	if lastErr == nil {
		lastErr = ErrSSRFBlocked
	}
	if errors.Is(lastErr, ErrSSRFBlocked) {
		return nil, fmt.Errorf("%w: %s", ErrSSRFBlocked, host)
	}
	return nil, lastErr
}

func refuseRedirect(_ *http.Request, _ []*http.Request) error {
	return ErrRedirectRefused
}

// newSafeHTTPClient builds the default fail-closed HTTPS client: no proxy, TLS >= 1.2,
// SSRF/DNS-rebinding guarded dialer, and unconditional redirect refusal.
func newSafeHTTPClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           safeDialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		CheckRedirect: refuseRedirect,
	}
}

// httpClientFor returns a shallow copy of an injected test client with CheckRedirect
// unconditionally set to refuse redirects, or a new safe client when cfgClient is nil.
func httpClientFor(cfgClient *http.Client, timeout time.Duration) *http.Client {
	if cfgClient == nil {
		return newSafeHTTPClient(timeout)
	}
	cp := *cfgClient
	cp.CheckRedirect = refuseRedirect
	if cp.Timeout <= 0 && timeout > 0 {
		cp.Timeout = timeout
	}
	return &cp
}

func effectiveConnectorTimeout(d time.Duration, timeoutSeconds int) time.Duration {
	if d > 0 {
		return d
	}
	if timeoutSeconds > 0 {
		return time.Duration(timeoutSeconds) * time.Second
	}
	return defaultConnectorTimeout
}

func effectiveConnectorTaint(t int) int {
	if t > 0 {
		return t
	}
	return TaintExternal
}

// readBoundedBody reads at most limit bytes and fails closed if the stream exceeds limit.
func readBoundedBody(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: > %d bytes", ErrResponseTooLarge, limit)
	}
	return data, nil
}

// decodeStrictJSON rejects unknown fields and trailing JSON tokens.
func decodeStrictJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

// sanitizedTransportErr unwraps *url.Error so error messages never echo raw URL query strings.
func sanitizedTransportErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Timeout() {
			return errors.New("request timed out")
		}
		if ue.Err != nil {
			return ue.Err
		}
		return errors.New("request failed")
	}
	return err
}

// isValidHeaderName validates an RFC 7230 HTTP header field-name token.
func isValidHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}
