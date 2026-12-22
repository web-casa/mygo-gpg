package pgp

import (
	"context"
	"crypto/sha1" // Required strictly by RFC/WKD specification for local-part z-base-32 hash.
	"crypto/tls"
	"encoding/base32"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
)

const (
	maxDiscoveryBytes   = 2 << 20 // 2 MiB max public key response
	maxDiscoveryRedirs  = 3
	wkdZBase32Alphabet  = "ybndrfg8ejkmcpqxot1uwisza345h769"
)

type LookupResult struct {
	Email               string          `json:"email"`
	Source              KeySource       `json:"source"`
	Record              StoredKeyRecord `json:"record"`
	Summary             KeySummary      `json:"summary"`
	EmailMatchesUID     bool            `json:"email_matches_uid"`
	ConflictCheckDone   bool            `json:"conflict_check_done"`
	FingerprintConflict bool            `json:"fingerprint_conflict"`
	ExistingFingerprint string          `json:"existing_fingerprint,omitempty"`
}

// LookupPublicKeyByEmail performs an explicit, user-triggered HTTPS lookup via WKD (preferred)
// and falls back to keys.openpgp.org. Strictly enforces SSRF protections (HTTPS/443 only, blocks
// private/loopback/CGNAT/link-local/reserved IPs) and returns untrusted records pending manual
// 40-char fingerprint verification. Accepts non-sensitive existingSummaries so conflict checks
// work even when the vault is locked.
func LookupPublicKeyByEmail(ctx context.Context, email string, existingSummaries []KeySummary) (*LookupResult, error) {
	email = strings.TrimSpace(strings.ToLower(email))
	parts := strings.Split(email, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" || strings.ContainsAny(email, " \t\r\n/\\?#:%[]") {
		return nil, fmt.Errorf("invalid email address %q", email)
	}
	localPart, domain := parts[0], parts[1]
	if !isSafeDomainName(domain) {
		return nil, fmt.Errorf("invalid email domain %q", domain)
	}
	client := safeHTTPSClient()

	// 1. Try WKD Advanced then Direct method.
	wkdHash := wkdEncodeLocalPart(localPart)
	wkdURLs := []string{
		fmt.Sprintf("https://openpgpkey.%s/.well-known/openpgpkey/%s/hu/%s?l=%s", domain, domain, wkdHash, url.QueryEscape(localPart)),
		fmt.Sprintf("https://%s/.well-known/openpgpkey/hu/%s?l=%s", domain, wkdHash, url.QueryEscape(localPart)),
	}
	// 2. Fallback to keys.openpgp.org VKS API.
	vksURL := "https://keys.openpgp.org/vks/v1/by-email/" + url.PathEscape(email)
	return lookupPublicKeyWithEndpoints(ctx, client, email, wkdURLs, vksURL, existingSummaries)
}

func lookupPublicKeyWithEndpoints(ctx context.Context, client *http.Client, email string, wkdURLs []string, vksURL string, existingSummaries []KeySummary) (*LookupResult, error) {
	var lastWKDErr error
	for _, u := range wkdURLs {
		body, err := fetchSafeHTTPS(ctx, client, u)
		if err != nil {
			lastWKDErr = err
			continue
		}
		res, err := finalizeLookupResult(email, SourceWKD, body, existingSummaries)
		if err != nil {
			lastWKDErr = err
			continue
		}
		return res, nil
	}

	body, err := fetchSafeHTTPS(ctx, client, vksURL)
	if err != nil {
		if lastWKDErr != nil {
			return nil, fmt.Errorf("public key lookup for %s failed (wkd: %v; keyserver: %w)", email, lastWKDErr, err)
		}
		return nil, fmt.Errorf("public key lookup for %s failed: %w", email, err)
	}
	return finalizeLookupResult(email, SourceKeyserver, body, existingSummaries)
}

func finalizeLookupResult(email string, source KeySource, raw []byte, existing []KeySummary) (*LookupResult, error) {
	records, err := ParseKeyMaterial(raw, source, false) // Online keys are NEVER auto-trusted.
	if err != nil {
		return nil, err
	}
	var rec StoredKeyRecord
	var entity *openpgp.Entity
	emailMatches := false
	for i, r := range records {
		if r.HasSecret {
			return nil, errors.New("refusing unexpected secret key returned from remote lookup")
		}
		ent, err := DecodeRecordPublic(r)
		if err != nil {
			return nil, err
		}
		matched := false
		for _, id := range ent.Identities {
			if strings.EqualFold(strings.TrimSpace(id.UserId.Email), email) {
				matched = true
				break
			}
		}
		if i == 0 || (matched && !emailMatches) {
			rec = r
			entity = ent
			emailMatches = matched
		}
	}
	now := time.Now().UTC()
	summary := SummarizeEntity(entity, rec, now, DefaultExpiryWarnDays)

	res := &LookupResult{
		Email:             email,
		Source:            source,
		Record:            rec,
		Summary:           summary,
		EmailMatchesUID:   emailMatches,
		ConflictCheckDone: existing != nil,
	}
	bracketed := "<" + strings.ToLower(email) + ">"
	for _, ex := range existing {
		if strings.Contains(strings.ToLower(ex.UserID), bracketed) && !strings.EqualFold(ex.Fingerprint, rec.Fingerprint) {
			res.FingerprintConflict = true
			res.ExistingFingerprint = ex.Fingerprint
			break
		}
	}
	return res, nil
}

func isSafeDomainName(domain string) bool {
	if len(domain) < 3 || len(domain) > 253 || !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return false
	}
	for _, c := range domain {
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func wkdEncodeLocalPart(localPart string) string {
	sum := sha1.Sum([]byte(strings.ToLower(localPart)))
	enc := base32.NewEncoding(wkdZBase32Alphabet).WithPadding(base32.NoPadding)
	return enc.EncodeToString(sum[:])
}

func safeHTTPSClient() *http.Client {
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if port != "443" {
				return nil, fmt.Errorf("blocked non-HTTPS port %s", port)
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("resolve host %s: %w", host, err)
			}
			for _, ipAddr := range ips {
				if isBlockedIP(ipAddr.IP) {
					return nil, fmt.Errorf("blocked lookup to non-public IP %s", ipAddr.IP.String())
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}
	return &http.Client{
		Timeout:   12 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxDiscoveryRedirs {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" {
				return errors.New("redirect to non-HTTPS URL blocked")
			}
			if req.URL.Port() != "" && req.URL.Port() != "443" {
				return errors.New("redirect to non-443 port blocked")
			}
			return nil
		},
	}
}

var extraBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),      // CGNAT (incl. cloud metadata 100.100.100.200)
	netip.MustParsePrefix("192.0.0.0/24"),       // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),       // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),      // Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"),    // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),     // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),        // Reserved
	netip.MustParsePrefix("255.255.255.255/32"), // Broadcast
	netip.MustParsePrefix("64:ff9b::/96"),       // NAT64
	netip.MustParsePrefix("100::/64"),           // Discard-Only IPv6
	netip.MustParsePrefix("2001::/32"),          // Teredo
	netip.MustParsePrefix("2001:db8::/32"),      // Documentation IPv6
	netip.MustParsePrefix("2002::/16"),          // 6to4
	netip.MustParsePrefix("fec0::/10"),          // Deprecated site-local IPv6
	netip.MustParsePrefix("::/96"),              // IPv4-compatible IPv6
}

func isBlockedIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	for _, pfx := range extraBlockedPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func fetchSafeHTTPS(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" {
		return nil, errors.New("only HTTPS URLs are permitted")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "mygo-gpg")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return fsutil.ReadAllLimited(resp.Body, maxDiscoveryBytes)
}
