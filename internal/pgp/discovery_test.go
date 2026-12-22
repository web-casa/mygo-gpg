package pgp

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestIsBlockedIPAndDomainAndWKDHash(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.255.255.254", "0.0.0.0", "0.1.2.3",
		"10.0.0.1", "10.255.255.255",
		"100.64.0.1", "100.100.100.200",
		"172.16.0.1", "172.31.255.254",
		"192.0.0.1", "192.0.2.1", "192.168.0.1",
		"169.254.169.254", "198.18.0.1", "198.51.100.1", "203.0.113.1",
		"224.0.0.1", "240.0.0.1", "255.255.255.255",
		"::", "::1", "fe80::1", "fc00::1", "fd12::1", "ff02::1",
		"::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1",
		"64:ff9b::1", "100::1", "2001::1", "2001:db8::1", "2002::1", "fec0::1",
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if !isBlockedIP(ip) {
			t.Errorf("expected IP %s to be blocked by SSRF guard", s)
		}
	}
	if !isBlockedIP(nil) {
		t.Errorf("expected nil IP to be blocked")
	}
	if !isBlockedIP(net.IP{1, 2, 3}) {
		t.Errorf("expected malformed IP slice to be blocked")
	}

	allowed := []string{"93.184.216.34", "1.1.1.1", "8.8.8.8", "2606:2800:220:1:248:1893:25c8:1946"}
	for _, s := range allowed {
		if isBlockedIP(net.ParseIP(s)) {
			t.Errorf("expected public IP %s to be allowed", s)
		}
	}

	badDomains := []string{"", "a", "localhost", ".example.com", "example.com.", "a..b.com", "exa_mple.com", "ex ample.com", strings.Repeat("a", 250) + ".com"}
	for _, d := range badDomains {
		if isSafeDomainName(d) {
			t.Errorf("expected domain %q to be rejected", d)
		}
	}
	if !isSafeDomainName("example.com") || !isSafeDomainName("sub-1.example.org") {
		t.Errorf("expected valid domains to be accepted")
	}

	// Well-known WKD test vector: "Joe.Doe" -> "iy9q119eutrkn8s1mk4r39qejnbu3n5q"
	// (RFC draft-koch-openpgp-webkey-service: SHA1("joe.doe") encoded with z-base-32)
	gotHash := wkdEncodeLocalPart("Joe.Doe")
	wantHash := "iy9q119eutrkn8s1mk4r39qejnbu3n5q"
	if gotHash != wantHash {
		t.Errorf("wkdEncodeLocalPart(Joe.Doe) = %q, want %q", gotHash, wantHash)
	}
}

func TestSafeHTTPSClientRedirectAndDialSSRFGuards(t *testing.T) {
	client := safeHTTPSClient()

	// 1. Direct dial to loopback, metadata, IPv6 loopback, and RFC1918 on port 443 MUST be blocked by DialContext.
	transport := client.Transport.(*http.Transport)
	blockedTargets := []string{
		"127.0.0.1:443",
		"169.254.169.254:443",
		"[::1]:443",
		"10.0.0.1:443",
		"example.com:80",
		"example.com:8443",
		"bad-address-no-port",
	}
	for _, addr := range blockedTargets {
		conn, err := transport.DialContext(context.Background(), "tcp", addr)
		if conn != nil {
			_ = conn.Close()
		}
		if err == nil {
			t.Errorf("expected DialContext(%q) to be blocked", addr)
		}
	}

	// 2. CheckRedirect rules: non-HTTPS, non-443 port, and too many redirects MUST be blocked.
	mustReq := func(raw string) *http.Request {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Request{URL: u}
	}
	if err := client.CheckRedirect(mustReq("http://keys.openpgp.org/key"), []*http.Request{mustReq("https://example.com")}); err == nil {
		t.Errorf("expected http:// redirect to be blocked")
	}
	if err := client.CheckRedirect(mustReq("https://keys.openpgp.org:8443/key"), []*http.Request{mustReq("https://example.com")}); err == nil {
		t.Errorf("expected non-443 redirect to be blocked")
	}
	via := []*http.Request{mustReq("https://a.example"), mustReq("https://b.example"), mustReq("https://c.example")}
	if err := client.CheckRedirect(mustReq("https://d.example"), via); err == nil {
		t.Errorf("expected redirect chain >= %d to be blocked", maxDiscoveryRedirs)
	}
	if err := client.CheckRedirect(mustReq("https://keys.openpgp.org/ok"), []*http.Request{mustReq("https://example.com")}); err != nil {
		t.Errorf("expected valid https:443 redirect to pass CheckRedirect, got %v", err)
	}

	// 3. End-to-end 302 redirect tests through safeHTTPSClient() with an httptest.NewTLSServer.
	// Redirecting to any private/loopback/metadata IP or non-443 port MUST fail.
	redirectTargets := []string{
		"https://127.0.0.1/secret",
		"https://169.254.169.254/latest/meta-data/",
		"https://[::1]/secret",
		"https://10.0.0.1/internal",
		"http://keys.openpgp.org/downgrade",
		"https://keys.openpgp.org:8443/altport",
	}
	for _, target := range redirectTargets {
		t.Run("redirect_"+target, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target, http.StatusFound)
			}))
			defer srv.Close()

			// Build client sharing the server's TLS trust AND safeHTTPSClient's exact CheckRedirect + SSRF IP guard.
			// Allow ONLY the initial hop to the local httptest server address so the 302 target actually runs through the guard.
			srvAddr := srv.Listener.Addr().String()
			testTransport := srv.Client().Transport.(*http.Transport).Clone()
			baseDial := testTransport.DialContext
			if baseDial == nil {
				baseDial = (&net.Dialer{}).DialContext
			}
			testTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == srvAddr {
					return baseDial(ctx, network, addr)
				}
				return transport.DialContext(ctx, network, addr)
			}
			c := &http.Client{
				Timeout:       5 * time.Second,
				Transport:     testTransport,
				CheckRedirect: client.CheckRedirect,
			}
			if _, err := fetchSafeHTTPS(context.Background(), c, srv.URL+"/wkd"); err == nil {
				t.Fatalf("expected 302 redirect to %s to be blocked", target)
			}
		})
	}
}

func TestFetchSafeHTTPSBoundsStatusAndTimeout(t *testing.T) {
	rec, _, err := GenerateKey(GenerateOptions{Name: "WKD Alice", Email: "alice@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	pubArmor, err := ExportPublicKey(*rec, true)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(pubArmor)
		case "/notfound":
			w.WriteHeader(http.StatusNotFound)
		case "/oversized":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("A"), maxDiscoveryBytes+1024))
		case "/slow":
			select {
			case <-time.After(2 * time.Second):
				w.WriteHeader(http.StatusOK)
			case <-r.Context().Done():
			}
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	client := srv.Client()

	// Non-HTTPS URL rejected immediately.
	if _, err := fetchSafeHTTPS(context.Background(), client, "http://example.com/key"); err == nil {
		t.Fatalf("expected non-HTTPS URL to be rejected")
	}
	// Invalid URL rejected.
	if _, err := fetchSafeHTTPS(context.Background(), client, "://bad-url"); err == nil {
		t.Fatalf("expected malformed URL to be rejected")
	}
	// Valid 200 OK returns key bytes.
	got, err := fetchSafeHTTPS(context.Background(), client, srv.URL+"/ok")
	if err != nil || !bytes.Equal(got, pubArmor) {
		t.Fatalf("fetchSafeHTTPS(/ok) failed: err=%v len=%d", err, len(got))
	}
	// 404 returns HTTP status error.
	if _, err := fetchSafeHTTPS(context.Background(), client, srv.URL+"/notfound"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected HTTP 404 error, got %v", err)
	}
	// Oversized response body (>2 MiB) MUST be rejected/bounded.
	if _, err := fetchSafeHTTPS(context.Background(), client, srv.URL+"/oversized"); err == nil {
		t.Fatalf("expected oversized >2MiB discovery body to be rejected")
	}
	// Context timeout cancels cleanly.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := fetchSafeHTTPS(ctx, client, srv.URL+"/slow"); err == nil || (!errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "deadline")) {
		t.Fatalf("expected context deadline exceeded, got %v", err)
	}
}

func TestFinalizeLookupResultAndConflictDetection(t *testing.T) {
	rec1, sum1, err := GenerateKey(GenerateOptions{Name: "Alice One", Email: "alice@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	rec2, _, err := GenerateKey(GenerateOptions{Name: "Alice Two", Email: "alice@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	pub1, _ := ExportPublicKey(*rec1, true)
	pub2, _ := ExportPublicKey(*rec2, true)
	priv1, _ := ExportPrivateKey(*rec1, "", "", true)

	// Valid public key matching email, no existing keyring (ConflictCheckDone=false).
	res, err := finalizeLookupResult("alice@example.com", SourceWKD, pub1, nil)
	if err != nil {
		t.Fatalf("finalizeLookupResult failed: %v", err)
	}
	if !res.EmailMatchesUID || res.Record.Trusted || res.ConflictCheckDone || res.FingerprintConflict || res.Source != SourceWKD {
		t.Fatalf("unexpected lookup result: %+v", res)
	}

	// Same fingerprint in existing keyring -> no conflict.
	existing := []KeySummary{*sum1}
	resSame, err := finalizeLookupResult("alice@example.com", SourceKeyserver, pub1, existing)
	if err != nil || !resSame.ConflictCheckDone || resSame.FingerprintConflict {
		t.Fatalf("expected no conflict for identical fingerprint, got %+v err=%v", resSame, err)
	}

	// Different fingerprint for same email -> FingerprintConflict=true and existing slice untouched!
	origFpr := existing[0].Fingerprint
	resConflict, err := finalizeLookupResult("alice@example.com", SourceKeyserver, pub2, existing)
	if err != nil {
		t.Fatalf("finalizeLookupResult conflict check failed: %v", err)
	}
	if !resConflict.ConflictCheckDone || !resConflict.FingerprintConflict || resConflict.ExistingFingerprint != origFpr {
		t.Fatalf("expected FingerprintConflict=true referencing %s, got %+v", origFpr, resConflict)
	}
	if len(existing) != 1 || existing[0].Fingerprint != origFpr {
		t.Fatalf("existing keyring slice must not be modified on conflict")
	}

	// Email mismatch is flagged accurately.
	resMismatch, err := finalizeLookupResult("bob@example.com", SourceWKD, pub1, existing)
	if err != nil || resMismatch.EmailMatchesUID {
		t.Fatalf("expected EmailMatchesUID=false, got %+v err=%v", resMismatch, err)
	}

	// Remote lookup returning secret key MUST be refused!
	if _, err := finalizeLookupResult("alice@example.com", SourceWKD, priv1, existing); err == nil {
		t.Fatalf("expected secret key from remote lookup to be refused")
	}

	// Malformed key material MUST be rejected.
	if _, err := finalizeLookupResult("alice@example.com", SourceWKD, []byte("not-a-pgp-key"), existing); err == nil {
		t.Fatalf("expected malformed key material to be rejected")
	}

	// LookupPublicKeyByEmail validation & canceled context.
	for _, bad := range []string{"", "no-at", "@example.com", "a@", "a@b", "a b@example.com", "a@exa/mple.com"} {
		if _, err := LookupPublicKeyByEmail(context.Background(), bad, existing); err == nil {
			t.Errorf("expected invalid email %q to fail", bad)
		}
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := LookupPublicKeyByEmail(canceledCtx, "nobody@example.invalid", existing); err == nil {
		t.Errorf("expected canceled context lookup to fail")
	}

	// CODEX-B-07: Multi-entity key material (binary keyring as returned by WKD) MUST prefer
	// the entity whose UID matches the requested email.
	otherRec, _, err := GenerateKey(GenerateOptions{Name: "Other", Email: "other@example.com", Preset: PresetEd25519})
	if err != nil {
		t.Fatal(err)
	}
	otherBin, err := ExportPublicKey(*otherRec, false)
	if err != nil {
		t.Fatal(err)
	}
	pub1Bin, err := ExportPublicKey(*rec1, false)
	if err != nil {
		t.Fatal(err)
	}
	combinedBin := append(append([]byte{}, otherBin...), pub1Bin...)

	resMatched, err := finalizeLookupResult("alice@example.com", SourceWKD, combinedBin, existing)
	if err != nil {
		t.Fatalf("CODEX-B-07 multi-entity finalizeLookupResult failed: %v", err)
	}
	if !resMatched.EmailMatchesUID || resMatched.Record.Fingerprint != rec1.Fingerprint {
		t.Fatalf("CODEX-B-07 expected second matching entity %s, got fpr=%s match=%v", rec1.Fingerprint, resMatched.Record.Fingerprint, resMatched.EmailMatchesUID)
	}
	// If none match, fall back to records[0] with EmailMatchesUID=false.
	resFallback, err := finalizeLookupResult("nobody@example.com", SourceWKD, combinedBin, existing)
	if err != nil {
		t.Fatalf("CODEX-B-07 fallback finalizeLookupResult failed: %v", err)
	}
	if resFallback.EmailMatchesUID || resFallback.Record.Fingerprint != otherRec.Fingerprint {
		t.Fatalf("CODEX-B-07 expected fallback to records[0] %s with match=false, got fpr=%s match=%v", otherRec.Fingerprint, resFallback.Record.Fingerprint, resFallback.EmailMatchesUID)
	}

	// CODEX-B-07: WKD returning HTTP 200 with corrupt body MUST fall back to VKS keyserver!
	vksStatus := http.StatusOK
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/wkd-corrupt":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("corrupt-not-openpgp"))
		case "/vks":
			w.WriteHeader(vksStatus)
			if vksStatus == http.StatusOK {
				_, _ = w.Write(pub1)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	resVKS, err := lookupPublicKeyWithEndpoints(
		context.Background(),
		srv.Client(),
		"alice@example.com",
		[]string{srv.URL + "/wkd-corrupt"},
		srv.URL+"/vks",
		nil,
	)
	if err != nil {
		t.Fatalf("CODEX-B-07 expected VKS fallback after corrupt WKD 200, got err=%v", err)
	}
	if resVKS.Source != SourceKeyserver || resVKS.Record.Fingerprint != rec1.Fingerprint || !resVKS.EmailMatchesUID {
		t.Fatalf("CODEX-B-07 unexpected fallback result: %+v", resVKS)
	}

	// When both WKD (corrupt 200) and VKS (404) fail, error includes both contexts.
	vksStatus = http.StatusNotFound
	_, err = lookupPublicKeyWithEndpoints(
		context.Background(),
		srv.Client(),
		"alice@example.com",
		[]string{srv.URL + "/wkd-corrupt"},
		srv.URL+"/vks",
		nil,
	)
	if err == nil || !strings.Contains(err.Error(), "wkd:") || !strings.Contains(err.Error(), "keyserver:") {
		t.Fatalf("CODEX-B-07 expected combined wkd+keyserver error, got %v", err)
	}
}
