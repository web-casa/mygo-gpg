package buildinfo

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
)

func TestCurrentAndSummary(t *testing.T) {
	origV, origC, origD := Version, Commit, BuildDate
	t.Cleanup(func() {
		Version, Commit, BuildDate = origV, origC, origD
	})

	Version = "1.2.3"
	Commit = "abc1234"
	BuildDate = "2026-12-21T00:00:00Z"

	info := Current()
	if info.Version != "1.2.3" || info.Commit != "abc1234" || info.BuildDate != "2026-12-21T00:00:00Z" {
		t.Fatalf("unexpected Current() info: %+v", info)
	}
	if info.GoVersion != runtime.Version() || info.GOOS != runtime.GOOS || info.GOARCH != runtime.GOARCH {
		t.Fatalf("runtime metadata mismatch: %+v", info)
	}

	got := Summary()
	want := "1.2.3 (commit=abc1234 built=2026-12-21T00:00:00Z)"
	if got != want {
		t.Fatalf("Summary() = %q, want %q", got, want)
	}
}

func TestIsNewerVersionMatrix(t *testing.T) {
	cases := []struct {
		name    string
		current string
		latest  string
		want    bool
	}{
		{"newer patch", "v1.0.0", "v1.0.1", true},
		{"newer minor", "1.0.9", "1.1.0", true},
		{"newer major", "1.9.9", "2.0.0", true},
		{"equal versions", "v1.2.3", "1.2.3", false},
		{"older latest", "v2.0.0", "v1.9.9", false},
		{"dev current", "dev", "v9.9.9", false},
		{"empty current", "", "v1.0.0", false},
		{"empty latest", "v1.0.0", "", false},
		{"release beats prerelease", "v1.2.0-rc.1", "v1.2.0", true},
		{"prerelease loses to release", "v1.2.0", "v1.2.0-rc.1", false},
		{"prerelease compare", "v1.2.0-alpha.1", "v1.2.0-beta.1", true},
		{"prerelease numeric rc.9 < rc.10", "1.0.0-rc.9", "1.0.0-rc.10", true},
		{"prerelease numeric rc.10 > rc.9", "1.0.0-rc.10", "1.0.0-rc.9", false},
		{"prerelease numeric < non-numeric", "1.0.0-alpha.1", "1.0.0-alpha.beta", true},
		{"prerelease non-numeric > numeric", "1.0.0-alpha.beta", "1.0.0-alpha.1", false},
		{"prerelease shorter < longer", "1.0.0-rc.1", "1.0.0-rc.1.1", true},
		{"prerelease longer > shorter", "1.0.0-rc.1.1", "1.0.0-rc.1", false},
		{"prerelease leading zeros numeric", "1.0.0-rc.01", "1.0.0-rc.2", true},
		{"prerelease huge numeric", "1.0.0-rc.99999999999999999999", "1.0.0-rc.100000000000000000000", true},
		{"build metadata ignored", "v1.2.3+build.1", "v1.2.4+build.2", true},
		{"two-part semver", "1.2", "1.3", true},
		{"malformed current", "not-semver", "v1.0.0", false},
		{"malformed latest", "v1.0.0", "bad", false},
		{"too many parts", "1.2.3.4", "1.2.3.5", false},
		{"negative part", "1.-2.3", "1.2.4", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsNewerVersion(tc.current, tc.latest); got != tc.want {
				t.Fatalf("IsNewerVersion(%q, %q) = %v, want %v", tc.current, tc.latest, got, tc.want)
			}
		})
	}
}

func TestCheckLatestReleaseValidationAndHTTPPaths(t *testing.T) {
	// Invalid repository formats must fail before issuing any HTTP request.
	for _, repo := range []string{"invalid", "a/b/c", "owner/repo name", "owner/repo?x=1", "owner/repo#frag"} {
		if _, err := CheckLatestRelease(context.Background(), "v1.0.0", repo); err == nil {
			t.Fatalf("expected invalid repo %q to be rejected", repo)
		}
	}

	// Redirect policy checks.
	reqHTTP, _ := http.NewRequest(http.MethodGet, "http://api.github.com/repos/a/b", nil)
	if err := releaseRedirectPolicy(reqHTTP, []*http.Request{reqHTTP}); err == nil {
		t.Fatal("expected non-HTTPS redirect to be blocked")
	}
	reqEvilHost, _ := http.NewRequest(http.MethodGet, "https://evil.example.com/latest", nil)
	if err := releaseRedirectPolicy(reqEvilHost, []*http.Request{reqEvilHost}); err == nil {
		t.Fatal("expected unexpected host redirect to be blocked")
	}
	reqOK, _ := http.NewRequest(http.MethodGet, "https://github.com/web-casa/mygo-gpg/releases", nil)
	if err := releaseRedirectPolicy(reqOK, []*http.Request{reqOK}); err != nil {
		t.Fatalf("expected github.com HTTPS redirect allowed, got %v", err)
	}
	if err := releaseRedirectPolicy(reqOK, []*http.Request{reqOK, reqOK, reqOK}); err == nil {
		t.Fatal("expected >=3 redirects to be blocked")
	}

	// Valid newer release, up-to-date, malformed semver, empty tag, invalid JSON, HTTP 403/500, canceled ctx.
	var status int
	var body string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "application/vnd.github+json" {
			t.Errorf("unexpected Accept header: %q", r.Header.Get("Accept"))
		}
		if !strings.HasPrefix(r.Header.Get("User-Agent"), "mygo-gpg/") {
			t.Errorf("unexpected User-Agent header: %q", r.Header.Get("User-Agent"))
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	// 1. Newer release available.
	status = http.StatusOK
	body = `{"tag_name":"v2.0.0","name":"Release 2.0","html_url":"https://github.com/web-casa/mygo-gpg/releases/tag/v2.0.0","published_at":"2026-12-01T00:00:00Z"}`
	info, err := checkLatestReleaseWithClient(context.Background(), srv.Client(), srv.URL, "v1.5.0")
	if err != nil {
		t.Fatalf("expected valid release response, got err=%v", err)
	}
	if !info.UpdateAvail || info.TagName != "v2.0.0" {
		t.Fatalf("unexpected ReleaseInfo: %+v", info)
	}

	// 2. Already up-to-date.
	info, err = checkLatestReleaseWithClient(context.Background(), srv.Client(), srv.URL, "v2.0.0")
	if err != nil || info.UpdateAvail {
		t.Fatalf("expected up-to-date (UpdateAvail=false), got %+v err=%v", info, err)
	}

	// 3. Malformed semver tag -> returns info with UpdateAvail=false.
	body = `{"tag_name":"nightly-build"}`
	info, err = checkLatestReleaseWithClient(context.Background(), srv.Client(), srv.URL, "v1.0.0")
	if err != nil || info.UpdateAvail {
		t.Fatalf("expected malformed semver to report UpdateAvail=false, got %+v err=%v", info, err)
	}

	// 4. Empty tag_name -> error.
	body = `{"tag_name":""}`
	if _, err := checkLatestReleaseWithClient(context.Background(), srv.Client(), srv.URL, "v1.0.0"); err == nil {
		t.Fatal("expected error for empty tag_name")
	}

	// 5. Invalid JSON -> error.
	body = `{not-json`
	if _, err := checkLatestReleaseWithClient(context.Background(), srv.Client(), srv.URL, "v1.0.0"); err == nil {
		t.Fatal("expected error for malformed JSON")
	}

	// 6. HTTP 403 rate limit & HTTP 500 -> error containing status code.
	for _, code := range []int{http.StatusForbidden, http.StatusInternalServerError} {
		status = code
		body = `{"message":"error"}`
		_, err := checkLatestReleaseWithClient(context.Background(), srv.Client(), srv.URL, "v1.0.0")
		if err == nil || !strings.Contains(err.Error(), http.StatusText(code)) && !strings.Contains(err.Error(), "HTTP ") {
			t.Fatalf("expected HTTP %d error, got %v", code, err)
		}
	}

	// 7. Canceled context.
	status = http.StatusOK
	body = `{"tag_name":"v2.0.0"}`
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := checkLatestReleaseWithClient(ctx, srv.Client(), srv.URL, "v1.0.0"); err == nil {
		t.Fatal("expected error on canceled context")
	}
}
