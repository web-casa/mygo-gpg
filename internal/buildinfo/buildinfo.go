package buildinfo

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/mygo-gpg/internal/fsutil"
)

const (
	DefaultRepo            = "web-casa/mygo-gpg"
	maxReleaseResponseSize = 256 << 10 // 256 KiB
)

var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)

type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"build_date"`
	GoVersion string `json:"go_version"`
	GOOS      string `json:"goos"`
	GOARCH    string `json:"goarch"`
}

func Current() Info {
	return Info{
		Version:   Version,
		Commit:    Commit,
		BuildDate: BuildDate,
		GoVersion: runtime.Version(),
		GOOS:      runtime.GOOS,
		GOARCH:    runtime.GOARCH,
	}
}

func Summary() string {
	return fmt.Sprintf("%s (commit=%s built=%s)", Version, Commit, BuildDate)
}

type ReleaseInfo struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	HTMLURL     string    `json:"html_url"`
	PublishedAt time.Time `json:"published_at"`
	UpdateAvail bool      `json:"update_available"`
}

// CheckLatestRelease performs an explicit, user-triggered HTTPS lookup against GitHub Releases.
// No telemetry or vault metadata is transmitted.
func CheckLatestRelease(ctx context.Context, currentVersion, repo string) (*ReleaseInfo, error) {
	repo = strings.TrimSpace(repo)
	if repo == "" {
		repo = DefaultRepo
	}
	if strings.Count(repo, "/") != 1 || strings.ContainsAny(repo, " \t\r\n?#") {
		return nil, fmt.Errorf("invalid GitHub repository %q", repo)
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: releaseRedirectPolicy,
	}
	url := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	return checkLatestReleaseWithClient(ctx, client, url, currentVersion)
}

func releaseRedirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) >= 3 {
		return errors.New("too many redirects")
	}
	if req.URL.Scheme != "https" {
		return errors.New("blocked non-HTTPS redirect")
	}
	host := strings.ToLower(req.URL.Hostname())
	if host != "api.github.com" && host != "github.com" {
		return fmt.Errorf("blocked redirect to unexpected host %q", host)
	}
	return nil
}

func checkLatestReleaseWithClient(ctx context.Context, client *http.Client, url, currentVersion string) (*ReleaseInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "mygo-gpg/"+Version)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("release check failed with HTTP %d", resp.StatusCode)
	}
	body, err := fsutil.ReadAllLimited(resp.Body, maxReleaseResponseSize)
	if err != nil {
		return nil, err
	}
	var info ReleaseInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, err
	}
	if info.TagName == "" {
		return nil, errors.New("empty release tag in GitHub response")
	}
	info.UpdateAvail = IsNewerVersion(currentVersion, info.TagName)
	return &info, nil
}

// IsNewerVersion compares two SemVer tags (with optional leading 'v' and prerelease suffix)
// and returns true only when latest is strictly greater than current.
func IsNewerVersion(current, latest string) bool {
	cur := strings.TrimPrefix(strings.TrimSpace(current), "v")
	lat := strings.TrimPrefix(strings.TrimSpace(latest), "v")
	if cur == "" || cur == "dev" || lat == "" || cur == lat {
		return false
	}
	cParts, cPre, cOK := parseSemver(cur)
	lParts, lPre, lOK := parseSemver(lat)
	if !cOK || !lOK {
		return false
	}
	for i := range 3 {
		if lParts[i] != cParts[i] {
			return lParts[i] > cParts[i]
		}
	}
	// Release version > prerelease of same X.Y.Z
	if cPre != "" && lPre == "" {
		return true
	}
	if cPre == "" && lPre != "" {
		return false
	}
	return comparePrerelease(lPre, cPre) > 0
}

// comparePrerelease implements SemVer 2.0.0 section 11.4 prerelease precedence.
func comparePrerelease(a, b string) int {
	if a == b {
		return 0
	}
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")
	for i := 0; i < len(aParts) && i < len(bParts); i++ {
		pa, pb := aParts[i], bParts[i]
		if pa == pb {
			continue
		}
		aNum := isAllASCIIDigits(pa)
		bNum := isAllASCIIDigits(pb)
		switch {
		case aNum && bNum:
			return compareNumericIdentifiers(pa, pb)
		case aNum:
			return -1
		case bNum:
			return 1
		default:
			return strings.Compare(pa, pb)
		}
	}
	switch {
	case len(aParts) < len(bParts):
		return -1
	case len(aParts) > len(bParts):
		return 1
	default:
		return 0
	}
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func compareNumericIdentifiers(a, b string) int {
	sa := strings.TrimLeft(a, "0")
	sb := strings.TrimLeft(b, "0")
	if len(sa) != len(sb) {
		if len(sa) < len(sb) {
			return -1
		}
		return 1
	}
	return strings.Compare(sa, sb)
}

func parseSemver(s string) ([3]int, string, bool) {
	var out [3]int
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	pre := ""
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	segs := strings.Split(s, ".")
	if len(segs) < 2 || len(segs) > 3 {
		return out, "", false
	}
	for i, seg := range segs {
		v, err := strconv.Atoi(seg)
		if err != nil || v < 0 {
			return out, "", false
		}
		out[i] = v
	}
	return out, pre, true
}
