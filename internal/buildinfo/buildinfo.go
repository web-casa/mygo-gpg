package buildinfo

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/web-casa/mygo-pgp/internal/fsutil"
)

const (
	DefaultRepo            = "web-casa/mygo-pgp"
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
	}
	url := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "mygo-pgp/"+Version)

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
	cur := strings.TrimPrefix(strings.TrimSpace(currentVersion), "v")
	latest := strings.TrimPrefix(strings.TrimSpace(info.TagName), "v")
	info.UpdateAvail = cur != "" && cur != "dev" && cur != latest
	return &info, nil
}
