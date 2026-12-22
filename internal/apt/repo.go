package apt

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
	"github.com/web-casa/mygo-gpg/internal/fsutil"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/platform"
)

type RepoLayout string

const (
	LayoutStandard RepoLayout = "standard" // dists/<suite>/<component>/binary-<arch>/
	LayoutFlat     RepoLayout = "flat"     // Packages, Packages.gz, Release, InRelease, Release.gpg in root
)

type BuildRepoOptions struct {
	RepoRoot        string
	DebSources      []string // Paths to .deb files or directories containing .deb files
	Layout          RepoLayout
	Suite           string // e.g. "stable", "bookworm" (required for standard layout)
	Codename        string // defaults to Suite
	Component       string // e.g. "main" (default "main" for standard layout)
	Origin          string
	Label           string
	Description     string
	Architectures   []string      // Optional explicit arch list; auto-discovered from .debs if empty
	ValidFor        time.Duration // Optional Valid-Until duration (e.g. 30*24h)
	CopyDebsToPool  bool          // Copy external .debs into pool/<component>/ (standard) or repo root (flat)
	ExportPubKey    *pgp.StoredKeyRecord
	PubKeyArmorName     string // Optional e.g. "repo.asc"
	PubKeyBinName       string // Optional e.g. "repo.gpg"
	AllowV6Experimental bool   // Permit experimental OpenPGP v6 / PQC APT repository signing
}

type BuildRepoResult struct {
	RepoRoot      string       `json:"repo_root"`
	Layout        RepoLayout   `json:"layout"`
	Suite         string       `json:"suite,omitempty"`
	Component     string       `json:"component,omitempty"`
	Architectures []string     `json:"architectures"`
	PackageCount  int          `json:"package_count"`
	ReleasePath   string       `json:"release_path"`
	InReleasePath string       `json:"inrelease_path"`
	ReleaseGPG    string       `json:"release_gpg_path"`
	PubKeyAscPath string       `json:"pubkey_asc_path,omitempty"`
	PubKeyGPGPath string       `json:"pubkey_gpg_path,omitempty"`
	Generated     []string     `json:"generated_files"`
	Packages      []DebPackage `json:"packages"`
	Warnings      []string     `json:"warnings,omitempty"`
}

type RepoIndexEntry struct {
	RelPath string `json:"rel_path"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
	Status  string `json:"status"` // OK, FAILED, MISSING
	Error   string `json:"error,omitempty"`
}

type VerifyRepoResult struct {
	RepoRoot       string                     `json:"repo_root"`
	Layout         RepoLayout                 `json:"layout"`
	Suite          string                     `json:"suite,omitempty"`
	Valid          bool                       `json:"valid"`
	Status         string                     `json:"status"` // OK, NOKEY, EXPIRED, REVOKED, FAILED
	InReleaseSig   *pgp.VerifySignatureResult `json:"inrelease_sig,omitempty"`
	ReleaseGPGSig  *pgp.VerifySignatureResult `json:"release_gpg_sig,omitempty"`
	ValidUntil     *time.Time                 `json:"valid_until,omitempty"`
	ValidUntilOK   bool                       `json:"valid_until_ok"`
	IndexChecks    []RepoIndexEntry           `json:"index_checks,omitempty"`
	DebChecksCount int                        `json:"deb_checks_count,omitempty"`
	Error          string                     `json:"error,omitempty"`
}

// BuildAndSignRepo scans .deb packages, generates Packages / Packages.gz / Release,
// signs InRelease (clearsign) and Release.gpg (detached) in pure Go, and optionally exports repo pubkeys.
func BuildAndSignRepo(opts BuildRepoOptions, signerKey *packet.PrivateKey) (*BuildRepoResult, error) {
	if signerKey == nil {
		return nil, errors.New("signing private key is required")
	}
	if signerKey.Encrypted {
		return nil, errors.New("signing private key is locked")
	}
	isV6OrPQ := pgp.IsV6OrPostQuantumKey(&signerKey.PublicKey)
	if isV6OrPQ && !opts.AllowV6Experimental {
		return nil, pgp.ErrV6PackageSigningUnsupported
	}
	if strings.TrimSpace(opts.RepoRoot) == "" {
		return nil, errors.New("repository root directory is required")
	}
	repoRoot, err := filepath.Abs(opts.RepoRoot)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		return nil, err
	}

	layout := opts.Layout
	if layout == "" {
		layout = LayoutStandard
	}
	if layout != LayoutStandard && layout != LayoutFlat {
		return nil, fmt.Errorf("unsupported APT layout %q (use standard or flat)", layout)
	}
	suite := strings.TrimSpace(opts.Suite)
	component := strings.TrimSpace(opts.Component)
	if layout == LayoutStandard {
		if suite == "" {
			suite = "stable"
		}
		if component == "" {
			component = "main"
		}
		if err := validateRepoToken(suite, "suite"); err != nil {
			return nil, err
		}
		if err := validateRepoToken(component, "component"); err != nil {
			return nil, err
		}
	}
	codename := strings.TrimSpace(opts.Codename)
	if codename == "" {
		codename = suite
	}
	origin := strings.TrimRight(opts.Origin, " \t")
	label := strings.TrimRight(opts.Label, " \t")
	description := strings.TrimRight(opts.Description, " \t")
	for _, hf := range []struct {
		name  string
		value string
	}{
		{"suite", suite},
		{"component", component},
		{"origin", origin},
		{"label", label},
		{"codename", codename},
		{"description", description},
	} {
		if err := validateDebControlText(hf.value, "Release "+hf.name); err != nil {
			return nil, fmt.Errorf("APT Release %s invalid: %w", hf.name, err)
		}
	}
	for _, a := range opts.Architectures {
		if err := validateDebControlText(strings.TrimSpace(a), "Release architectures"); err != nil {
			return nil, fmt.Errorf("APT Release architecture invalid: %w", err)
		}
	}

	debPaths, err := collectDebPaths(opts.DebSources, repoRoot)
	if err != nil {
		return nil, err
	}
	if len(debPaths) == 0 {
		return nil, errors.New("no .deb packages found to index")
	}

	packages := make([]DebPackage, 0, len(debPaths))
	archSet := make(map[string]bool)
	for _, a := range opts.Architectures {
		a = strings.TrimSpace(a)
		if a != "" {
			archSet[a] = true
		}
	}

	targetHashes := make(map[string]string) // targetPath -> sha256 (tracks BOTH in-repo and copied pool targets!)
	for _, srcPath := range debPaths {
		absSrc, err := filepath.Abs(srcPath)
		if err != nil {
			return nil, err
		}
		targetPath := absSrc
		if !fsutil.IsWithinDir(absSrc, repoRoot) {
			if !opts.CopyDebsToPool {
				return nil, fmt.Errorf("deb package %q is outside repo root %q (enable CopyDebsToPool or place packages inside repo root)", absSrc, repoRoot)
			}
			destDir := repoRoot
			if layout == LayoutStandard {
				destDir = filepath.Join(repoRoot, "pool", component)
			}
			if err := os.MkdirAll(destDir, 0o755); err != nil {
				return nil, err
			}
			targetPath = filepath.Join(destDir, filepath.Base(absSrc))
			srcHash, _, err := fsutil.HashFileSHA256(absSrc)
			if err != nil {
				return nil, err
			}
			if prevHash, seen := targetHashes[targetPath]; seen {
				if prevHash == srcHash {
					continue // Identical duplicate file; skip cleanly.
				}
				return nil, fmt.Errorf("conflicting .deb basename %q: two different packages map to %s", filepath.Base(absSrc), targetPath)
			}
			// Check if an existing file already sits at targetPath on disk with different content.
			if existingHash, _, statErr := fsutil.HashFileSHA256(targetPath); statErr == nil && existingHash != srcHash {
				return nil, fmt.Errorf("refusing to overwrite existing conflicting .deb at %s", targetPath)
			}
			if err := copyFileAtomic(absSrc, targetPath); err != nil {
				return nil, err
			}
			targetHashes[targetPath] = srcHash
		} else {
			if _, err := ensurePathWithinRootNoSymlink(repoRoot, absSrc); err != nil {
				return nil, err
			}
			inHash, _, err := fsutil.HashFileSHA256(absSrc)
			if err != nil {
				return nil, err
			}
			if prevHash, seen := targetHashes[targetPath]; seen {
				if prevHash == inHash {
					continue
				}
				return nil, fmt.Errorf("conflicting .deb path %s", targetPath)
			}
			targetHashes[targetPath] = inHash
		}

		pkg, err := InspectDeb(targetPath)
		if err != nil {
			return nil, fmt.Errorf("inspect %s: %w", targetPath, err)
		}
		rel, err := filepath.Rel(repoRoot, targetPath)
		if err != nil {
			return nil, err
		}
		relSlash := filepath.ToSlash(rel)
		if strings.ContainsAny(relSlash, "\r\n\x00\t") || strings.HasPrefix(relSlash, " ") || strings.HasPrefix(relSlash, "-") {
			return nil, fmt.Errorf("unsafe .deb relative filename %q for APT Packages index", relSlash)
		}
		pkg.Filename = relSlash
		packages = append(packages, *pkg)
		if pkg.Architecture != "all" {
			archSet[pkg.Architecture] = true
		}
	}

	// Deterministic package order by Name, Version, Architecture, Filename.
	sort.Slice(packages, func(i, j int) bool {
		if packages[i].Package != packages[j].Package {
			return packages[i].Package < packages[j].Package
		}
		if packages[i].Version != packages[j].Version {
			return packages[i].Version < packages[j].Version
		}
		if packages[i].Architecture != packages[j].Architecture {
			return packages[i].Architecture < packages[j].Architecture
		}
		return packages[i].Filename < packages[j].Filename
	})

	var arches []string
	if len(archSet) == 0 {
		// Only Architecture: all packages exist.
		arches = []string{"all"}
	} else {
		for a := range archSet {
			arches = append(arches, a)
		}
		sort.Strings(arches)
	}

	type indexFileMeta struct {
		relPath string
		size    int64
		md5     string
		sha1    string
		sha256  string
		sha512  string
	}
	var releaseDir string
	var indexFiles []indexFileMeta
	var generatedPaths []string

	writeIndexPair := func(baseDir, relPrefix string, list []DebPackage) error {
		var plainBuf bytes.Buffer
		for _, p := range list {
			if err := ValidateDebPackageFields(p); err != nil {
				return fmt.Errorf("invalid APT stanza fields for %s: %w", p.Package, err)
			}
			plainBuf.WriteString(RenderPackagesStanza(p))
		}
		plainBytes := plainBuf.Bytes()

		var gzBuf bytes.Buffer
		gw := gzip.NewWriter(&gzBuf)
		if _, err := gw.Write(plainBytes); err != nil {
			_ = gw.Close()
			return err
		}
		if err := gw.Close(); err != nil {
			return err
		}
		gzBytes := gzBuf.Bytes()

		pkgPath := filepath.Join(baseDir, "Packages")
		gzPath := filepath.Join(baseDir, "Packages.gz")
		if _, err := fsutil.WriteFileAtomic(pkgPath, plainBytes, 0o644); err != nil {
			return err
		}
		if _, err := fsutil.WriteFileAtomic(gzPath, gzBytes, 0o644); err != nil {
			return err
		}
		generatedPaths = append(generatedPaths, pkgPath, gzPath)

		relPlain := "Packages"
		relGz := "Packages.gz"
		if relPrefix != "" {
			relPlain = relPrefix + "/Packages"
			relGz = relPrefix + "/Packages.gz"
		}
		indexFiles = append(indexFiles,
			computeIndexMeta(relPlain, plainBytes),
			computeIndexMeta(relGz, gzBytes),
		)
		return nil
	}

	if layout == LayoutStandard {
		releaseDir = filepath.Join(repoRoot, "dists", suite)
		for _, arch := range arches {
			if err := validateRepoToken(arch, "architecture"); err != nil {
				return nil, err
			}
			var matched []DebPackage
			for _, p := range packages {
				if p.Architecture == arch || p.Architecture == "all" {
					matched = append(matched, p)
				}
			}
			relPrefix := fmt.Sprintf("%s/binary-%s", component, arch)
			binDir := filepath.Join(releaseDir, component, "binary-"+arch)
			if err := os.MkdirAll(binDir, 0o755); err != nil {
				return nil, err
			}
			if err := writeIndexPair(binDir, relPrefix, matched); err != nil {
				return nil, err
			}
		}
	} else {
		releaseDir = repoRoot
		if err := writeIndexPair(repoRoot, "", packages); err != nil {
			return nil, err
		}
	}

	sort.Slice(indexFiles, func(i, j int) bool {
		return indexFiles[i].relPath < indexFiles[j].relPath
	})

	now := time.Now().UTC()
	var relBuf bytes.Buffer
	if origin != "" {
		fmt.Fprintf(&relBuf, "Origin: %s\n", origin)
	}
	if label != "" {
		fmt.Fprintf(&relBuf, "Label: %s\n", label)
	}
	if suite != "" {
		fmt.Fprintf(&relBuf, "Suite: %s\n", suite)
	}
	if codename != "" {
		fmt.Fprintf(&relBuf, "Codename: %s\n", codename)
	}
	fmt.Fprintf(&relBuf, "Date: %s\n", now.Format("Mon, 02 Jan 2006 15:04:05 UTC"))
	if opts.ValidFor > 0 {
		fmt.Fprintf(&relBuf, "Valid-Until: %s\n", now.Add(opts.ValidFor).Format("Mon, 02 Jan 2006 15:04:05 UTC"))
	}
	if layout == LayoutStandard {
		fmt.Fprintf(&relBuf, "Architectures: %s\n", strings.Join(arches, " "))
		fmt.Fprintf(&relBuf, "Components: %s\n", component)
	}
	if description != "" {
		fmt.Fprintf(&relBuf, "Description: %s\n", description)
	}
	relBuf.WriteString("MD5Sum:\n")
	for _, f := range indexFiles {
		fmt.Fprintf(&relBuf, " %s %16d %s\n", f.md5, f.size, f.relPath)
	}
	relBuf.WriteString("SHA1:\n")
	for _, f := range indexFiles {
		fmt.Fprintf(&relBuf, " %s %16d %s\n", f.sha1, f.size, f.relPath)
	}
	relBuf.WriteString("SHA256:\n")
	for _, f := range indexFiles {
		fmt.Fprintf(&relBuf, " %s %16d %s\n", f.sha256, f.size, f.relPath)
	}
	relBuf.WriteString("SHA512:\n")
	for _, f := range indexFiles {
		fmt.Fprintf(&relBuf, " %s %16d %s\n", f.sha512, f.size, f.relPath)
	}
	releaseBytes := relBuf.Bytes()

	releasePath := filepath.Join(releaseDir, "Release")
	inReleasePath := filepath.Join(releaseDir, "InRelease")
	releaseGPGPath := filepath.Join(releaseDir, "Release.gpg")

	inReleaseBytes, err := pgp.SignCleartext(releaseBytes, signerKey)
	if err != nil {
		return nil, fmt.Errorf("clearsign InRelease: %w", err)
	}
	releaseGPGBytes, err := pgp.SignDetached(bytes.NewReader(releaseBytes), signerKey, true)
	if err != nil {
		return nil, fmt.Errorf("sign Release.gpg: %w", err)
	}

	if _, err := fsutil.WriteFileAtomic(releasePath, releaseBytes, 0o644); err != nil {
		return nil, err
	}
	if _, err := fsutil.WriteFileAtomic(inReleasePath, inReleaseBytes, 0o644); err != nil {
		return nil, err
	}
	if _, err := fsutil.WriteFileAtomic(releaseGPGPath, releaseGPGBytes, 0o644); err != nil {
		return nil, err
	}
	generatedPaths = append(generatedPaths, releasePath, inReleasePath, releaseGPGPath)

	res := &BuildRepoResult{
		RepoRoot:      repoRoot,
		Layout:        layout,
		Suite:         suite,
		Component:     component,
		Architectures: arches,
		PackageCount:  len(packages),
		ReleasePath:   releasePath,
		InReleasePath: inReleasePath,
		ReleaseGPG:    releaseGPGPath,
		Generated:     generatedPaths,
		Packages:      packages,
	}
	if isV6OrPQ {
		res.Warnings = append(res.Warnings, "Experimental OpenPGP v6/PQC APT signatures generated; target verifiers (e.g. sqv/gpgv) must support OpenPGP v6/PQC")
	}

	if opts.ExportPubKey != nil {
		if opts.PubKeyArmorName != "" {
			ascBytes, err := pgp.ExportPublicKey(*opts.ExportPubKey, true)
			if err != nil {
				return nil, err
			}
			ascPath := filepath.Join(repoRoot, filepath.Base(opts.PubKeyArmorName))
			if _, err := fsutil.WriteFileAtomic(ascPath, ascBytes, 0o644); err != nil {
				return nil, err
			}
			res.PubKeyAscPath = ascPath
			res.Generated = append(res.Generated, ascPath)
		}
		if opts.PubKeyBinName != "" {
			binBytes, err := pgp.ExportPublicKey(*opts.ExportPubKey, false)
			if err != nil {
				return nil, err
			}
			binPath := filepath.Join(repoRoot, filepath.Base(opts.PubKeyBinName))
			if _, err := fsutil.WriteFileAtomic(binPath, binBytes, 0o644); err != nil {
				return nil, err
			}
			res.PubKeyGPGPath = binPath
			res.Generated = append(res.Generated, binPath)
		}
	}

	return res, nil
}

// VerifyRepo verifies an APT repository (standard dists/<suite> or flat layout):
// checks InRelease clearsign, Release.gpg detached sig, content consistency with Release,
// Valid-Until expiry, every SHA256 index file entry, and optionally every listed .deb file.
func VerifyRepo(repoRoot, suite string, keyring openpgp.EntityList, verifyDebs bool) (*VerifyRepoResult, error) {
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, err
	}
	if resolvedRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = resolvedRoot
	}
	layout := LayoutFlat
	releaseDir := absRoot
	if strings.TrimSpace(suite) != "" {
		if err := validateRepoToken(suite, "suite"); err != nil {
			return nil, err
		}
		layout = LayoutStandard
		releaseDir = filepath.Join(absRoot, "dists", suite)
	} else {
		// Auto-detect: if neither Release nor InRelease exists at root, inspect dists/<single-suite>.
		_, relStatErr := os.Lstat(filepath.Join(absRoot, "Release"))
		_, inRelStatErr := os.Lstat(filepath.Join(absRoot, "InRelease"))
		if errors.Is(relStatErr, os.ErrNotExist) && errors.Is(inRelStatErr, os.ErrNotExist) {
			distsEntries, readErr := os.ReadDir(filepath.Join(absRoot, "dists"))
			if readErr == nil {
				var suites []string
				for _, e := range distsEntries {
					if e.IsDir() {
						suites = append(suites, e.Name())
					}
				}
				if len(suites) == 1 {
					if err := validateRepoToken(suites[0], "suite"); err != nil {
						return nil, err
					}
					suite = suites[0]
					layout = LayoutStandard
					releaseDir = filepath.Join(absRoot, "dists", suite)
				}
			}
		}
	}

	res := &VerifyRepoResult{
		RepoRoot:     absRoot,
		Layout:       layout,
		Suite:        suite,
		ValidUntilOK: true,
	}

	releaseBytes, relErr := readFileWithinRoot(absRoot, filepath.Join(releaseDir, "Release"), 16<<20)
	inReleaseBytes, inErr := readFileWithinRoot(absRoot, filepath.Join(releaseDir, "InRelease"), 16<<20)
	releaseGPGBytes, gpgErr := readFileWithinRoot(absRoot, filepath.Join(releaseDir, "Release.gpg"), 1<<20)

	inReleaseOnly := false
	if relErr != nil {
		if errors.Is(relErr, os.ErrNotExist) && inErr == nil {
			inReleaseOnly = true
		} else {
			res.Status = "FAILED"
			res.Error = fmt.Sprintf("read Release: %v", relErr)
			return res, nil
		}
	}
	if inErr != nil && gpgErr != nil {
		res.Status = "FAILED"
		res.Error = "neither InRelease nor Release.gpg is present"
		return res, nil
	}

	sigStatuses := make([]string, 0, 2)
	if inErr == nil {
		clearRes, err := pgp.VerifyCleartext(inReleaseBytes, keyring)
		if err != nil {
			return nil, err
		}
		res.InReleaseSig = &clearRes.VerifySignatureResult
		if inReleaseOnly {
			if clearRes.Valid {
				block, _ := clearsign.Decode(bytes.TrimLeft(inReleaseBytes, "\r\n"))
				if block == nil {
					res.InReleaseSig.Valid = false
					res.InReleaseSig.Status = "FAILED"
					res.InReleaseSig.Error = "failed to decode InRelease cleartext body"
				} else {
					releaseBytes = block.Plaintext
				}
			}
		} else if clearRes.Valid {
			normClear := normalizeReleaseForCompare(clearRes.Plaintext)
			normRel := normalizeReleaseForCompare(string(releaseBytes))
			if normClear != normRel {
				res.InReleaseSig.Valid = false
				res.InReleaseSig.Status = "FAILED"
				res.InReleaseSig.Error = "InRelease plaintext does not match Release file"
			}
		}
		sigStatuses = append(sigStatuses, res.InReleaseSig.Status)
	}
	if gpgErr == nil && (!inReleaseOnly || (res.InReleaseSig != nil && res.InReleaseSig.Valid)) {
		detRes, err := pgp.VerifyDetached(bytes.NewReader(releaseBytes), bytes.NewReader(releaseGPGBytes), keyring)
		if err != nil {
			return nil, err
		}
		res.ReleaseGPGSig = detRes
		sigStatuses = append(sigStatuses, detRes.Status)
	}

	for _, st := range sigStatuses {
		if st != "OK" {
			res.Status = st
			res.Error = "APT Release signature verification failed (" + st + ")"
			return res, nil
		}
	}

	// Parse Release fields (Valid-Until and SHA256 file list), rejecting duplicate critical fields.
	fields, err := ParseDeb822(releaseBytes)
	if err != nil {
		res.Status = "FAILED"
		res.Error = fmt.Sprintf("parse Release metadata: %v", err)
		return res, nil
	}
	if countDebField(fields, "Valid-Until") > 1 || countDebField(fields, "SHA256") > 1 {
		res.Status = "FAILED"
		res.Error = "Release file contains duplicate Valid-Until or SHA256 sections"
		return res, nil
	}
	if validUntilStr := getDebField(fields, "Valid-Until"); validUntilStr != "" {
		vu, parseErr := parseAPTTime(validUntilStr)
		if parseErr != nil {
			res.Status = "FAILED"
			res.ValidUntilOK = false
			res.Error = fmt.Sprintf("invalid Valid-Until timestamp %q: %v", validUntilStr, parseErr)
			return res, nil
		}
		res.ValidUntil = &vu
		if vu.Before(time.Now().UTC()) {
			res.Status = "EXPIRED"
			res.ValidUntilOK = false
			res.Error = fmt.Sprintf("APT repository Release expired at %s", vu.Format(time.RFC3339))
			return res, nil
		}
	}

	sha256Block := getDebField(fields, "SHA256")
	if sha256Block == "" {
		res.Status = "FAILED"
		res.Error = "Release file missing SHA256 checksum section"
		return res, nil
	}

	entries, err := parseReleaseHashLines(sha256Block)
	if err != nil {
		res.Status = "FAILED"
		res.Error = err.Error()
		return res, nil
	}
	if len(entries) == 0 {
		res.Status = "FAILED"
		res.Error = "Release SHA256 section contains no entries"
		return res, nil
	}

	allFilesOK := true
	byDir := make(map[string][]pkgIndexSource)
	var unsupportedPkgIndices []string
	for _, ent := range entries {
		cleanRel, skip, vErr := fsutil.ValidateArchiveEntryPath(ent.RelPath, 16)
		if vErr != nil || skip {
			ent.Status = "FAILED"
			ent.Error = "unsafe path in Release file"
			allFilesOK = false
			res.IndexChecks = append(res.IndexChecks, ent)
			continue
		}
		fullPath := filepath.Join(releaseDir, cleanRel)
		gotHash, gotSize, hErr := hashFileWithinRoot(absRoot, fullPath)
		if hErr != nil {
			ent.Status = "MISSING"
			ent.Error = hErr.Error()
			allFilesOK = false
		} else if gotSize != ent.Size || !strings.EqualFold(gotHash, ent.SHA256) {
			ent.Status = "FAILED"
			ent.Error = fmt.Sprintf("checksum/size mismatch (got size=%d sha256=%s)", gotSize, gotHash)
			allFilesOK = false
		} else {
			ent.Status = "OK"
			base := filepath.Base(cleanRel)
			dirKey := filepath.Dir(cleanRel)
			switch base {
			case "Packages":
				byDir[dirKey] = append(byDir[dirKey], pkgIndexSource{path: fullPath, format: ""})
			case "Packages.gz":
				byDir[dirKey] = append(byDir[dirKey], pkgIndexSource{path: fullPath, format: "gz"})
			case "Packages.xz":
				byDir[dirKey] = append(byDir[dirKey], pkgIndexSource{path: fullPath, format: "xz"})
			case "Packages.zst":
				byDir[dirKey] = append(byDir[dirKey], pkgIndexSource{path: fullPath, format: "zst"})
			default:
				if strings.HasPrefix(base, "Packages.") {
					unsupportedPkgIndices = append(unsupportedPkgIndices, cleanRel)
				}
			}
		}
		res.IndexChecks = append(res.IndexChecks, ent)
	}
	if !allFilesOK {
		res.Status = "FAILED"
		res.Error = "one or more APT index files failed SHA-256 verification"
		return res, nil
	}

	if verifyDebs {
		if len(byDir) == 0 {
			res.Status = "FAILED"
			if len(unsupportedPkgIndices) > 0 {
				res.Error = fmt.Sprintf("unsupported APT Packages index compression format(s): %s", strings.Join(unsupportedPkgIndices, ", "))
			} else {
				res.Error = "Release file contains no recognizable Packages index to verify .deb files"
			}
			return res, nil
		}
		// Pick one canonical index per binary-<arch> dir (prefer plain -> gz -> xz -> zst).
		dirKeys := make([]string, 0, len(byDir))
		for k := range byDir {
			dirKeys = append(dirKeys, k)
		}
		sort.Strings(dirKeys)
		checkedDebs := make(map[string]verifiedDebMeta)
		for _, dk := range dirKeys {
			chosen := pickPreferredIndex(byDir[dk])
			count, err := verifyPackagesDebs(absRoot, chosen.path, chosen.format, checkedDebs)
			if err != nil {
				res.Status = "FAILED"
				res.Error = err.Error()
				return res, nil
			}
			res.DebChecksCount += count
		}
	}

	res.Valid = true
	res.Status = "OK"
	return res, nil
}

type verifiedDebMeta struct {
	size   int64
	sha256 string
}

type pkgIndexSource struct {
	path   string
	format string // "", "gz", "xz", "zst"
}

func pickPreferredIndex(list []pkgIndexSource) pkgIndexSource {
	rank := map[string]int{"": 0, "gz": 1, "xz": 2, "zst": 3}
	best := list[0]
	for _, item := range list[1:] {
		if rank[item.format] < rank[best.format] {
			best = item
		}
	}
	return best
}

func verifyPackagesDebs(repoRoot, packagesPath, format string, seen map[string]verifiedDebMeta) (int, error) {
	raw, err := readFileWithinRoot(repoRoot, packagesPath, 32<<20)
	if err != nil {
		return 0, err
	}
	switch format {
	case "":
		// already plain text
	case "gz":
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return 0, fmt.Errorf("open %s: %w", packagesPath, err)
		}
		unpacked, readErr := fsutil.ReadAllLimited(gr, 32<<20)
		closeErr := gr.Close()
		if readErr != nil {
			return 0, fmt.Errorf("decompress %s: %w", packagesPath, readErr)
		}
		if closeErr != nil {
			return 0, closeErr
		}
		raw = unpacked
	case "xz":
		xr, err := xz.ReaderConfig{DictCap: 16 << 20}.NewReader(bytes.NewReader(raw))
		if err != nil {
			return 0, fmt.Errorf("open %s: %w", packagesPath, err)
		}
		unpacked, readErr := fsutil.ReadAllLimited(xr, 32<<20)
		if readErr != nil {
			return 0, fmt.Errorf("decompress %s: %w", packagesPath, readErr)
		}
		raw = unpacked
	case "zst":
		zr, err := zstd.NewReader(bytes.NewReader(raw), zstd.WithDecoderMaxWindow(16<<20), zstd.WithDecoderMaxMemory(32<<20), zstd.WithDecoderConcurrency(1))
		if err != nil {
			return 0, fmt.Errorf("open %s: %w", packagesPath, err)
		}
		unpacked, readErr := fsutil.ReadAllLimited(zr, 32<<20)
		zr.Close()
		if readErr != nil {
			return 0, fmt.Errorf("decompress %s: %w", packagesPath, readErr)
		}
		raw = unpacked
	default:
		return 0, fmt.Errorf("unsupported APT Packages index format %q", format)
	}
	stanzas, err := splitDeb822Stanzas(raw)
	if err != nil {
		return 0, fmt.Errorf("split Packages stanzas in %s: %w", packagesPath, err)
	}
	checked := 0
	for _, st := range stanzas {
		fields, err := ParseDeb822(st)
		if err != nil {
			return checked, fmt.Errorf("parse Packages stanza in %s: %w", packagesPath, err)
		}
		rel := getDebField(fields, "Filename")
		expectedHash := getDebField(fields, "SHA256")
		expectedSizeStr := getDebField(fields, "Size")
		if rel == "" || expectedHash == "" || expectedSizeStr == "" {
			return checked, fmt.Errorf("apt Packages stanza missing Filename/Size/SHA256 in %s", packagesPath)
		}
		cleanRel, skip, err := fsutil.ValidateArchiveEntryPath(rel, 16)
		if err != nil || skip {
			return checked, fmt.Errorf("unsafe deb Filename %q in Packages", rel)
		}
		expectedSize, err := strconv.ParseInt(expectedSizeStr, 10, 64)
		if err != nil {
			return checked, fmt.Errorf("invalid Size %q for %s", expectedSizeStr, rel)
		}
		if meta, ok := seen[cleanRel]; ok {
			if expectedSize != meta.size || !strings.EqualFold(expectedHash, meta.sha256) {
				return checked, fmt.Errorf("conflicting metadata for duplicate package path %s", cleanRel)
			}
			continue
		}
		gotHash, gotSize, err := hashFileWithinRoot(repoRoot, filepath.Join(repoRoot, cleanRel))
		if err != nil {
			return checked, fmt.Errorf("verify deb %s: %w", rel, err)
		}
		if gotSize != expectedSize || !strings.EqualFold(gotHash, expectedHash) {
			return checked, fmt.Errorf("deb %s SHA-256/size mismatch", rel)
		}
		seen[cleanRel] = verifiedDebMeta{size: expectedSize, sha256: strings.ToLower(expectedHash)}
		checked++
	}
	return checked, nil
}

func countDebField(fields []DebField, key string) int {
	n := 0
	for _, f := range fields {
		if strings.EqualFold(f.Name, key) {
			n++
		}
	}
	return n
}

func ensurePathWithinRootNoSymlink(rootDir, targetPath string) (string, error) {
	info, err := os.Lstat(targetPath)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("refusing symlink inside APT repository: %s", targetPath)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("refusing non-regular file inside APT repository: %s", targetPath)
	}
	resolvedRoot, err := filepath.EvalSymlinks(rootDir)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(targetPath)
	if err != nil {
		return "", err
	}
	if !fsutil.IsWithinDir(resolved, resolvedRoot) {
		return "", fmt.Errorf("path %s resolves outside APT repository root %s", targetPath, rootDir)
	}
	return resolved, nil
}

func readFileWithinRoot(rootDir, targetPath string, limit int64) ([]byte, error) {
	resolved, err := ensurePathWithinRootNoSymlink(rootDir, targetPath)
	if err != nil {
		return nil, err
	}
	return fsutil.ReadFileLimited(resolved, limit)
}

func hashFileWithinRoot(rootDir, targetPath string) (string, int64, error) {
	resolved, err := ensurePathWithinRootNoSymlink(rootDir, targetPath)
	if err != nil {
		return "", 0, err
	}
	return fsutil.HashFileSHA256(resolved)
}

func splitDeb822Stanzas(raw []byte) ([][]byte, error) {
	var out [][]byte
	var cur bytes.Buffer
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			if cur.Len() > 0 {
				cp := make([]byte, cur.Len())
				copy(cp, cur.Bytes())
				out = append(out, cp)
				cur.Reset()
			}
			continue
		}
		cur.WriteString(line)
		cur.WriteByte('\n')
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if cur.Len() > 0 {
		out = append(out, cur.Bytes())
	}
	return out, nil
}

func parseReleaseHashLines(block string) ([]RepoIndexEntry, error) {
	var entries []RepoIndexEntry
	for _, line := range strings.Split(block, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 3 {
			return nil, fmt.Errorf("malformed Release checksum line %q", line)
		}
		sz, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || sz < 0 {
			return nil, fmt.Errorf("invalid file size in Release checksum line %q", line)
		}
		entries = append(entries, RepoIndexEntry{
			SHA256:  parts[0],
			Size:    sz,
			RelPath: parts[2],
		})
	}
	return entries, nil
}

func parseAPTTime(value string) (time.Time, error) {
	formats := []string{
		"Mon, 02 Jan 2006 15:04:05 UTC",
		"Mon, 02 Jan 2006 15:04:05 MST",
		time.RFC1123Z,
		time.RFC1123,
	}
	for _, layout := range formats {
		if t, err := time.Parse(layout, strings.TrimSpace(value)); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized APT timestamp format %q", value)
}

func computeIndexMeta(relPath string, data []byte) struct {
	relPath string
	size    int64
	md5     string
	sha1    string
	sha256  string
	sha512  string
} {
	m := md5.Sum(data)
	s1 := sha1.Sum(data)
	s256 := sha256.Sum256(data)
	s512 := sha512.Sum512(data)
	return struct {
		relPath string
		size    int64
		md5     string
		sha1    string
		sha256  string
		sha512  string
	}{
		relPath: relPath,
		size:    int64(len(data)),
		md5:     hex.EncodeToString(m[:]),
		sha1:    hex.EncodeToString(s1[:]),
		sha256:  hex.EncodeToString(s256[:]),
		sha512:  hex.EncodeToString(s512[:]),
	}
}

func collectDebPaths(sources []string, defaultDir string) ([]string, error) {
	if len(sources) == 0 {
		sources = []string{defaultDir}
	}
	seen := make(map[string]bool)
	var out []string
	for _, src := range sources {
		info, err := os.Stat(src)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			if !strings.HasSuffix(strings.ToLower(src), ".deb") {
				return nil, fmt.Errorf("%s is not a .deb file", src)
			}
			abs, err := filepath.Abs(src)
			if err != nil {
				return nil, err
			}
			if !seen[abs] {
				seen[abs] = true
				out = append(out, abs)
			}
			continue
		}
		err = filepath.WalkDir(src, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if !d.IsDir() && strings.HasSuffix(strings.ToLower(d.Name()), ".deb") {
				abs, err := filepath.Abs(p)
				if err != nil {
					return err
				}
				if !seen[abs] {
					seen[abs] = true
					out = append(out, abs)
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

func normalizeReleaseForCompare(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " \t")
	}
	return strings.TrimRight(strings.Join(lines, "\n"), "\n")
}

func validateRepoToken(v, field string) error {
	if v == "" || strings.ContainsAny(v, "/\\ \t\r\n\x00") || v == "." || v == ".." {
		return fmt.Errorf("invalid APT %s %q", field, v)
	}
	return nil
}

func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".deb-copy-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := platform.ReplaceFileAtomic(tmpName, dst); err != nil {
		return err
	}
	committed = true
	return nil
}
