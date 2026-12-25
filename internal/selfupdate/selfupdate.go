// Package selfupdate downloads, verifies, and atomically replaces the running
// agsecret binary from GitHub Releases.
package selfupdate

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultBaseURL   = "https://github.com/agyard/agsecret"
	maxChecksumBytes = 1 << 20   // 1 MiB
	maxArchiveBytes  = 256 << 20 // 256 MiB
	maxBinaryBytes   = 256 << 20 // 256 MiB
)

var validTagRE = regexp.MustCompile(`^v[0-9A-Za-z][0-9A-Za-z._+-]*$`)

// Options configures a self-update check or execution.
type Options struct {
	CurrentVersion string
	TargetVersion  string
	CheckOnly      bool
	Force          bool
	BaseURL        string
	GOOS           string
	GOARCH         string
	Executable     string
	HTTPClient     *http.Client
}

// Result describes the outcome of a self-update check or execution.
type Result struct {
	CurrentVersion  string `json:"current_version"`
	TargetVersion   string `json:"target_version"`
	UpdateAvailable bool   `json:"update_available"`
	Updated         bool   `json:"updated"`
	Executable      string `json:"executable,omitempty"`
}

type releaseAsset struct {
	archiveName string
	binaryName  string
	isZip       bool
}

func assetFor(goos, goarch, tag string) (releaseAsset, error) {
	ver := strings.TrimPrefix(tag, "v")
	switch goos + "/" + goarch {
	case "linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64":
		return releaseAsset{
			archiveName: fmt.Sprintf("agsecret_%s_%s_%s.tar.gz", ver, goos, goarch),
			binaryName:  "agsecret",
		}, nil
	case "windows/amd64", "windows/arm64":
		return releaseAsset{
			archiveName: fmt.Sprintf("agsecret_%s_%s_%s.zip", ver, goos, goarch),
			binaryName:  "agsecret.exe",
			isZip:       true,
		}, nil
	default:
		return releaseAsset{}, fmt.Errorf("self-update is not supported on %s/%s", goos, goarch)
	}
}

func normalizeTag(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("version cannot be empty")
	}
	if !strings.HasPrefix(s, "v") {
		s = "v" + s
	}
	if !validTagRE.MatchString(s) || strings.Contains(s, "..") {
		return "", fmt.Errorf("invalid release version %q", raw)
	}
	return s, nil
}

// Run checks for and optionally installs an agsecret release.
func Run(ctx context.Context, opts Options) (Result, error) {
	if opts.BaseURL == "" {
		opts.BaseURL = DefaultBaseURL
	}
	opts.BaseURL = strings.TrimRight(opts.BaseURL, "/")
	if opts.GOOS == "" {
		opts.GOOS = runtime.GOOS
	}
	if opts.GOARCH == "" {
		opts.GOARCH = runtime.GOARCH
	}
	if opts.CurrentVersion == "" {
		opts.CurrentVersion = "dev"
	}

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}

	var (
		targetTag string
		err       error
	)
	explicitVersion := strings.TrimSpace(opts.TargetVersion) != ""
	if explicitVersion {
		targetTag, err = normalizeTag(opts.TargetVersion)
		if err != nil {
			return Result{}, err
		}
	} else {
		targetTag, err = resolveLatestTag(ctx, client, opts.BaseURL, opts.CurrentVersion)
		if err != nil {
			return Result{}, err
		}
	}

	asset, err := assetFor(opts.GOOS, opts.GOARCH, targetTag)
	if err != nil {
		return Result{}, err
	}

	res := Result{
		CurrentVersion: opts.CurrentVersion,
		TargetVersion:  targetTag,
	}

	if explicitVersion {
		res.UpdateAvailable = !sameVersion(opts.CurrentVersion, targetTag)
	} else {
		cmp, ok := compareVersions(opts.CurrentVersion, targetTag)
		res.UpdateAvailable = !ok || cmp < 0
	}

	if opts.CheckOnly {
		return res, nil
	}
	if !res.UpdateAvailable && !opts.Force {
		return res, nil
	}

	exePath := opts.Executable
	if exePath == "" {
		exePath, err = os.Executable()
		if err != nil {
			return Result{}, fmt.Errorf("resolve executable path: %w", err)
		}
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	res.Executable = exePath

	mode := os.FileMode(0o755)
	if st, err := os.Stat(exePath); err == nil {
		mode = st.Mode().Perm() | 0o100
	}

	downloadBase := opts.BaseURL + "/releases/download/" + url.PathEscape(targetTag)
	expectedDigest, err := fetchExpectedSHA256(ctx, client, downloadBase+"/checksums.txt", asset.archiveName, opts.CurrentVersion)
	if err != nil {
		return Result{}, err
	}

	tmpDir, err := os.MkdirTemp("", "agsecret-update-*")
	if err != nil {
		return Result{}, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	archivePath := filepath.Join(tmpDir, asset.archiveName)
	if err := downloadAndVerify(ctx, client, downloadBase+"/"+url.PathEscape(asset.archiveName), archivePath, expectedDigest, opts.CurrentVersion); err != nil {
		return Result{}, err
	}

	stagedFile, err := os.CreateTemp(filepath.Dir(exePath), ".agsecret-update-*")
	if err != nil {
		return Result{}, fmt.Errorf("stage updated binary in %s: %w", filepath.Dir(exePath), err)
	}
	stagedPath := stagedFile.Name()
	cleanupStaged := true
	defer func() {
		if cleanupStaged {
			_ = os.Remove(stagedPath)
		}
	}()

	if asset.isZip {
		_ = stagedFile.Close()
		err = extractZipBinary(archivePath, asset.binaryName, stagedPath)
	} else {
		err = extractTarGzBinary(archivePath, asset.binaryName, stagedFile)
		if closeErr := stagedFile.Close(); err == nil {
			err = closeErr
		}
	}
	if err != nil {
		return Result{}, err
	}

	if err := replaceBinary(exePath, stagedPath, mode); err != nil {
		return Result{}, err
	}
	cleanupStaged = false
	res.Updated = true
	return res, nil
}

func resolveLatestTag(ctx context.Context, client *http.Client, baseURL, currentVersion string) (string, error) {
	noRedirectClient := *client
	noRedirectClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if noRedirectClient.Timeout == 0 || noRedirectClient.Timeout > 30*time.Second {
		noRedirectClient.Timeout = 30 * time.Second
	}

	latestURL := baseURL + "/releases/latest"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, latestURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", userAgent(currentVersion))

	resp, err := noRedirectClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("check latest release: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return "", fmt.Errorf("check latest release: unexpected HTTP %d from %s", resp.StatusCode, latestURL)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return "", fmt.Errorf("check latest release: redirect missing Location header from %s", latestURL)
	}
	u, err := url.Parse(loc)
	if err != nil {
		return "", fmt.Errorf("parse release redirect %q: %w", loc, err)
	}
	idx := strings.LastIndex(u.Path, "/tag/")
	if idx < 0 {
		return "", fmt.Errorf("unexpected release redirect path %q", u.Path)
	}
	rawTag := strings.TrimPrefix(u.Path[idx+len("/tag/"):], "/")
	if slash := strings.IndexByte(rawTag, '/'); slash >= 0 {
		rawTag = rawTag[:slash]
	}
	return normalizeTag(rawTag)
}

func fetchExpectedSHA256(ctx context.Context, client *http.Client, checksumsURL, archiveName, currentVersion string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumsURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent(currentVersion))

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download checksums.txt: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download checksums.txt: HTTP %d from %s", resp.StatusCode, checksumsURL)
	}

	sc := bufio.NewScanner(io.LimitReader(resp.Body, maxChecksumBytes))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if name != archiveName {
			continue
		}
		digest, err := hex.DecodeString(fields[0])
		if err != nil || len(digest) != sha256.Size {
			return nil, fmt.Errorf("invalid sha256 digest for %s in checksums.txt", archiveName)
		}
		return digest, nil
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read checksums.txt: %w", err)
	}
	return nil, fmt.Errorf("checksum entry not found for %s", archiveName)
}

func downloadAndVerify(ctx context.Context, client *http.Client, archiveURL, destPath string, expectedDigest []byte, currentVersion string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, archiveURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", userAgent(currentVersion))

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download release archive: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download release archive: HTTP %d from %s", resp.StatusCode, archiveURL)
	}

	f, err := os.Create(destPath)
	if err != nil {
		return fmt.Errorf("create temp archive: %w", err)
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxArchiveBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		return fmt.Errorf("write release archive: %w", copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close release archive: %w", closeErr)
	}
	if n > maxArchiveBytes {
		return fmt.Errorf("release archive exceeds maximum allowed size (%d bytes)", maxArchiveBytes)
	}

	actual := h.Sum(nil)
	if subtle.ConstantTimeCompare(actual, expectedDigest) != 1 {
		return fmt.Errorf("checksum mismatch: expected %x, got %x", expectedDigest, actual)
	}
	return nil
}

func extractTarGzBinary(archivePath, binaryName string, dst *os.File) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("open archive: %w", err)
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip stream: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if path.Base(hdr.Name) != binaryName {
			continue
		}
		n, err := io.Copy(dst, io.LimitReader(tr, maxBinaryBytes+1))
		if err != nil {
			return fmt.Errorf("extract %s: %w", binaryName, err)
		}
		if n > maxBinaryBytes {
			return fmt.Errorf("extracted %s exceeds maximum allowed size", binaryName)
		}
		return dst.Sync()
	}
	return fmt.Errorf("release archive did not contain %s", binaryName)
}

func extractZipBinary(archivePath, binaryName, destPath string) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("open zip archive: %w", err)
	}
	defer zr.Close()

	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() || path.Base(zf.Name) != binaryName {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			return fmt.Errorf("open %s in zip: %w", binaryName, err)
		}
		out, err := os.OpenFile(destPath, os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			_ = rc.Close()
			return fmt.Errorf("open staged binary: %w", err)
		}
		n, copyErr := io.Copy(out, io.LimitReader(rc, maxBinaryBytes+1))
		syncErr := out.Sync()
		closeOutErr := out.Close()
		closeInErr := rc.Close()
		if copyErr != nil {
			return fmt.Errorf("extract %s: %w", binaryName, copyErr)
		}
		if syncErr != nil {
			return fmt.Errorf("sync %s: %w", binaryName, syncErr)
		}
		if closeOutErr != nil {
			return fmt.Errorf("close staged %s: %w", binaryName, closeOutErr)
		}
		if closeInErr != nil {
			return fmt.Errorf("close zip entry %s: %w", binaryName, closeInErr)
		}
		if n > maxBinaryBytes {
			return fmt.Errorf("extracted %s exceeds maximum allowed size", binaryName)
		}
		return nil
	}
	return fmt.Errorf("release archive did not contain %s", binaryName)
}

func userAgent(ver string) string {
	if ver == "" {
		return "agsecret"
	}
	return "agsecret/" + ver
}

func sameVersion(a, b string) bool {
	if cmp, ok := compareVersions(a, b); ok {
		return cmp == 0
	}
	return strings.TrimPrefix(strings.TrimSpace(a), "v") == strings.TrimPrefix(strings.TrimSpace(b), "v")
}

type semver struct {
	major, minor, patch int
	pre                 []string
}

func parseSemver(raw string) (semver, bool) {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if plus := strings.IndexByte(s, '+'); plus >= 0 {
		s = s[:plus]
	}
	var pre []string
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		preStr := s[dash+1:]
		if preStr == "" {
			return semver{}, false
		}
		pre = strings.Split(preStr, ".")
		s = s[:dash]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return semver{}, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	pat, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || maj < 0 || min < 0 || pat < 0 {
		return semver{}, false
	}
	return semver{major: maj, minor: min, patch: pat, pre: pre}, true
}

func compareVersions(a, b string) (int, bool) {
	sa, okA := parseSemver(a)
	sb, okB := parseSemver(b)
	if !okA || !okB {
		return 0, false
	}
	if sa.major != sb.major {
		return cmpInt(sa.major, sb.major), true
	}
	if sa.minor != sb.minor {
		return cmpInt(sa.minor, sb.minor), true
	}
	if sa.patch != sb.patch {
		return cmpInt(sa.patch, sb.patch), true
	}
	if len(sa.pre) == 0 && len(sb.pre) == 0 {
		return 0, true
	}
	if len(sa.pre) == 0 {
		return 1, true
	}
	if len(sb.pre) == 0 {
		return -1, true
	}
	for i := 0; i < len(sa.pre) && i < len(sb.pre); i++ {
		pa, pb := sa.pre[i], sb.pre[i]
		if pa == pb {
			continue
		}
		na, errA := strconv.Atoi(pa)
		nb, errB := strconv.Atoi(pb)
		switch {
		case errA == nil && errB == nil:
			return cmpInt(na, nb), true
		case errA == nil:
			return -1, true
		case errB == nil:
			return 1, true
		default:
			return strings.Compare(pa, pb), true
		}
	}
	return cmpInt(len(sa.pre), len(sb.pre)), true
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
