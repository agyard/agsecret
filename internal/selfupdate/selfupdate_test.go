package selfupdate

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildTarGz(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name: name,
			Mode: 0o755,
			Size: int64(len(data)),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildZip(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newMockReleaseServer(t *testing.T, latestTag string, assets map[string][]byte, overrideChecksums string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/releases/tag/"+latestTag, http.StatusFound)
	})
	mux.HandleFunc("/releases/download/", func(w http.ResponseWriter, r *http.Request) {
		rel := strings.TrimPrefix(r.URL.Path, "/releases/download/")
		parts := strings.SplitN(rel, "/", 2)
		if len(parts) != 2 {
			http.NotFound(w, r)
			return
		}
		name := parts[1]
		if name == "checksums.txt" {
			if overrideChecksums != "" {
				_, _ = w.Write([]byte(overrideChecksums))
				return
			}
			var sb strings.Builder
			for fname, data := range assets {
				sum := sha256.Sum256(data)
				fmt.Fprintf(&sb, "%x  %s\n", sum, fname)
			}
			_, _ = w.Write([]byte(sb.String()))
			return
		}
		data, ok := assets[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestCompareVersions(t *testing.T) {
	t.Parallel()
	cases := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"v0.2.1", "v0.3.0", -1, true},
		{"v0.3.0", "v0.3.0", 0, true},
		{"v0.3.1", "v0.3.0", 1, true},
		{"0.3.0", "v0.3.0", 0, true},
		{"v0.3.0-rc.1", "v0.3.0", -1, true},
		{"v0.3.0-rc.2", "v0.3.0-rc.10", -1, true},
		{"v0.3.0+meta1", "v0.3.0+meta2", 0, true},
		{"dev", "v0.3.0", 0, false},
		{"v0.3", "v0.3.0", 0, false},
	}
	for _, tc := range cases {
		got, ok := compareVersions(tc.a, tc.b)
		if ok != tc.ok || got != tc.want {
			t.Errorf("compareVersions(%q, %q) = (%d, %v), want (%d, %v)", tc.a, tc.b, got, ok, tc.want, tc.ok)
		}
	}
}

func TestAssetTargets(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		goos, goarch, archive, bin string
		isZip                      bool
	}{
		{"linux", "amd64", "agsecret_0.3.0_linux_amd64.tar.gz", "agsecret", false},
		{"linux", "arm64", "agsecret_0.3.0_linux_arm64.tar.gz", "agsecret", false},
		{"darwin", "amd64", "agsecret_0.3.0_darwin_amd64.tar.gz", "agsecret", false},
		{"darwin", "arm64", "agsecret_0.3.0_darwin_arm64.tar.gz", "agsecret", false},
		{"windows", "amd64", "agsecret_0.3.0_windows_amd64.zip", "agsecret.exe", true},
		{"windows", "arm64", "agsecret_0.3.0_windows_arm64.zip", "agsecret.exe", true},
	} {
		got, err := assetFor(tc.goos, tc.goarch, "v0.3.0")
		if err != nil {
			t.Fatalf("assetFor(%s/%s): %v", tc.goos, tc.goarch, err)
		}
		if got.archiveName != tc.archive || got.binaryName != tc.bin || got.isZip != tc.isZip {
			t.Errorf("assetFor(%s/%s) = %+v, want %+v", tc.goos, tc.goarch, got, tc)
		}
	}
}

func TestRunTarGzUpdateAndSymlink(t *testing.T) {
	t.Parallel()
	wantPayload := []byte("#!/bin/sh\necho new-agsecret\n")
	archive := buildTarGz(t, map[string][]byte{
		"LICENSE":   []byte("Apache-2.0"),
		"README.md": []byte("readme"),
		"agsecret":  wantPayload,
	})
	srv := newMockReleaseServer(t, "v0.3.0", map[string][]byte{
		"agsecret_0.3.0_linux_amd64.tar.gz": archive,
	}, "")

	tmp := t.TempDir()
	realExe := filepath.Join(tmp, "agsecret-real")
	if err := os.WriteFile(realExe, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	linkExe := filepath.Join(tmp, "agsecret")
	if err := os.Symlink(realExe, linkExe); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	res, err := Run(context.Background(), Options{
		CurrentVersion: "v0.2.1",
		BaseURL:        srv.URL,
		GOOS:           "linux",
		GOARCH:         "amd64",
		Executable:     linkExe,
		HTTPClient:     srv.Client(),
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !res.UpdateAvailable || !res.Updated || res.TargetVersion != "v0.3.0" {
		t.Fatalf("unexpected result: %+v", res)
	}
	wantRealExe, err := filepath.EvalSymlinks(realExe)
	if err != nil {
		t.Fatal(err)
	}
	if res.Executable != wantRealExe {
		t.Errorf("Executable = %q, want resolved target %q", res.Executable, wantRealExe)
	}
	got, err := os.ReadFile(realExe)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, wantPayload) {
		t.Errorf("replaced binary = %q, want %q", got, wantPayload)
	}
}

func TestRunZipUpdate(t *testing.T) {
	t.Parallel()
	wantPayload := []byte("MZ-new-agsecret-exe")
	archive := buildZip(t, map[string][]byte{
		"LICENSE":      []byte("Apache-2.0"),
		"agsecret.exe": wantPayload,
	})
	srv := newMockReleaseServer(t, "v0.3.0", map[string][]byte{
		"agsecret_0.3.0_windows_arm64.zip": archive,
	}, "")

	tmp := t.TempDir()
	exe := filepath.Join(tmp, "agsecret.exe")
	if err := os.WriteFile(exe, []byte("old-exe"), 0o755); err != nil {
		t.Fatal(err)
	}

	res, err := Run(context.Background(), Options{
		CurrentVersion: "v0.2.1",
		BaseURL:        srv.URL,
		GOOS:           "windows",
		GOARCH:         "arm64",
		Executable:     exe,
		HTTPClient:     srv.Client(),
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !res.Updated || res.TargetVersion != "v0.3.0" {
		t.Fatalf("unexpected result: %+v", res)
	}
	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, wantPayload) {
		t.Errorf("replaced binary = %q, want %q", got, wantPayload)
	}
}

func TestRunCheckOnlyUpToDateAndForce(t *testing.T) {
	t.Parallel()
	payload := []byte("reinstalled-binary")
	archive := buildTarGz(t, map[string][]byte{"agsecret": payload})
	srv := newMockReleaseServer(t, "v0.3.0", map[string][]byte{
		"agsecret_0.3.0_linux_amd64.tar.gz": archive,
	}, "")

	tmp := t.TempDir()
	exe := filepath.Join(tmp, "agsecret")
	if err := os.WriteFile(exe, []byte("keep-me"), 0o755); err != nil {
		t.Fatal(err)
	}

	res, err := Run(context.Background(), Options{
		CurrentVersion: "v0.2.1",
		CheckOnly:      true,
		BaseURL:        srv.URL,
		GOOS:           "linux",
		GOARCH:         "amd64",
		Executable:     exe,
		HTTPClient:     srv.Client(),
	})
	if err != nil {
		t.Fatalf("check failed: %v", err)
	}
	if !res.UpdateAvailable || res.Updated {
		t.Fatalf("unexpected check result: %+v", res)
	}

	for _, cur := range []string{"v0.3.0", "v0.4.0"} {
		res, err := Run(context.Background(), Options{
			CurrentVersion: cur,
			BaseURL:        srv.URL,
			GOOS:           "linux",
			GOARCH:         "amd64",
			Executable:     exe,
			HTTPClient:     srv.Client(),
		})
		if err != nil {
			t.Fatalf("up-to-date (%s) failed: %v", cur, err)
		}
		if res.UpdateAvailable || res.Updated {
			t.Errorf("for current=%s got %+v, want UpdateAvailable=false Updated=false", cur, res)
		}
	}

	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "keep-me" {
		t.Errorf("binary was modified unexpectedly: %q", got)
	}

	res, err = Run(context.Background(), Options{
		CurrentVersion: "v0.3.0",
		Force:          true,
		BaseURL:        srv.URL,
		GOOS:           "linux",
		GOARCH:         "amd64",
		Executable:     exe,
		HTTPClient:     srv.Client(),
	})
	if err != nil || !res.Updated {
		t.Fatalf("force reinstall failed: res=%+v err=%v", res, err)
	}
	got, err = os.ReadFile(exe)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("force reinstall content = %q err=%v", got, err)
	}
}

func TestRunChecksumMismatchAborts(t *testing.T) {
	t.Parallel()
	archive := buildTarGz(t, map[string][]byte{"agsecret": []byte("tampered")})
	badChecksums := strings.Repeat("0", 64) + "  agsecret_0.3.0_linux_amd64.tar.gz\n"
	srv := newMockReleaseServer(t, "v0.3.0", map[string][]byte{
		"agsecret_0.3.0_linux_amd64.tar.gz": archive,
	}, badChecksums)

	tmp := t.TempDir()
	exe := filepath.Join(tmp, "agsecret")
	if err := os.WriteFile(exe, []byte("original"), 0o755); err != nil {
		t.Fatal(err)
	}

	_, err := Run(context.Background(), Options{
		CurrentVersion: "v0.2.1",
		BaseURL:        srv.URL,
		GOOS:           "linux",
		GOARCH:         "amd64",
		Executable:     exe,
		HTTPClient:     srv.Client(),
	})
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch error, got %v", err)
	}
	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "original" {
		t.Errorf("original binary corrupted on checksum failure: %q", got)
	}
}

func TestRunInvalidTagAndUnsupportedPlatform(t *testing.T) {
	t.Parallel()
	if _, err := Run(context.Background(), Options{
		TargetVersion: "../evil",
		GOOS:          "linux",
		GOARCH:        "amd64",
	}); err == nil {
		t.Fatal("expected error for invalid tag")
	}
	if _, err := Run(context.Background(), Options{
		TargetVersion: "v0.3.0",
		GOOS:          "freebsd",
		GOARCH:        "amd64",
	}); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("expected unsupported platform error, got %v", err)
	}
}
