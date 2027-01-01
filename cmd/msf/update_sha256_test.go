package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateRuntimeRejectsMismatchedSHA256BeforeRunningInstallScript(t *testing.T) {
	oldEUID := currentEUID
	currentEUID = func() int { return 0 }
	t.Cleanup(func() { currentEUID = oldEUID })

	marker := filepath.Join(t.TempDir(), "install-ran")
	var tarBuf bytes.Buffer
	gz := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gz)
	script := "#!/bin/sh\ntouch " + marker + "\n"
	if err := tw.WriteHeader(&tar.Header{Name: "install.sh", Mode: 0o755, Size: int64(len(script))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(script)); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	_ = gz.Close()
	archiveBytes := tarBuf.Bytes()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ".tar.gz"):
			_, _ = w.Write(archiveBytes)
		case strings.HasSuffix(r.URL.Path, ".tar.gz.sha256"):
			_, _ = w.Write([]byte("0000000000000000000000000000000000000000000000000000000000000000  msf-linux-amd64.tar.gz\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	err := updateRuntime(updateOptions{
		URL:         srv.URL + "/msf-linux-amd64.tar.gz",
		Prefix:      t.TempDir(),
		DataDir:     t.TempDir(),
		ServiceName: "msf-test",
	})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "sha256") && !strings.Contains(strings.ToLower(err.Error()), "checksum") && !strings.Contains(strings.ToLower(err.Error()), "digest") {
		t.Fatalf("expected SHA-256 mismatch error, got: %v", err)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("install.sh must NOT execute when tarball SHA-256 verification fails")
	}
}

func TestDefaultGitHubRepoRespectsBuildDefaultAndEnvOverride(t *testing.T) {
	oldSlug := defaultGitHubRepoSlug
	t.Cleanup(func() { defaultGitHubRepoSlug = oldSlug })

	t.Setenv("MSF_GITHUB_REPO", "")
	defaultGitHubRepoSlug = "hfharry/msf"
	if got := defaultGitHubRepo(); got != "hfharry/msf" {
		t.Fatalf("expected defaultGitHubRepoSlug override hfharry/msf, got %q", got)
	}

	t.Setenv("MSF_GITHUB_REPO", "custom-owner/msf-fork")
	if got := defaultGitHubRepo(); got != "custom-owner/msf-fork" {
		t.Fatalf("expected MSF_GITHUB_REPO override, got %q", got)
	}
}
