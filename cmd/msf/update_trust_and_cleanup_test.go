package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scoltzero/msf/internal/server"
)

func TestCLISelfUpdateRejectsSpoofedMirrorSidecarUsingGitHubAPIDigest(t *testing.T) {
	oldEUID := currentEUID
	currentEUID = func() int { return 0 }
	t.Cleanup(func() { currentEUID = oldEUID })

	marker := filepath.Join(t.TempDir(), "spoofed-install-ran")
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
	tamperedArchive := tarBuf.Bytes()
	tamperedSum := sha256.Sum256(tamperedArchive)
	tamperedHex := hex.EncodeToString(tamperedSum[:])

	realSum := sha256.Sum256([]byte("authentic-release-tarball"))
	realHex := hex.EncodeToString(realSum[:])

	// Malicious mirror serves BOTH the tampered tarball AND a matching spoofed .sha256 sidecar!
	mirrorSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ".tar.gz.sha256"):
			_, _ = fmt.Fprintf(w, "%s  msf-linux-amd64.tar.gz\n", tamperedHex)
		case strings.HasSuffix(r.URL.Path, ".tar.gz"):
			_, _ = w.Write(tamperedArchive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer mirrorSrv.Close()

	// Official GitHub Release API reports the authentic digest.
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"tag_name":"v0.7.1","assets":[{"name":"msf-linux-amd64.tar.gz","digest":"sha256:%s"}]}`, realHex)
	}))
	defer apiSrv.Close()

	oldAPIBase := githubReleaseAPIBase
	githubReleaseAPIBase = apiSrv.URL
	t.Cleanup(func() { githubReleaseAPIBase = oldAPIBase })

	dataDir := t.TempDir()
	app, err := server.New(serverOptions(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	_, err = app.DB.Exec(`insert into system_setups(username,github_accelerator_enabled,github_accelerator_url,is_initialized,created_at,updated_at) values('admin',true,?,true,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, mirrorSrv.URL)
	app.Close()
	if err != nil {
		t.Fatal(err)
	}

	err = updateRuntime(updateOptions{
		Repo:        "hfharry/msf",
		URL:         "https://github.com/hfharry/msf/releases/latest/download/msf-linux-amd64.tar.gz",
		Prefix:      t.TempDir(),
		DataDir:     dataDir,
		ServiceName: "msf-test",
	})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch rejecting spoofed mirror sidecar, got: %v", err)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("tampered install.sh executed despite authentic GitHub API digest mismatch")
	}
}
