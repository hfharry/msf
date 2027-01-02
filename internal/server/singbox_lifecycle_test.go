package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSingBoxComponentNormalizationAndAssetResolution(t *testing.T) {
	if got := normalizeComponent("sing-box"); got != "singbox" {
		t.Fatalf("normalizeComponent(sing-box) = %q, want singbox", got)
	}
	if got := normalizeComponent("singbox"); got != "singbox" {
		t.Fatalf("normalizeComponent(singbox) = %q, want singbox", got)
	}
	if got := normalizeServiceName("sing-box"); got != "singbox" {
		t.Fatalf("normalizeServiceName(sing-box) = %q, want singbox", got)
	}

	release := githubRelease{
		TagName: "v1.14.12-reF1nd",
		Assets: []githubAsset{
			{Name: "sing-box-1.14.12-reF1nd-linux-arm64-purego.tar.gz", BrowserDownloadURL: "https://github.com/reF1nd/sing-box-releases/releases/download/v1.14.12-reF1nd/sing-box-1.14.12-reF1nd-linux-arm64-purego.tar.gz", Digest: "sha256:" + strings.Repeat("a", 64)},
			{Name: "sing-box-1.14.12-reF1nd-linux-amd64-purego.tar.gz", BrowserDownloadURL: "https://github.com/reF1nd/sing-box-releases/releases/download/v1.14.12-reF1nd/sing-box-1.14.12-reF1nd-linux-amd64-purego.tar.gz", Digest: "sha256:" + strings.Repeat("b", 64)},
			{Name: "sing-box-1.14.12-reF1nd-linux-amd64v3-purego.tar.gz", BrowserDownloadURL: "https://github.com/reF1nd/sing-box-releases/releases/download/v1.14.12-reF1nd/sing-box-1.14.12-reF1nd-linux-amd64v3-purego.tar.gz", Digest: "sha256:" + strings.Repeat("c", 64)},
		},
	}

	armAsset, ok := componentReleaseAssetForCore(release, "singbox", "linux", "arm64", "", false, "")
	if !ok || armAsset.Name != "sing-box-1.14.12-reF1nd-linux-arm64-purego.tar.gz" {
		t.Fatalf("arm64 asset = %+v (ok=%v)", armAsset, ok)
	}
	amdAsset, ok := componentReleaseAssetForCore(release, "singbox", "linux", "amd64", "", false, "")
	if !ok || amdAsset.Name != "sing-box-1.14.12-reF1nd-linux-amd64-purego.tar.gz" {
		t.Fatalf("amd64 asset = %+v (ok=%v)", amdAsset, ok)
	}
	amdV3Asset, ok := componentReleaseAssetForCore(release, "singbox", "linux", "amd64", "", true, "")
	if !ok || amdV3Asset.Name != "sing-box-1.14.12-reF1nd-linux-amd64v3-purego.tar.gz" {
		t.Fatalf("amd64v3 asset = %+v (ok=%v)", amdV3Asset, ok)
	}

	url := componentDownloadURLFor("singbox", "linux", "arm64", "", false)
	if url != "https://github.com/reF1nd/sing-box-releases/releases/latest" {
		t.Fatalf("unexpected singbox download URL: %q", url)
	}
}

func TestSingBoxAssetDownloadDigestVerificationAndExtraction(t *testing.T) {
	a := newTestApp(t)
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	payload := []byte("#!/bin/sh\necho 'sing-box version 1.14.12-reF1nd'\n")
	if err := tw.WriteHeader(&tar.Header{
		Name: "sing-box-1.14.12-reF1nd-linux-arm64-purego/sing-box",
		Mode: 0o755,
		Size: int64(len(payload)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	_ = gw.Close()
	tarBytes := buf.Bytes()
	sum := sha256.Sum256(tarBytes)
	digest := "sha256:" + hex.EncodeToString(sum[:])

	extractDir := t.TempDir()
	tarPath := filepath.Join(extractDir, "sb.tar.gz")
	if err := os.WriteFile(tarPath, tarBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(extractDir, "out")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := extractTarGzPreserve(tarPath, outDir); err != nil {
		t.Fatal(err)
	}
	found := findUploadedBinary(outDir, "singbox")
	if filepath.Base(found) != "sing-box" {
		t.Fatalf("findUploadedBinary(singbox) = %q, want .../sing-box", found)
	}

	// Verify asset metadata check rejects missing digest
	badRelease := githubRelease{
		TagName: "v1.14.12-reF1nd",
		Assets: []githubAsset{
			{Name: "sing-box-1.14.12-reF1nd-linux-arm64-purego.tar.gz", BrowserDownloadURL: "https://github.com/reF1nd/sing-box-releases/releases/download/v1.14.12-reF1nd/sing-box-1.14.12-reF1nd-linux-arm64-purego.tar.gz", Digest: ""},
		},
	}
	if _, err := a.componentDownloadAssetFromReleaseForCore("singbox", "", badRelease); err == nil {
		t.Fatal("expected missing digest to be rejected")
	}

	// Verify remote info hits reF1nd/sing-box-releases
	var requestedPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedPath = r.URL.Path
		_ = json.NewEncoder(w).Encode(githubRelease{
			TagName: "v1.14.12-reF1nd",
			Assets: []githubAsset{
				{Name: "sing-box-1.14.12-reF1nd-linux-arm64-purego.tar.gz", BrowserDownloadURL: "https://github.com/reF1nd/sing-box-releases/releases/download/v1.14.12-reF1nd/sing-box-1.14.12-reF1nd-linux-arm64-purego.tar.gz", Digest: digest},
			},
		})
	}))
	defer srv.Close()
	a.githubAPIBaseURL = srv.URL
	rel, err := a.componentRemoteInfo("singbox")
	if err != nil {
		t.Fatalf("componentRemoteInfo(singbox): %v", err)
	}
	if requestedPath != "/repos/reF1nd/sing-box-releases/releases/latest" {
		t.Fatalf("requested path = %q, want /repos/reF1nd/sing-box-releases/releases/latest", requestedPath)
	}
	if rel.TagName != "v1.14.12-reF1nd" {
		t.Fatalf("tag = %q", rel.TagName)
	}
}

func TestSingBoxServiceSpecAndActiveProxyCoreDelegation(t *testing.T) {
	a := newTestApp(t)
	cfg := SetupConfig{ProxyCore: "mihomo", MosDNSEnabled: true}
	cfg.defaults()
	if _, err := a.insertSetupSnapshot(cfg, true); err != nil {
		t.Fatal(err)
	}
	if got := a.activeProxyCore(); got != "mihomo" {
		t.Fatalf("activeProxyCore = %q, want mihomo", got)
	}
	spec, err := a.Services.spec("singbox")
	if err != nil {
		t.Fatalf("spec(singbox): %v", err)
	}
	wantBin := filepath.Join(a.DataDir, "data/binaries/singbox/sing-box")
	wantCfg := filepath.Join(a.DataDir, "configs/singbox/config.runtime.json")
	if spec.Binary != wantBin || spec.Config != wantCfg {
		t.Fatalf("unexpected singbox spec: %+v", spec)
	}
	if strings.Join(spec.Args, " ") != "run -D "+filepath.Join(a.DataDir, "configs/singbox")+" -c "+wantCfg {
		t.Fatalf("unexpected singbox args: %v", spec.Args)
	}
	if got := a.Services.List(); len(got) != 2 || got[1].Name != "mihomo" {
		t.Fatalf("Services.List() with mihomo active = %+v", got)
	}
	if got := a.Services.ListAll(); len(got) != 3 || got[2].Name != "singbox" {
		t.Fatalf("Services.ListAll() = %+v", got)
	}

	// Switch persisted proxy_core to singbox -> proxy alias delegates dynamically
	cfg.ProxyCore = "singbox"
	if _, err := a.insertSetupSnapshot(cfg, true); err != nil {
		t.Fatal(err)
	}
	if got := a.activeProxyCore(); got != "singbox" {
		t.Fatalf("activeProxyCore = %q, want singbox", got)
	}
	proxySpec, err := a.Services.spec(a.activeProxyCore())
	if err != nil || proxySpec.Binary != wantBin {
		t.Fatalf("active proxy spec = %+v err=%v", proxySpec, err)
	}
	if got := a.Services.List(); len(got) != 2 || got[1].Name != "singbox" {
		t.Fatalf("Services.List() with singbox active = %+v", got)
	}
	// Ensure singbox log rotation paths and runtime directories exist
	if err := a.ensureRuntimeLayout(); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"configs/singbox/rules/.keep", "configs/singbox/user_configs/.keep", "data/binaries/singbox/.keep"} {
		if !fileExists(filepath.Join(a.DataDir, rel)) {
			t.Fatalf("missing runtime layout file %s", rel)
		}
	}
	logs := strings.Join(a.managedLogPaths(), "\n")
	if !strings.Contains(logs, "singbox.out.log") || !strings.Contains(logs, "singbox.err.log") {
		t.Fatalf("managedLogPaths missing singbox logs: %s", logs)
	}
}

func TestSingBoxStartupProbeJSON(t *testing.T) {
	dir := t.TempDir()

	// 1. TUN mode
	tunCfg := filepath.Join(dir, "tun.json")
	if err := os.WriteFile(tunCfg, []byte(`{"inbounds":[{"type":"tun","tag":"tun-in","interface_name":"singbox","mtu":1500}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	tunProbe := configuredStartupProbeForOS("singbox", tunCfg, "linux")
	if tunProbe == nil || !strings.Contains(tunProbe.target, "TUN singbox") {
		t.Fatalf("expected TUN singbox probe, got %+v", tunProbe)
	}

	// 2. Transparent redirect + tproxy mode
	nftCfg := filepath.Join(dir, "nft.json")
	if err := os.WriteFile(nftCfg, []byte(`{"inbounds":[{"type":"redirect","listen":"::","listen_port":7877},{"type":"tproxy","listen":"::","listen_port":7896}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	nftProbe := configuredStartupProbeForOS("singbox", nftCfg, "linux")
	if nftProbe == nil || !strings.Contains(nftProbe.target, "tcp/7877") || !strings.Contains(nftProbe.target, "tcp/7896") || !strings.Contains(nftProbe.target, "udp/7896") {
		t.Fatalf("expected combined redir+tproxy probe, got %+v", nftProbe)
	}

	// 3. Mixed-only fallback mode
	mixCfg := filepath.Join(dir, "mixed.json")
	if err := os.WriteFile(mixCfg, []byte(`{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":7892}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	mixProbe := configuredStartupProbeForOS("singbox", mixCfg, "linux")
	if mixProbe == nil || !strings.Contains(mixProbe.target, "tcp/7892") {
		t.Fatalf("expected mixed tcp/7892 probe, got %+v", mixProbe)
	}
}
