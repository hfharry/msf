package server

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteJSONFilePrivateNeverExposesWorldReadableMode(t *testing.T) {
	app := newTestApp(t)
	if err := app.writeJSONFilePrivate("configs/secret.json", map[string]string{"token": "top-secret"}); err != nil {
		t.Fatalf("writeJSONFilePrivate failed: %v", err)
	}
	target := filepath.Join(app.DataDir, "configs/secret.json")
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 permissions, got %#o", perm)
	}

	// Verify atomicWriteFile exists and preserves previous content on failure.
	dirTarget := filepath.Join(app.DataDir, "configs/cannot-overwrite-dir")
	if err := os.MkdirAll(dirTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(dirTarget, []byte("should fail"), 0o600); err == nil {
		t.Fatal("expected atomicWriteFile over directory to fail")
	}
	// Ensure no stray temp files left in parent dir.
	entries, err := os.ReadDir(filepath.Dir(dirTarget))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".msf-atomic-") {
			t.Fatalf("stray temp file left after failed atomicWriteFile: %s", entry.Name())
		}
	}
}

func TestMihomoRuleProvidersPutRollsBackOnFailedRestart(t *testing.T) {
	app := newTestApp(t)
	defer app.Services.Shutdown(context.Background())

	token := tokenForRole(t, app, "admin")
	app.Services.startupProbe = func(_, _ string) *startupProbe { return nil }

	// Install fake mihomo that exits 1 whenever config.yaml contains POISON_PROVIDER.
	cfgPath := filepath.Join(app.DataDir, mihomoActiveConfigRelPath)
	installTestMihomoBinary(t, app, "if grep -q POISON_PROVIDER \""+cfgPath+"\"; then echo 'invalid rule provider' >&2; exit 1; fi\ntrap 'exit 0' TERM INT\nwhile :; do sleep 1; done\n")

	if _, err := app.Services.Start(context.Background(), "mihomo"); err != nil {
		t.Fatalf("start fake mihomo failed: %v", err)
	}
	beforeRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	payload := map[string]any{
		"rule-providers": map[string]any{
			"POISON_PROVIDER": map[string]any{
				"type":     "http",
				"behavior": "domain",
				"url":      "https://example.com/poison.yaml",
				"path":     "./rules/poison.yaml",
			},
		},
	}
	body, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/mihomo/providers/config", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	app.Router().ServeHTTP(rec, req)

	if rec.Code == http.StatusOK {
		t.Fatalf("expected non-200 error when mihomo restart fails on bad rule-providers, got 200: %s", rec.Body.String())
	}
	afterRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(afterRaw), "POISON_PROVIDER") {
		t.Fatalf("bad rule-provider config was not rolled back")
	}
	if string(afterRaw) != string(beforeRaw) {
		t.Fatalf("config.yaml after rollback does not match original")
	}
	if !app.Services.Status("mihomo").Running {
		t.Fatal("expected mihomo to remain running after rollback")
	}
}

func TestSetupPutConfigRollbackCompletesEvenWhenRequestContextCancelled(t *testing.T) {
	app := newTestApp(t)
	token := tokenForRole(t, app, "admin")

	oldCfg := SetupConfig{
		Username:          "admin",
		Timezone:          "Asia/Shanghai",
		WebPort:           "7777",
		SelectedInterface: "eth0",
		MihomoCoreType:    "meta",
		LinuxProxyMode:    "nft",
		NFTProxyPolicy:    "direct_default",
		ProxyCore:         "mihomo",
		MosDNSEnabled:     true,
		DNSOn:             "127.0.0.1",
		DNSOff:            "223.5.5.5",
	}
	oldCfg.defaults()
	if err := app.writeGeneratedConfigs(oldCfg); err != nil {
		t.Fatal(err)
	}
	if _, err := app.insertInitializedSetup(oldCfg); err != nil {
		t.Fatal(err)
	}

	reqCtx, cancelReq := context.WithCancel(context.Background())
	var rollbackSawActiveCtx bool
	oldApply := setupApplyProxyNetworkState
	calls := 0
	setupApplyProxyNetworkState = func(a *App, ctx context.Context, cfg SetupConfig) error {
		calls++
		if calls == 1 {
			// Cancel request context and trigger rollback.
			cancelReq()
			return context.Canceled
		}
		rollbackSawActiveCtx = ctx.Err() == nil
		return nil
	}
	t.Cleanup(func() { setupApplyProxyNetworkState = oldApply })

	body := bytes.NewBufferString(`{"timezone":"UTC","linux_proxy_mode":"nft","nft_proxy_policy":"proxy_default"}`)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/setup/config", body).WithContext(reqCtx)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	app.Router().ServeHTTP(rec, req)

	if rec.Code == http.StatusOK {
		t.Fatalf("expected error on failed network apply, got 200")
	}
	if !rollbackSawActiveCtx {
		t.Fatal("expected rollbackSetup to run with detached non-cancelled context")
	}
	got, ok := app.latestSetupConfig()
	if !ok || got.Timezone != "Asia/Shanghai" {
		t.Fatalf("expected setup config rolled back to Asia/Shanghai, got ok=%v tz=%q", ok, got.Timezone)
	}
}

func TestArchiveExtractorsRejectOversizedStreamsAndSymlinks(t *testing.T) {
	if _, err := copyWithLimit(io.Discard, bytes.NewReader(bytes.Repeat([]byte("a"), 17)), 16); err == nil {
		t.Fatal("expected copyWithLimit to fail when input exceeds maxBytes")
	}

	// Build a tar.gz containing a symlink entry.
	tmp := t.TempDir()
	tarPath := filepath.Join(tmp, "evil.tar.gz")
	f, err := os.Create(tarPath)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{
		Name:     "evil-link",
		Typeflag: tar.TypeSymlink,
		Linkname: "/etc/passwd",
		Mode:     0o777,
	}); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	_ = gz.Close()
	_ = f.Close()

	if err := untarGz(tarPath, filepath.Join(tmp, "out1")); err == nil {
		t.Fatal("expected untarGz to reject symlink entry")
	}
	if err := extractTarGzPreserve(tarPath, filepath.Join(tmp, "out2")); err == nil {
		t.Fatal("expected extractTarGzPreserve to reject symlink entry")
	}

	// Build a zip containing a symlink entry.
	zipPath := filepath.Join(tmp, "evil.zip")
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	hdr := &zip.FileHeader{Name: "evil-link"}
	hdr.SetMode(os.ModeSymlink | 0o777)
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("/etc/passwd"))
	_ = zw.Close()
	_ = zf.Close()

	if err := extractZipPreserve(zipPath, filepath.Join(tmp, "out3")); err == nil {
		t.Fatal("expected extractZipPreserve to reject symlink entry")
	}
}

func TestComponentUploadRollsBackBrokenBinary(t *testing.T) {
	falsePath, err := exec.LookPath("false")
	if err != nil {
		t.Skip("no native 'false' binary available")
	}
	brokenBytes, err := os.ReadFile(falsePath)
	if err != nil {
		t.Fatal(err)
	}

	app := newTestApp(t)
	defer app.Services.Shutdown(context.Background())
	token := tokenForRole(t, app, "admin")
	app.Services.startupProbe = func(_, _ string) *startupProbe { return nil }

	installTestMosDNSBinary(t, app, "trap 'exit 0' TERM INT\nwhile :; do sleep 1; done\n")
	st1, err := app.Services.Start(context.Background(), "mosdns")
	if err != nil || !st1.Running {
		t.Fatalf("initial mosdns start failed: st=%+v err=%v", st1, err)
	}
	mosBin := app.componentTarget("mosdns")
	origBytes, err := os.ReadFile(mosBin)
	if err != nil {
		t.Fatal(err)
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("file", "mosdns")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(brokenBytes); err != nil {
		t.Fatal(err)
	}
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/components/mosdns/upload", &body)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	app.Router().ServeHTTP(rec, req)

	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if rec.Code == http.StatusOK && resp["success"] == true {
		t.Fatalf("expected upload of broken binary to fail and roll back, got success: %s", rec.Body.String())
	}
	afterBytes, err := os.ReadFile(mosBin)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterBytes, origBytes) {
		t.Fatal("expected mosdns binary to be restored to previous working binary on restart failure")
	}
	if !app.Services.Status("mosdns").Running {
		t.Fatal("expected mosdns to be running again after rollback")
	}
}
