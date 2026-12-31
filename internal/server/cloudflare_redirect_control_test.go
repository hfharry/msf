package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scoltzero/msf/internal/cloudflareredirect"
)

func TestCloudflareRedirectRestartsMosDNSViaLocalControlSocketWithoutOrphaningSupervisor(t *testing.T) {
	app := newTestApp(t)
	defer app.Services.Shutdown(context.Background())

	if err := app.StartLocalControlSocket(); err != nil {
		t.Fatalf("StartLocalControlSocket failed: %v", err)
	}

	installTestMosDNSBinary(t, app, "trap 'exit 0' TERM INT\nwhile :; do sleep 1; done\n")
	app.Services.startupProbe = func(_, _ string) *startupProbe { return nil }

	st1, err := app.Services.Start(context.Background(), "mosdns")
	if err != nil || !st1.Running || st1.PID <= 0 {
		t.Fatalf("initial mosdns start failed: st=%+v err=%v", st1, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	restarted, err := cloudflareredirect.RestartMosDNSIfRunning(ctx, app.DataDir)
	if err != nil || !restarted {
		t.Fatalf("RestartMosDNSIfRunning failed: restarted=%v err=%v", restarted, err)
	}

	st2 := app.Services.Status("mosdns")
	if !st2.Running || st2.PID <= 0 || st2.PID == st1.PID {
		t.Fatalf("expected ServiceManager to track new restarted mosdns PID (old=%d), got st=%+v", st1.PID, st2)
	}
}

func TestWriteGeneratedConfigsPreservesEnabledCloudflareRedirectInjection(t *testing.T) {
	app := newTestApp(t)
	cfg := SetupConfig{
		MosDNSEnabled:  true,
		LinuxProxyMode: "nft",
		NFTProxyPolicy: "direct_default",
	}
	cfg.defaults()
	if err := app.writeGeneratedConfigs(cfg); err != nil {
		t.Fatalf("initial writeGeneratedConfigs failed: %v", err)
	}

	cfCfgPath := cloudflareredirect.ConfigPath(app.DataDir)
	if err := os.MkdirAll(filepath.Dir(cfCfgPath), 0o755); err != nil {
		t.Fatal(err)
	}
	cfYAML := "enabled: true\nrules:\n  manual:\n    - cf.example.com\napply:\n  restart_mosdns: false\n"
	if err := os.WriteFile(cfCfgPath, []byte(cfYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	cfCfg, err := cloudflareredirect.LoadConfig(app.DataDir)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	st := cloudflareredirect.State{
		BestIPv4: []cloudflareredirect.ScanResult{{IP: "1.1.1.1"}},
	}
	if _, err := cloudflareredirect.Apply(context.Background(), app.DataDir, cfCfg, st); err != nil {
		t.Fatalf("cloudflareredirect.Apply failed: %v", err)
	}

	// Re-rendering generated configs must preserve cloudflare-redirect injection.
	if err := app.writeGeneratedConfigs(cfg); err != nil {
		t.Fatalf("second writeGeneratedConfigs failed: %v", err)
	}
	raw, err := os.ReadFile(cloudflareredirect.MosDNSConfigPath(app.DataDir))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "# msf-cloudflare-redirect include begin") || !strings.Contains(text, "# msf-cloudflare-redirect direct begin") {
		t.Fatalf("expected cloudflare-redirect injection to survive writeGeneratedConfigs, got:\n%s", text)
	}
}
