package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionIncludesBootIDAndEffectiveGitHubRepo(t *testing.T) {
	t.Setenv("MSF_GITHUB_REPO", "hfharry/msf")
	app1 := newTestApp(t)
	app2 := newTestApp(t)

	getVer := func(app *App) (bootID, repo string) {
		t.Helper()
		res := requestJSON(t, app, http.MethodGet, "/api/v1/version", "", nil)
		if res.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/version status=%d body=%s", res.Code, res.Body.String())
		}
		var payload struct {
			Data struct {
				BootID     string `json:"boot_id"`
				GitHubRepo string `json:"github_repo"`
			} `json:"data"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		return payload.Data.BootID, payload.Data.GitHubRepo
	}

	b1a, r1 := getVer(app1)
	b1b, _ := getVer(app1)
	b2, _ := getVer(app2)

	if b1a == "" || b1a != b1b {
		t.Fatalf("boot_id must be non-empty and stable per process: first=%q second=%q", b1a, b1b)
	}
	if b2 == "" || b2 == b1a {
		t.Fatalf("distinct App instances must have distinct boot_id: app1=%q app2=%q", b1a, b2)
	}
	if r1 != "hfharry/msf" {
		t.Fatalf("github_repo = %q, want hfharry/msf", r1)
	}
}

func TestStaticReturns404ForMissingAssetsAndIndexForSPARoutes(t *testing.T) {
	app := newTestApp(t)
	router := app.Router()

	for _, missing := range []string{"/assets/does-not-exist-abc123.js", "/assets/missing-style.css"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, missing, nil)
		router.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("GET %s status = %d, want 404 (body=%q)", missing, w.Code, w.Body.String())
		}
	}

	// SPA route should still fall back to index.html (when built dist or placeholder exists).
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/settings", nil)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK && w.Code != http.StatusNotFound {
		t.Fatalf("GET /settings unexpected status=%d", w.Code)
	}
	if w.Code == http.StatusOK && !strings.Contains(strings.ToLower(w.Body.String()), "html") {
		t.Fatalf("GET /settings expected HTML fallback, got %q", w.Body.String())
	}
}

func TestRunDoctorReportModeAwareAndFailsOnMissingCriticalDir(t *testing.T) {
	app := newTestApp(t)
	if _, err := app.insertSetupSnapshot(SetupConfig{
		Username:          "admin",
		WebPort:           "18806",
		SelectedInterface: "eth0",
		LinuxProxyMode:    "tun",
		EnableIPv6:        false,
	}, true); err != nil {
		t.Fatal(err)
	}

	report := app.RunDoctorReport(context.Background(), "msf-test")
	if report.WebPort != "18806" {
		t.Fatalf("doctor WebPort = %q, want 18806", report.WebPort)
	}
	if report.ProxyMode != "tun" {
		t.Fatalf("doctor ProxyMode = %q, want tun", report.ProxyMode)
	}
	for _, chk := range report.Checks {
		if (chk.ID == "port.redirect" || chk.ID == "port.tproxy") && chk.Status != "skip" {
			t.Fatalf("TUN mode doctor must skip redirect/tproxy port check, got %+v", chk)
		}
	}

	// Removing a required data directory must mark report.OK = false (non-zero CLI exit).
	if err := os.RemoveAll(filepath.Join(app.DataDir, "configs", "mihomo")); err != nil {
		t.Fatal(err)
	}
	badReport := app.RunDoctorReport(context.Background(), "msf-test")
	if badReport.OK {
		t.Fatalf("doctor must report OK=false when required directory configs/mihomo is missing: %+v", badReport.Checks)
	}
}
