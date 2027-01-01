package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetupCheckHidesSensitiveExistingConfigAndBlocksWildcardCORS(t *testing.T) {
	app := newTestApp(t)
	initBody := map[string]any{
		"username":           "admin",
		"password":           "super-secret-pass-123",
		"confirmPassword":    "super-secret-pass-123",
		"webPort":            "7777",
		"selected_interface": "eth0",
		"proxyCore":          "mihomo",
		"mosdnsEnabled":      true,
		"subscription_urls":  "https://airport.example.com/sub?token=TOPSECRETTOKEN",
		"mihomo_proxies":     "ss://YWVzLTI1Ni1nY206c2VjcmV0@example.com:443#node",
		"github_https_proxy": "http://user:proxypass@10.0.0.2:8080",
	}
	initRes := requestJSON(t, app, http.MethodPost, "/api/v1/setup/initialize", "", initBody)
	if initRes.Code != http.StatusOK {
		t.Fatalf("initialize failed: status=%d body=%s", initRes.Code, initRes.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "http://gateway.lan:7777/api/v1/setup/check", nil)
	req.Host = "gateway.lan:7777"
	req.Header.Set("Origin", "https://evil.example")
	res := httptest.NewRecorder()
	app.Router().ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("setup/check status=%d body=%s", res.Code, res.Body.String())
	}
	if acao := res.Header().Get("Access-Control-Allow-Origin"); acao != "" {
		t.Fatalf("cross-origin request should not get Access-Control-Allow-Origin, got %q", acao)
	}
	body := res.Body.String()
	for _, secret := range []string{"existing_config", "TOPSECRETTOKEN", "YWVzLTI1Ni1nY206c2VjcmV0", "proxypass"} {
		if strings.Contains(body, secret) {
			t.Fatalf("unauthenticated /api/v1/setup/check leaked %q: %s", secret, body)
		}
	}

	sameOriginReq := httptest.NewRequest(http.MethodGet, "http://gateway.lan:7777/api/v1/setup/check", nil)
	sameOriginReq.Host = "gateway.lan:7777"
	sameOriginReq.Header.Set("Origin", "http://gateway.lan:7777")
	sameOriginRes := httptest.NewRecorder()
	app.Router().ServeHTTP(sameOriginRes, sameOriginReq)
	if got := sameOriginRes.Header().Get("Access-Control-Allow-Origin"); got != "http://gateway.lan:7777" {
		t.Fatalf("same-origin CORS header = %q, want http://gateway.lan:7777", got)
	}
}

func TestMihomoUIRoutesDoNotLeakSecretWithoutAuth(t *testing.T) {
	app := newTestApp(t)
	if err := app.createOrUpdateAdmin("admin", "password1234", "admin@example.com"); err != nil {
		t.Fatal(err)
	}
	secret := app.mihomoSecret()
	if secret == "" {
		t.Fatal("expected managed mihomo controller secret")
	}
	uiIndex := filepath.Join(app.DataDir, "configs/mihomo/ui/index.html")
	if err := os.MkdirAll(filepath.Dir(uiIndex), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(uiIndex, []byte("<!doctype html><html><head></head><body>zashboard</body></html>"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Unauthenticated /ui redirect must not include secret.
	unauthRedirect := httptest.NewRequest(http.MethodGet, "http://gateway.lan:7777/ui", nil)
	unauthRedirectRes := httptest.NewRecorder()
	app.Router().ServeHTTP(unauthRedirectRes, unauthRedirect)
	if loc := unauthRedirectRes.Header().Get("Location"); strings.Contains(loc, "secret=") || strings.Contains(loc, secret) {
		t.Fatalf("unauthenticated GET /ui leaked secret in Location: %q", loc)
	}

	// Unauthenticated /ui/index.html must not embed secret.
	unauthIndex := httptest.NewRequest(http.MethodGet, "http://gateway.lan:7777/ui/index.html", nil)
	unauthIndexRes := httptest.NewRecorder()
	app.Router().ServeHTTP(unauthIndexRes, unauthIndex)
	if strings.Contains(unauthIndexRes.Body.String(), secret) {
		t.Fatalf("unauthenticated GET /ui/index.html leaked mihomo controller secret")
	}

	// Login sets HttpOnly session cookie; authenticated /ui and /ui/index.html include secret.
	loginRes := requestJSON(t, app, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "admin",
		"password": "password1234",
	})
	if loginRes.Code != http.StatusOK {
		t.Fatalf("login failed: status=%d body=%s", loginRes.Code, loginRes.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, c := range loginRes.Result().Cookies() {
		if c.Name == msfSessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly {
		t.Fatalf("expected HttpOnly %s cookie on login, got %+v", msfSessionCookieName, loginRes.Result().Cookies())
	}

	authRedirect := httptest.NewRequest(http.MethodGet, "http://gateway.lan:7777/ui", nil)
	authRedirect.AddCookie(sessionCookie)
	authRedirectRes := httptest.NewRecorder()
	app.Router().ServeHTTP(authRedirectRes, authRedirect)
	if loc := authRedirectRes.Header().Get("Location"); !strings.Contains(loc, "secret=") {
		t.Fatalf("authenticated GET /ui missing secret preset in Location: %q", loc)
	}

	authIndex := httptest.NewRequest(http.MethodGet, "http://gateway.lan:7777/ui/index.html", nil)
	authIndex.AddCookie(sessionCookie)
	authIndexRes := httptest.NewRecorder()
	app.Router().ServeHTTP(authIndexRes, authIndex)
	if !strings.Contains(authIndexRes.Body.String(), urlQueryEscape(secret)) {
		t.Fatalf("authenticated GET /ui/index.html did not preset secret")
	}
}

func TestSteadyStateSetupDownloadAndActivateRequireAdminAuth(t *testing.T) {
	app := newTestApp(t)
	initRes := requestJSON(t, app, http.MethodPost, "/api/v1/setup/initialize", "", map[string]any{
		"username":           "admin",
		"password":           "password1234",
		"confirmPassword":    "password1234",
		"webPort":            "7777",
		"selected_interface": "eth0",
		"proxyCore":          "mihomo",
		"mosdnsEnabled":      true,
	})
	if initRes.Code != http.StatusOK {
		t.Fatalf("initialize failed: %d %s", initRes.Code, initRes.Body.String())
	}
	for _, component := range []string{"mosdns", "mihomo", "zashboard"} {
		target := app.componentTarget(component)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte("ok"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Overwriting an already-installed component in steady state requires auth.
	overwrite := httptest.NewRequest(http.MethodGet, "/api/v1/setup/download/mosdns", nil)
	overwriteRes := httptest.NewRecorder()
	app.Router().ServeHTTP(overwriteRes, overwrite)
	if overwriteRes.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated overwrite of installed component returned %d, want 401: %s", overwriteRes.Code, overwriteRes.Body.String())
	}

	// skip_if_exists=1 read-only skip remains allowed.
	skipReq := httptest.NewRequest(http.MethodGet, "/api/v1/setup/download/mosdns?skip_if_exists=1", nil)
	skipRes := httptest.NewRecorder()
	app.Router().ServeHTTP(skipRes, skipReq)
	if skipRes.Code != http.StatusOK || !strings.Contains(skipRes.Body.String(), `"status":"skipped"`) {
		t.Fatalf("skip_if_exists failed: status=%d body=%s", skipRes.Code, skipRes.Body.String())
	}

	// Once setup activation has completed, steady-state activate requires admin auth.
	app.setSetting(setupActivatedSettingKey, "true")
	actRes := requestJSON(t, app, http.MethodPost, "/api/v1/setup/activate", "", nil)
	if actRes.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated steady-state /api/v1/setup/activate returned %d, want 401: %s", actRes.Code, actRes.Body.String())
	}
}

func TestAuthQueryTokenRestrictedToReadsLogoutRevokesRefreshAndLoginRateLimits(t *testing.T) {
	app := newTestApp(t)
	if err := app.createOrUpdateAdmin("admin", "password1234", "admin@example.com"); err != nil {
		t.Fatal(err)
	}
	loginRes := requestJSON(t, app, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "admin",
		"password": "password1234",
	})
	if loginRes.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRes.Code, loginRes.Body.String())
	}
	var loginPayload struct {
		Token        string `json:"token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(loginRes.Body.Bytes(), &loginPayload); err != nil {
		t.Fatal(err)
	}

	// GET with ?token= works (SSE / downloads), POST with ?token= without Bearer header is rejected.
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me?token="+loginPayload.Token, nil)
	getRes := httptest.NewRecorder()
	app.Router().ServeHTTP(getRes, getReq)
	if getRes.Code != http.StatusOK {
		t.Fatalf("GET with ?token= should succeed, got %d %s", getRes.Code, getRes.Body.String())
	}
	postReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout?token="+loginPayload.Token, nil)
	postRes := httptest.NewRecorder()
	app.Router().ServeHTTP(postRes, postReq)
	if postRes.Code != http.StatusUnauthorized {
		t.Fatalf("POST with ?token= without Bearer should be rejected with 401, got %d %s", postRes.Code, postRes.Body.String())
	}

	// Logout revokes refresh_token so subsequent refresh fails.
	logoutRes := requestJSON(t, app, http.MethodPost, "/api/v1/auth/logout", loginPayload.Token, map[string]string{
		"refresh_token": loginPayload.RefreshToken,
	})
	if logoutRes.Code != http.StatusOK {
		t.Fatalf("logout failed: %d %s", logoutRes.Code, logoutRes.Body.String())
	}
	refreshRes := requestJSON(t, app, http.MethodPost, "/api/v1/auth/refresh", "", map[string]string{
		"refresh_token": loginPayload.RefreshToken,
	})
	if refreshRes.Code != http.StatusUnauthorized {
		t.Fatalf("revoked refresh token still succeeded: %d %s", refreshRes.Code, refreshRes.Body.String())
	}

	// Login rate limiting after 5 consecutive failures returns 429.
	for i := 0; i < 5; i++ {
		badReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"wrong"}`))
		badReq.Header.Set("Content-Type", "application/json")
		badReq.RemoteAddr = "192.168.1.50:12345"
		badRes := httptest.NewRecorder()
		app.Router().ServeHTTP(badRes, badReq)
		if badRes.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d, want 401", i+1, badRes.Code)
		}
	}
	blockedReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"password1234"}`))
	blockedReq.Header.Set("Content-Type", "application/json")
	blockedReq.RemoteAddr = "192.168.1.50:12346"
	blockedRes := httptest.NewRecorder()
	app.Router().ServeHTTP(blockedRes, blockedReq)
	if blockedRes.Code != http.StatusTooManyRequests {
		t.Fatalf("6th attempt should be rate limited (429), got %d %s", blockedRes.Code, blockedRes.Body.String())
	}
}
