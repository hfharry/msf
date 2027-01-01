package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func createTestUserWithToken(t *testing.T, app *App, adminToken, username, password, role string) (int64, string, string) {
	t.Helper()
	res := requestJSON(t, app, http.MethodPost, "/api/v1/users", adminToken, map[string]any{
		"username": username,
		"password": password,
		"email":    username + "@example.com",
		"role":     role,
	})
	if res.Code != http.StatusOK && res.Code != http.StatusCreated {
		t.Fatalf("create user %s failed: status=%d body=%s", username, res.Code, res.Body.String())
	}
	loginRes := requestJSON(t, app, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": username,
		"password": password,
	})
	if loginRes.Code != http.StatusOK {
		t.Fatalf("login user %s failed: status=%d body=%s", username, loginRes.Code, loginRes.Body.String())
	}
	var payload struct {
		Token        string `json:"token"`
		RefreshToken string `json:"refresh_token"`
		User         struct {
			ID int64 `json:"id"`
		} `json:"user"`
	}
	if err := json.Unmarshal(loginRes.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode login payload: %v", err)
	}
	return payload.User.ID, payload.Token, payload.RefreshToken
}

func createScopedAPIToken(t *testing.T, app *App, adminToken, name, scope string) string {
	t.Helper()
	res := requestJSON(t, app, http.MethodPost, "/api/v1/api-tokens", adminToken, map[string]any{
		"name":  name,
		"scope": scope,
	})
	if res.Code != http.StatusOK && res.Code != http.StatusCreated {
		t.Fatalf("create api token %s (%s) failed: status=%d body=%s", name, scope, res.Code, res.Body.String())
	}
	var payload struct {
		Token string `json:"token"`
		Data  struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode api token response: %v", err)
	}
	if payload.Token != "" {
		return payload.Token
	}
	if payload.Data.Token != "" {
		return payload.Data.Token
	}
	t.Fatalf("missing token in response: %s", res.Body.String())
	return ""
}

func newMultipartUploadRequest(t *testing.T, path, token string) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", "fake-bin")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("not-a-real-binary"))
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, path, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+token)
	return req
}

func TestOperatorAndOperateTokenCannotEscalateViaUploadsUpdatesOrSetup(t *testing.T) {
	app := newTestApp(t)
	adminToken := tokenForRole(t, app, "admin")
	_, operatorJWT, _ := createTestUserWithToken(t, app, adminToken, "op1", "operator-pass-123", "operator")
	operateToken := createScopedAPIToken(t, app, adminToken, "op-tok", "operate")

	type checkCase struct {
		method string
		path   string
		body   any
	}
	forbiddenCases := []checkCase{
		{http.MethodPost, "/api/v1/component-updates/mosdns/upload", nil},
		{http.MethodPost, "/api/v1/component-updates/mihomo/upload", nil},
		{http.MethodPost, "/api/v1/component-updates/mosdns/update", map[string]any{}},
		{http.MethodPut, "/api/v1/component-updates/mosdns/config", map[string]any{"auto_check": true}},
		{http.MethodPost, "/api/v1/update/download", map[string]any{}},
		{http.MethodPost, "/api/v1/update/install", map[string]any{}},
		{http.MethodPut, "/api/v1/update/config", map[string]any{"auto_check": false}},
		{http.MethodGet, "/api/v1/setup/config", nil},
		{http.MethodPut, "/api/v1/setup/config", map[string]any{"timezone": "UTC"}},
		{http.MethodPut, "/api/v1/github/accelerators", map[string]any{"enabled": false}},
		{http.MethodPost, "/api/v1/github/accelerators/probe", map[string]any{}},
	}

	for _, actor := range []struct {
		name  string
		token string
	}{
		{"operator-jwt", operatorJWT},
		{"operate-api-token", operateToken},
	} {
		for _, tc := range forbiddenCases {
			var res *httptest.ResponseRecorder
			if strings.HasSuffix(tc.path, "/upload") {
				req := newMultipartUploadRequest(t, tc.path, actor.token)
				res = httptest.NewRecorder()
				app.Router().ServeHTTP(res, req)
			} else {
				res = requestJSON(t, app, tc.method, tc.path, actor.token, tc.body)
			}
			if res.Code != http.StatusForbidden {
				t.Errorf("%s %s %s: status=%d, want 403 (body=%s)", actor.name, tc.method, tc.path, res.Code, res.Body.String())
			}
		}

		// Read-only update status endpoints remain allowed for operator / operate token.
		for _, readPath := range []string{"/api/v1/update/status", "/api/v1/component-updates"} {
			res := requestJSON(t, app, http.MethodGet, readPath, actor.token, nil)
			if res.Code != http.StatusOK {
				t.Errorf("%s GET %s: status=%d, want 200 (body=%s)", actor.name, readPath, res.Code, res.Body.String())
			}
		}
	}
}

func TestMosDNSDefaultAndMigratedConfigBindLoopback9099(t *testing.T) {
	app := newTestApp(t)
	if err := app.EnsureBaseLayout(); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(app.DataDir, "configs/mosdns/config.yaml")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "0.0.0.0:9099") {
		t.Fatalf("default mosdns config must not expose 0.0.0.0:9099:\n%s", string(raw))
	}
	if !strings.Contains(string(raw), `127.0.0.1:9099`) {
		t.Fatalf("default mosdns config must bind 127.0.0.1:9099:\n%s", string(raw))
	}

	rendered := app.renderMosDNSYAML(SetupConfig{})
	if strings.Contains(rendered, "0.0.0.0:9099") || !strings.Contains(rendered, "127.0.0.1:9099") {
		t.Fatalf("renderMosDNSYAML must bind 127.0.0.1:9099, got:\n%s", rendered)
	}

	legacy := strings.ReplaceAll(string(raw), `127.0.0.1:9099`, `0.0.0.0:9099`)
	if err := os.WriteFile(cfgPath, []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := app.migrateLegacyMosDNSConfig(); err != nil {
		t.Fatalf("migrateLegacyMosDNSConfig failed: %v", err)
	}
	migrated, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(migrated), "0.0.0.0:9099") || !strings.Contains(string(migrated), "127.0.0.1:9099") {
		t.Fatalf("migrateLegacyMosDNSConfig did not tighten 0.0.0.0:9099 -> 127.0.0.1:9099:\n%s", string(migrated))
	}
}

func TestViewerCannotReadSecretsAndDisabledOrLowPrivUsersLoseRefreshAndUISecret(t *testing.T) {
	app := newTestApp(t)
	if err := app.EnsureBaseLayout(); err != nil {
		t.Fatal(err)
	}
	adminToken := tokenForRole(t, app, "admin")
	_, viewerJWT, _ := createTestUserWithToken(t, app, adminToken, "viewer1", "viewer-pass-123", "viewer")
	_, guestJWT, _ := createTestUserWithToken(t, app, adminToken, "guest1", "guest-pass-123", "guest")
	readToken := createScopedAPIToken(t, app, adminToken, "read-tok", "read")

	// Viewer cannot read raw configs or config history.
	for _, p := range []string{
		"/api/v1/config/file?path=configs/mihomo/config.yaml",
		"/api/v1/config/backups",
		"/api/v1/config/backup/download?name=test.zip",
		"/api/v1/history",
	} {
		res := requestJSON(t, app, http.MethodGet, p, viewerJWT, nil)
		if res.Code != http.StatusForbidden {
			t.Errorf("viewer GET %s: status=%d, want 403 (body=%s)", p, res.Code, res.Body.String())
		}
	}

	// Setup fake zashboard index to verify /ui secret gating.
	secret := app.mihomoSecret()
	uiIndex := filepath.Join(app.DataDir, "configs/mihomo/ui/index.html")
	if err := os.WriteFile(uiIndex, []byte("<!doctype html><html><head></head><body>zashboard</body></html>"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, actor := range []struct {
		name  string
		token string
	}{
		{"viewer", viewerJWT},
		{"guest", guestJWT},
		{"read-api-token", readToken},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://gateway.lan:7777/ui", nil)
		req.Header.Set("Authorization", "Bearer "+actor.token)
		rec := httptest.NewRecorder()
		app.Router().ServeHTTP(rec, req)
		if loc := rec.Header().Get("Location"); strings.Contains(loc, "secret=") || strings.Contains(loc, secret) {
			t.Errorf("%s GET /ui leaked mihomo secret in Location: %q", actor.name, loc)
		}

		idxReq := httptest.NewRequest(http.MethodGet, "http://gateway.lan:7777/ui/index.html", nil)
		idxReq.Header.Set("Authorization", "Bearer "+actor.token)
		idxRec := httptest.NewRecorder()
		app.Router().ServeHTTP(idxRec, idxReq)
		if strings.Contains(idxRec.Body.String(), urlQueryEscape(secret)) || strings.Contains(idxRec.Body.String(), secret) {
			t.Errorf("%s GET /ui/index.html leaked mihomo secret", actor.name)
		}
	}

	// Disabling an operator invalidates JWT, refresh_token, and /ui secret access immediately.
	opID, opJWT, opRefresh := createTestUserWithToken(t, app, adminToken, "op-disable", "operator-pass-123", "operator")
	disableRes := requestJSON(t, app, http.MethodPut, fmt.Sprintf("/api/v1/users/%d", opID), adminToken, map[string]any{
		"email":        "op-disable@example.com",
		"display_name": "op-disable",
		"role":         "operator",
		"is_active":    false,
	})
	if disableRes.Code != http.StatusOK {
		t.Fatalf("disable user failed: status=%d body=%s", disableRes.Code, disableRes.Body.String())
	}

	if res := requestJSON(t, app, http.MethodGet, "/api/v1/auth/me", opJWT, nil); res.Code != http.StatusUnauthorized {
		t.Errorf("disabled user old JWT on /auth/me: status=%d, want 401", res.Code)
	}
	if res := requestJSON(t, app, http.MethodPost, "/api/v1/auth/refresh", "", map[string]string{"refresh_token": opRefresh}); res.Code != http.StatusUnauthorized {
		t.Errorf("disabled user refresh token: status=%d, want 401 (body=%s)", res.Code, res.Body.String())
	}
	uiReq := httptest.NewRequest(http.MethodGet, "http://gateway.lan:7777/ui", nil)
	uiReq.AddCookie(&http.Cookie{Name: msfSessionCookieName, Value: opJWT})
	uiRec := httptest.NewRecorder()
	app.Router().ServeHTTP(uiRec, uiReq)
	if loc := uiRec.Header().Get("Location"); strings.Contains(loc, "secret=") {
		t.Errorf("disabled user cookie on GET /ui leaked secret: %q", loc)
	}

	// Demoting a user's role also invalidates old JWT & refresh_token immediately.
	op2ID, op2JWT, op2Refresh := createTestUserWithToken(t, app, adminToken, "op-demote", "operator-pass-123", "operator")
	demoteRes := requestJSON(t, app, http.MethodPut, fmt.Sprintf("/api/v1/users/%d", op2ID), adminToken, map[string]any{
		"email":        "op-demote@example.com",
		"display_name": "op-demote",
		"role":         "viewer",
		"is_active":    true,
	})
	if demoteRes.Code != http.StatusOK {
		t.Fatalf("demote user failed: status=%d body=%s", demoteRes.Code, demoteRes.Body.String())
	}
	if res := requestJSON(t, app, http.MethodGet, "/api/v1/auth/me", op2JWT, nil); res.Code != http.StatusUnauthorized {
		t.Errorf("demoted user old JWT on /auth/me: status=%d, want 401", res.Code)
	}
	if res := requestJSON(t, app, http.MethodPost, "/api/v1/auth/refresh", "", map[string]string{"refresh_token": op2Refresh}); res.Code != http.StatusUnauthorized {
		t.Errorf("demoted user old refresh token: status=%d, want 401", res.Code)
	}

	// Toggle disable also invalidates old JWT & refresh_token.
	op3ID, op3JWT, op3Refresh := createTestUserWithToken(t, app, adminToken, "op-toggle", "operator-pass-123", "operator")
	toggleRes := requestJSON(t, app, http.MethodPost, fmt.Sprintf("/api/v1/users/%d/toggle-active", op3ID), adminToken, nil)
	if toggleRes.Code != http.StatusOK {
		t.Fatalf("toggle user failed: status=%d body=%s", toggleRes.Code, toggleRes.Body.String())
	}
	if res := requestJSON(t, app, http.MethodGet, "/api/v1/auth/me", op3JWT, nil); res.Code != http.StatusUnauthorized {
		t.Errorf("toggled-off user old JWT: status=%d, want 401", res.Code)
	}
	if res := requestJSON(t, app, http.MethodPost, "/api/v1/auth/refresh", "", map[string]string{"refresh_token": op3Refresh}); res.Code != http.StatusUnauthorized {
		t.Errorf("toggled-off user refresh token: status=%d, want 401", res.Code)
	}
}

func TestLoginEnforcesPersistedLockedUntilBoundsAttemptsMapAndClosesSteadyStateSetupRoutes(t *testing.T) {
	app := newTestApp(t)
	if err := app.createOrUpdateAdmin("admin", "password1234", "admin@example.com"); err != nil {
		t.Fatal(err)
	}

	// 1. Persisted users.locked_until blocks login even if in-memory map was cleared (restart).
	if _, err := app.DB.Exec(`update users set locked_until=? where username='admin'`, time.Now().Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	lockedRes := requestJSON(t, app, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "admin",
		"password": "password1234",
	})
	if lockedRes.Code != http.StatusTooManyRequests {
		t.Fatalf("login with active DB locked_until returned %d, want 429 (body=%s)", lockedRes.Code, lockedRes.Body.String())
	}
	_, _ = app.DB.Exec(`update users set locked_until=null, failed_attempts=0 where username='admin'`)

	// 2. Bounded in-memory loginAttempts map under random username spray.
	now := time.Now()
	for i := 0; i < 4500; i++ {
		app.recordLoginFailure(fmt.Sprintf("10.0.0.1\x00user-%d", i), now)
	}
	app.loginAttemptsMu.Lock()
	mapLen := len(app.loginAttempts)
	app.loginAttemptsMu.Unlock()
	if mapLen > 4096 {
		t.Fatalf("loginAttempts grew unbounded to %d (max=4096)", mapLen)
	}

	// 3. Reject non-HS256 JWT (e.g. alg=none).
	u, _, err := app.findUserByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}
	noneTok, err := jwt.NewWithClaims(jwt.SigningMethodNone, Claims{
		UserID:      u.ID,
		Username:    u.Username,
		Role:        u.Role,
		AuthVersion: u.AuthVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   u.Username,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.authenticateJWT(noneTok); err == nil {
		t.Fatal("authenticateJWT accepted alg=none token")
	}

	// 4. Steady-state activated setup endpoints require admin auth even when binaries are missing.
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
	app.setSetting(setupActivatedSettingKey, "true")

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/setup/system-info"},
		{http.MethodGet, "/api/v1/setup/network-interfaces"},
		{http.MethodGet, "/api/v1/setup/privilege"},
		{http.MethodGet, "/api/v1/setup/preflight"},
		{http.MethodPost, "/api/v1/setup/activate"},
		{http.MethodGet, "/api/v1/setup/download/mosdns"},
	} {
		res := requestJSON(t, app, tc.method, tc.path, "", nil)
		if res.Code != http.StatusUnauthorized {
			t.Errorf("unauthenticated steady-state %s %s: status=%d, want 401 (body=%s)", tc.method, tc.path, res.Code, res.Body.String())
		}
	}

	adminToken := tokenForRole(t, app, "admin")
	for _, p := range []string{"/api/v1/setup/network-interfaces", "/api/v1/setup/privilege"} {
		res := requestJSON(t, app, http.MethodGet, p, adminToken, nil)
		if res.Code != http.StatusOK {
			t.Errorf("authenticated admin GET %s: status=%d, want 200 (body=%s)", p, res.Code, res.Body.String())
		}
	}
}
