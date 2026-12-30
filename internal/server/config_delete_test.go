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

func TestConfigDeleteAndCopyRequireHistory(t *testing.T) {
	app := newTestApp(t)
	dir := "configs/mosdns/fixture"
	if err := os.MkdirAll(filepath.Join(app.DataDir, dir), 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(app.DataDir, dir, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := app.DB.Exec(`CREATE TRIGGER fail_history BEFORE INSERT ON config_histories
		WHEN NEW.file_path = 'configs/mosdns/fixture/b' BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir + "/b", dir} {
		w := httptest.NewRecorder()
		app.handleConfigFileDelete(w, httptest.NewRequest(http.MethodDelete, "/?path="+path, nil))
		if w.Code < 400 {
			t.Fatalf("delete %s unexpectedly succeeded", path)
		}
	}
	w := httptest.NewRecorder()
	app.handleConfigCopy(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(
		`{"source":"configs/mosdns/fixture/a","target":"configs/mosdns/fixture/b"}`)))
	if w.Code < 400 {
		t.Fatal("copy unexpectedly succeeded")
	}
	for _, name := range []string{"a", "b"} {
		got, err := os.ReadFile(filepath.Join(app.DataDir, dir, name))
		if err != nil || string(got) != name {
			t.Fatalf("file %s changed: %q, %v", name, got, err)
		}
	}
	var count int
	if err := app.DB.QueryRow("SELECT count(*) FROM config_histories WHERE file_path LIKE ?", dir+"/%").Scan(&count); err != nil || count != 0 {
		t.Fatalf("partial history: %d, %v", count, err)
	}
	w = httptest.NewRecorder()
	app.handleConfigFileDelete(w, httptest.NewRequest(http.MethodDelete, "/?path="+dir+"/a", nil))
	var result struct {
		ID int64 `json:"history_id"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.ID == 0 {
		t.Fatalf("delete: %s", w.Body.String())
	}
	var saved string
	if err := app.DB.QueryRow("SELECT content FROM config_histories WHERE id=? AND file_path=?", result.ID, dir+"/a").Scan(&saved); err != nil || saved != "a" {
		t.Fatalf("history: %q, %v", saved, err)
	}
}

func TestMihomoUserConfigDeleteRequiresHistory(t *testing.T) {
	app := newTestApp(t)
	name := "user.yaml"
	rel := mihomoUserConfigsRelDir + "/" + name
	writeRestoreFixture(t, filepath.Join(app.DataDir, rel), "mode: rule\n")
	app.setSetting(mihomoAppliedUserConfigKey, rel)
	if _, err := app.DB.Exec(`CREATE TRIGGER fail_history BEFORE INSERT ON config_histories
		BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodDelete, "/", nil)
	req.SetPathValue("name", name)
	w := httptest.NewRecorder()
	app.handleMihomoUserConfigDelete(w, req)
	if w.Code < 400 || app.setting(mihomoAppliedUserConfigKey, "") != rel {
		t.Fatalf("delete status %d, expected preserved selection", w.Code)
	}
	if content, err := app.readTextFile(rel); err != nil || content != "mode: rule\n" {
		t.Fatalf("user file = %q, %v", content, err)
	}
}
