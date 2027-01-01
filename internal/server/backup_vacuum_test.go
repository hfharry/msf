package server

import (
	"archive/zip"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFullBackupVacuumIntoStreamingAndRestore(t *testing.T) {
	app := newTestApp(t)
	token := tokenForRole(t, app, "admin")

	// Seed configs, runtime logs, a symlink, and a UNIX domain socket inside configs/.
	cfgFile := filepath.Join(app.DataDir, "configs", "mihomo", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(cfgFile), 0o755); err != nil {
		t.Fatal(err)
	}
	origMihomo := testMihomoConfigYAML("BackupTest")
	if err := os.WriteFile(cfgFile, []byte(origMihomo), 0o600); err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(app.DataDir, "configs", "logs", "huge.log")
	if err := os.MkdirAll(filepath.Dir(logFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logFile, []byte("should-be-excluded-log"), 0o644); err != nil {
		t.Fatal(err)
	}
	symlinkPath := filepath.Join(app.DataDir, "configs", "bad-link")
	if err := os.Symlink("/etc/passwd", symlinkPath); err != nil {
		t.Fatal(err)
	}
	// UNIX socket path must be short on macOS (<104 bytes), so place listener in a short temp dir if needed,
	// or create inside configs/ when path fits.
	sockPath := filepath.Join(app.DataDir, "configs", "rt.sock")
	if len(sockPath) < 100 {
		ln, err := net.Listen("unix", sockPath)
		if err == nil {
			defer ln.Close()
		}
	}

	app.setSetting("custom.backup.marker", "before-backup")

	// Exercise concurrent WAL writes while taking backup.
	var wg sync.WaitGroup
	stopWriters := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			select {
			case <-stopWriters:
				return
			default:
				app.setSetting("concurrent.wal.tick", intToString(i))
				time.Sleep(time.Millisecond)
			}
		}
	}()

	res := requestJSON(t, app, http.MethodPost, "/api/v1/config/backup", token, nil)
	close(stopWriters)
	wg.Wait()

	if res.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/config/backup status=%d body=%s", res.Code, res.Body.String())
	}
	var body struct {
		Success bool `json:"success"`
		Data    struct {
			Name string `json:"name"`
			Path string `json:"path"`
			Size int64  `json:"size"`
		} `json:"data"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil || !body.Success || body.Data.Name == "" {
		t.Fatalf("unexpected backup response: %s", res.Body.String())
	}
	zipPath := filepath.Join(app.DataDir, filepath.FromSlash(body.Data.Path))
	info, err := os.Stat(zipPath)
	if err != nil {
		t.Fatalf("backup archive missing: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("backup archive permissions = %#o, want 0600", perm)
	}

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatalf("open backup zip: %v", err)
	}
	defer zr.Close()

	entries := map[string]*zip.File{}
	for _, f := range zr.File {
		entries[f.Name] = f
		if strings.HasPrefix(f.Name, "configs/logs/") || strings.HasSuffix(f.Name, ".sock") || f.Name == "configs/bad-link" {
			t.Fatalf("backup archive must exclude logs/sockets/symlinks, found %q", f.Name)
		}
	}
	if _, ok := entries["manifest.json"]; !ok {
		t.Fatal("backup archive missing manifest.json")
	}
	dbEntry, ok := entries["database/msf.db"]
	if !ok {
		t.Fatal("backup archive missing database/msf.db")
	}
	if _, ok := entries["configs/mihomo/config.yaml"]; !ok {
		t.Fatal("backup archive missing configs/mihomo/config.yaml")
	}

	// Verify VACUUM INTO snapshot inside zip passes SQLite integrity_check and preserves committed marker.
	tmpDB := filepath.Join(t.TempDir(), "snap.db")
	rc, err := dbEntry.Open()
	if err != nil {
		t.Fatal(err)
	}
	var dbBuf bytes.Buffer
	if _, err := dbBuf.ReadFrom(rc); err != nil {
		_ = rc.Close()
		t.Fatal(err)
	}
	_ = rc.Close()
	if err := os.WriteFile(tmpDB, dbBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	snapDB, err := sql.Open("sqlite", tmpDB)
	if err != nil {
		t.Fatal(err)
	}
	defer snapDB.Close()
	var integrity string
	if err := snapDB.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("backup snapshot integrity_check = %q err=%v", integrity, err)
	}
	var marker string
	if err := snapDB.QueryRow(`SELECT value FROM settings WHERE key='custom.backup.marker'`).Scan(&marker); err != nil || marker != "before-backup" {
		t.Fatalf("backup snapshot missing marker, got %q err=%v", marker, err)
	}

	// Mutate both live config file and live DB setting, then restore via API.
	if err := os.WriteFile(cfgFile, []byte("mode: direct\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	app.setSetting("custom.backup.marker", "mutated-after-backup")

	rRes := requestJSON(t, app, http.MethodPost, "/api/v1/config/restore", token, map[string]any{"name": body.Data.Name})
	if rRes.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/config/restore status=%d body=%s", rRes.Code, rRes.Body.String())
	}
	if got := app.setting("custom.backup.marker", ""); got != "before-backup" {
		t.Fatalf("DB setting was not restored, got %q want before-backup", got)
	}
	restoredCfg, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(restoredCfg), "BackupTest") {
		t.Fatalf("restored mihomo config lost BackupTest:\n%s", string(restoredCfg))
	}
	if secret := app.mihomoSecret(); secret != "" && !strings.Contains(string(restoredCfg), secret) {
		t.Fatalf("restored mihomo config missing injected controller secret")
	}
}

func TestLegacyConfigsOnlyBackupBackwardCompatAndGeneratedValidation(t *testing.T) {
	app := newTestApp(t)
	token := tokenForRole(t, app, "admin")

	cfgFile := filepath.Join(app.DataDir, "configs", "mihomo", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(cfgFile), 0o755); err != nil {
		t.Fatal(err)
	}
	liveContent := testMihomoConfigYAML("LiveGood")
	if err := os.WriteFile(cfgFile, []byte(liveContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Legacy zip with malformed mihomo/config.yaml in generated mode MUST be rejected without altering live config.
	badSrc := t.TempDir()
	badCfg := filepath.Join(badSrc, "mihomo", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(badCfg), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badCfg, []byte("proxies: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badBytes, err := zipDir(badSrc)
	if err != nil {
		t.Fatal(err)
	}
	badZip := filepath.Join(app.DataDir, "backups", "legacy-bad.zip")
	if err := os.MkdirAll(filepath.Dir(badZip), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badZip, badBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	badRes := requestJSON(t, app, http.MethodPost, "/api/v1/config/restore", token, map[string]any{"name": "legacy-bad.zip"})
	if badRes.Code < 400 {
		t.Fatalf("expected invalid generated mihomo/config.yaml to be rejected, got %d body=%s", badRes.Code, badRes.Body.String())
	}
	afterBad, err := os.ReadFile(cfgFile)
	if err != nil || string(afterBad) != liveContent {
		t.Fatalf("rejected restore altered live mihomo config: %q", string(afterBad))
	}

	// 2. Legacy zip with valid mihomo/config.yaml restores cleanly, injects controller secret, and records history.
	goodSrc := t.TempDir()
	goodCfg := filepath.Join(goodSrc, "mihomo", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(goodCfg), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(goodCfg, []byte(testMihomoConfigYAML("LegacyRestored")), 0o600); err != nil {
		t.Fatal(err)
	}
	goodBytes, err := zipDir(goodSrc)
	if err != nil {
		t.Fatal(err)
	}
	goodZip := filepath.Join(app.DataDir, "backups", "legacy-good.zip")
	if err := os.WriteFile(goodZip, goodBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	goodRes := requestJSON(t, app, http.MethodPost, "/api/v1/config/restore", token, map[string]any{"name": "legacy-good.zip"})
	if goodRes.Code != http.StatusOK {
		t.Fatalf("legacy valid restore failed: status=%d body=%s", goodRes.Code, goodRes.Body.String())
	}
	afterGood, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(afterGood), "LegacyRestored") {
		t.Fatalf("restored config missing LegacyRestored:\n%s", string(afterGood))
	}
	if secret := app.mihomoSecret(); secret != "" && !strings.Contains(string(afterGood), secret) {
		t.Fatalf("restored generated config missing injected controller secret")
	}
	var histCount int
	if err := app.DB.QueryRow(`SELECT count(*) FROM config_histories WHERE file_path=?`, mihomoActiveConfigRelPath).Scan(&histCount); err != nil || histCount == 0 {
		t.Fatalf("generated-mode restore did not record config_histories (count=%d err=%v)", histCount, err)
	}
}

func TestExtractConfigEntryRejectsZipBombAndCopyDirSkipsSockets(t *testing.T) {
	// 1. Zip Bomb single-file byte limit enforced on actual decompressed bytes.
	oldSingle := maxRestoreSingleFileBytes
	oldTotal := maxRestoreTotalBytes
	oldEntries := maxRestoreEntries
	maxRestoreSingleFileBytes = 1024
	maxRestoreTotalBytes = 2048
	maxRestoreEntries = 5
	t.Cleanup(func() {
		maxRestoreSingleFileBytes = oldSingle
		maxRestoreTotalBytes = oldTotal
		maxRestoreEntries = oldEntries
	})

	makeZip := func(files map[string][]byte) string {
		t.Helper()
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for name, content := range files {
			w, err := zw.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(content); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "test.zip")
		if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Single file > 1024 bytes rejected.
	bigZip := makeZip(map[string][]byte{"a.txt": bytes.Repeat([]byte("A"), 2048)})
	if err := restoreZipToDir(bigZip, filepath.Join(t.TempDir(), "dst1")); err == nil {
		t.Fatal("expected single-file zip bomb to be rejected")
	}

	// Total bytes > 2048 across 3 files rejected.
	totalZip := makeZip(map[string][]byte{
		"1.txt": bytes.Repeat([]byte("B"), 900),
		"2.txt": bytes.Repeat([]byte("B"), 900),
		"3.txt": bytes.Repeat([]byte("B"), 900),
	})
	if err := restoreZipToDir(totalZip, filepath.Join(t.TempDir(), "dst2")); err == nil {
		t.Fatal("expected total-bytes zip bomb to be rejected")
	}

	// Too many entries (>5) rejected.
	manyFiles := map[string][]byte{}
	for i := 0; i < 6; i++ {
		manyFiles[intToString(i)+".txt"] = []byte("x")
	}
	manyZip := makeZip(manyFiles)
	if err := restoreZipToDir(manyZip, filepath.Join(t.TempDir(), "dst3")); err == nil {
		t.Fatal("expected entry-count zip bomb to be rejected")
	}

	// 2. copyDir must skip UNIX domain sockets without failing.
	srcDir, err := os.MkdirTemp("/tmp", "msf-sock-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(srcDir) })
	if err := os.WriteFile(filepath.Join(srcDir, "keep.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(srcDir, "live.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dstDir := filepath.Join(t.TempDir(), "copied")
	if err := copyDir(srcDir, dstDir); err != nil {
		t.Fatalf("copyDir failed when directory contained live unix socket: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dstDir, "keep.txt"))
	if err != nil || string(got) != "hello" {
		t.Fatalf("copyDir did not copy regular file: got=%q err=%v", string(got), err)
	}
	if _, err := os.Lstat(filepath.Join(dstDir, "live.sock")); !os.IsNotExist(err) {
		t.Fatalf("copyDir should skip unix socket, stat err=%v", err)
	}
}

func TestUploadSkipsBinaryHistoryAndSQLitePragmasAndRetention(t *testing.T) {
	// 1. Verify openSQLiteDB PRAGMAs including directory paths with spaces.
	spacedDir := filepath.Join(t.TempDir(), "dir with spaces")
	if err := os.MkdirAll(spacedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := openSQLiteDB(filepath.Join(spacedDir, "msf.db"))
	if err != nil {
		t.Fatalf("openSQLiteDB with spaces failed: %v", err)
	}
	defer db.Close()

	var journalMode string
	var synchronous, busyTimeout, journalSizeLimit int64
	if err := db.QueryRow(`PRAGMA journal_mode`).Scan(&journalMode); err != nil || !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("journal_mode = %q err=%v, want wal", journalMode, err)
	}
	if err := db.QueryRow(`PRAGMA synchronous`).Scan(&synchronous); err != nil || synchronous != 1 {
		t.Fatalf("synchronous = %d err=%v, want 1 (NORMAL)", synchronous, err)
	}
	if err := db.QueryRow(`PRAGMA busy_timeout`).Scan(&busyTimeout); err != nil || busyTimeout != sqliteBusyTimeoutMS {
		t.Fatalf("busy_timeout = %d err=%v, want %d", busyTimeout, err, sqliteBusyTimeoutMS)
	}
	if err := db.QueryRow(`PRAGMA journal_size_limit`).Scan(&journalSizeLimit); err != nil || journalSizeLimit != 67108864 {
		t.Fatalf("journal_size_limit = %d err=%v, want 67108864", journalSizeLimit, err)
	}

	// 2. Verify handleConfigUpload skips config_histories for binary payloads / backups/*.zip.
	app := newTestApp(t)
	token := tokenForRole(t, app, "admin")
	zipPayload := []byte{'P', 'K', 0x03, 0x04, 0x00, 0x01, 0x02}
	for _, target := range []string{"backups/uploaded.zip", "configs/mihomo/binary.bin"} {
		// Seed an existing file so saveConfigFileWithHistory WOULD have recorded history if not skipped.
		full := filepath.Join(app.DataDir, filepath.FromSlash(target))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, zipPayload, 0o644); err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/config/upload?path="+target, bytes.NewReader(zipPayload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/octet-stream")
		w := httptest.NewRecorder()
		app.Router().ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("upload %s status=%d body=%s", target, w.Code, w.Body.String())
		}
		var count int
		if err := app.DB.QueryRow(`SELECT count(*) FROM config_histories WHERE file_path=?`, target).Scan(&count); err != nil || count != 0 {
			t.Fatalf("binary/backup upload %s inserted %d config_histories rows (want 0)", target, count)
		}
	}

	// 3. Verify applyRetentionPolicies prunes backups/*.zip beyond retentionBackupsKeep and old terminal assistant rows.
	backupDir := filepath.Join(app.DataDir, "backups")
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 25; i++ {
		name := filepath.Join(backupDir, "backup-20260101-0000"+strings.Repeat("0", 2-len(intToString(i)))+intToString(i)+".zip")
		if err := os.WriteFile(name, []byte("zip"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := time.Now().AddDate(0, 0, -45)
	if _, err := app.DB.Exec(`insert into assistant_sessions(id,user_id,title,status,messages_json,created_at,updated_at) values('old-done',1,'old','idle','[]',?,?)`, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if _, err := app.DB.Exec(`insert into assistant_sessions(id,user_id,title,status,messages_json,created_at,updated_at) values('old-active',1,'active','awaiting_approval','[]',?,?)`, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if _, err := app.DB.Exec(`insert into assistant_tool_runs(id,user_id,session_id,capability,method,path,risk,exposure,status,created_at) values('run-old',1,'old-done','read','GET','/x','low','internal','completed',?)`, oldTime); err != nil {
		t.Fatal(err)
	}
	if _, err := app.DB.Exec(`insert into assistant_pending_actions(id,user_id,session_id,capability,call_json,call_hash,risk,status,expires_at,created_at) values('act-old',1,'old-done','write','{}','h','high','expired',?,?)`, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	app.applyRetentionPolicies()

	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	zipCount := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".zip") {
			zipCount++
		}
	}
	if zipCount != 20 {
		t.Fatalf("after retention expected 20 backups/*.zip, got %d", zipCount)
	}
	var oldRuns, oldActions, oldDoneSess, oldActiveSess int
	_ = app.DB.QueryRow(`SELECT count(*) FROM assistant_tool_runs WHERE id='run-old'`).Scan(&oldRuns)
	_ = app.DB.QueryRow(`SELECT count(*) FROM assistant_pending_actions WHERE id='act-old'`).Scan(&oldActions)
	_ = app.DB.QueryRow(`SELECT count(*) FROM assistant_sessions WHERE id='old-done'`).Scan(&oldDoneSess)
	_ = app.DB.QueryRow(`SELECT count(*) FROM assistant_sessions WHERE id='old-active'`).Scan(&oldActiveSess)
	if oldRuns != 0 || oldActions != 0 || oldDoneSess != 0 {
		t.Fatalf("retention did not prune old terminal assistant rows: runs=%d actions=%d doneSess=%d", oldRuns, oldActions, oldDoneSess)
	}
	if oldActiveSess != 1 {
		t.Fatalf("retention must keep non-terminal awaiting_approval session, got %d", oldActiveSess)
	}
}
