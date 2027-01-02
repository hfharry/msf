package server

import (
	"archive/zip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFullBackupExcludesCachesAndRestoresCleanly(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()

	// Create sparse 128 MiB + 1B cache.db and other ephemeral/runtime/UI artifacts.
	sbDir := filepath.Join(a.DataDir, "configs", "singbox")
	if err := os.MkdirAll(sbDir, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(sbDir, "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxRestoreSingleFileBytes + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	ephemerals := []string{
		"configs/singbox/cache.db-wal",
		"configs/singbox/cache.db-shm",
		"configs/singbox/config.runtime.json",
		"configs/mihomo/cache.db",
		"configs/mihomo/config.runtime.yaml",
		"configs/mihomo/ui/index.html",
		"configs/mosdns/cache/cache.dump",
	}
	for _, rel := range ephemerals {
		if err := a.writeTextFileDirect(rel, "ephemeral-data"); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.writeTextFileDirect("configs/singbox/user_configs/keep.json", `{"ok":true}`); err != nil {
		t.Fatal(err)
	}

	zipPath := filepath.Join(a.DataDir, "backups", "full.zip")
	if _, err := a.createFullBackupArchive(ctx, zipPath); err != nil {
		t.Fatalf("createFullBackupArchive: %v", err)
	}

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	for _, entry := range zr.File {
		if strings.HasSuffix(entry.Name, "cache.db") ||
			strings.HasSuffix(entry.Name, ".db-wal") ||
			strings.HasSuffix(entry.Name, ".db-shm") ||
			strings.HasSuffix(entry.Name, ".dump") ||
			strings.HasSuffix(entry.Name, "config.runtime.yaml") ||
			strings.HasSuffix(entry.Name, "config.runtime.json") ||
			strings.HasPrefix(entry.Name, "configs/mihomo/ui/") {
			t.Fatalf("ephemeral or UI artifact leaked into full backup: %s", entry.Name)
		}
	}

	if err := a.restoreConfigArchive(ctx, zipPath, "configs"); err != nil {
		t.Fatalf("restoreConfigArchive failed on fresh full backup: %v", err)
	}
	if got, err := a.readTextFile("configs/singbox/user_configs/keep.json"); err != nil || got != `{"ok":true}` {
		t.Fatalf("user config not preserved across backup/restore: err=%v got=%q", err, got)
	}
}

func TestFullBackupRejectsOversizedUserFilePreservingPreviousBackup(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()

	zipPath := filepath.Join(a.DataDir, "backups", "existing.zip")
	if err := os.MkdirAll(filepath.Dir(zipPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(zipPath, []byte("previous-good-backup"), 0o600); err != nil {
		t.Fatal(err)
	}

	hugePath := filepath.Join(a.DataDir, "configs", "singbox", "user_configs", "huge.json")
	if err := os.MkdirAll(filepath.Dir(hugePath), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(hugePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxRestoreSingleFileBytes + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := a.createFullBackupArchive(ctx, zipPath); err == nil {
		t.Fatal("expected createFullBackupArchive to reject oversized user file")
	}
	prev, err := os.ReadFile(zipPath)
	if err != nil || string(prev) != "previous-good-backup" {
		t.Fatalf("previous backup file was overwritten on export failure: err=%v content=%q", err, string(prev))
	}
}

func TestFullRestoreCleanSlateWipesPostBackupFilesPreservesLocalUI(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()

	if err := a.writeTextFileDirect("configs/mihomo/ui/index.html", "<html>zashboard</html>"); err != nil {
		t.Fatal(err)
	}
	a.setSetting("audit.marker", "before")

	zipPath := filepath.Join(a.DataDir, "backups", "pre.zip")
	if _, err := a.createFullBackupArchive(ctx, zipPath); err != nil {
		t.Fatalf("createFullBackupArchive: %v", err)
	}

	a.setSetting("audit.marker", "later")
	manualRel := "configs/mihomo/proxy_providers/msf_manual.yaml"
	if err := a.writeTextFileDirect(manualRel, "proxies: [{name: postBackupNode, type: http, server: example.org, port: 8080}]\n"); err != nil {
		t.Fatal(err)
	}

	if err := a.restoreConfigArchive(ctx, zipPath, "configs"); err != nil {
		t.Fatalf("restoreConfigArchive: %v", err)
	}
	if got := a.setting("audit.marker", ""); got != "before" {
		t.Fatalf("audit.marker = %q, want before", got)
	}
	if _, err := os.Stat(filepath.Join(a.DataDir, manualRel)); !os.IsNotExist(err) {
		t.Fatalf("post-backup manual provider survived clean-slate full restore: err=%v", err)
	}
	if ui, err := a.readTextFile("configs/mihomo/ui/index.html"); err != nil || ui != "<html>zashboard</html>" {
		t.Fatalf("local read-only UI assets should be preserved when absent from backup: err=%v got=%q", err, ui)
	}
}

func TestFullRestoreRejectsInvalidOrIncompleteManifestBeforePublish(t *testing.T) {
	a := newTestApp(t)
	ctx := context.Background()

	makeZip := func(name string, files map[string]string) string {
		p := filepath.Join(t.TempDir(), name)
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		for k, v := range files {
			w, err := zw.Create(k)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte(v)); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Case 1: format_version 2 without database/msf.db.
	noDB := makeZip("nodb.zip", map[string]string{
		"manifest.json":               `{"format_version":2,"includes":["configs","database/msf.db"]}`,
		"configs/singbox/sample.json": `{}`,
	})
	if err := a.restoreConfigArchive(ctx, noDB, "configs"); err == nil {
		t.Fatal("expected format_version 2 archive without database/msf.db to fail")
	}
	if _, err := os.Stat(filepath.Join(a.DataDir, "configs/singbox/sample.json")); err == nil {
		t.Fatal("incomplete archive published configs/singbox/sample.json before rejecting")
	}

	// Case 2: unsupported format_version 99.
	badVer := makeZip("badver.zip", map[string]string{
		"manifest.json":               `{"format_version":99,"includes":["configs"]}`,
		"configs/singbox/sample.json": `{}`,
	})
	if err := a.restoreConfigArchive(ctx, badVer, "configs"); err == nil {
		t.Fatal("expected unsupported manifest format_version=99 to fail")
	}
	if _, err := os.Stat(filepath.Join(a.DataDir, "configs/singbox/sample.json")); err == nil {
		t.Fatal("unsupported manifest published files before rejecting")
	}
}

func TestRestoreCrashRecoveryJournalOnStartup(t *testing.T) {
	dir := t.TempDir()
	// First initialize a valid app layout, then close it.
	a, err := New(Options{DataDir: dir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	a.Close()

	destDir := filepath.Join(dir, "configs")
	backupStage := filepath.Join(dir, ".msf-restore-crash-backup")
	if err := os.MkdirAll(filepath.Join(destDir, "mihomo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(backupStage, "mihomo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(destDir, "mihomo", "marker.txt"), []byte("uncommitted-new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupStage, "mihomo", "marker.txt"), []byte("original-good"), 0o600); err != nil {
		t.Fatal(err)
	}

	journalPath := filepath.Join(dir, "data", "restore-journal.json")
	if err := os.MkdirAll(filepath.Dir(journalPath), 0o755); err != nil {
		t.Fatal(err)
	}
	jb, _ := json.Marshal(restoreJournalEntry{
		TargetDir:      destDir,
		BackupStageDir: backupStage,
		CreatedAt:      nowString(),
	})
	if err := os.WriteFile(journalPath, jb, 0o600); err != nil {
		t.Fatal(err)
	}

	restarted, err := New(Options{DataDir: dir, Version: "test"})
	if err != nil {
		t.Fatalf("New after crash journal failed: %v", err)
	}
	defer restarted.Close()

	got, err := os.ReadFile(filepath.Join(destDir, "mihomo", "marker.txt"))
	if err != nil || string(got) != "original-good" {
		t.Fatalf("startup crash recovery did not restore original configs: err=%v got=%q", err, string(got))
	}
	if _, err := os.Stat(journalPath); !os.IsNotExist(err) {
		t.Fatalf("restore-journal.json should be removed after recovery: err=%v", err)
	}
	if _, err := os.Stat(backupStage); !os.IsNotExist(err) {
		t.Fatalf("backup stage dir should be removed after recovery: err=%v", err)
	}
}
