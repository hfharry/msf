package server

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSQLiteOpenConfiguresBusyTimeoutAndSurvivesConcurrentWriteLock(t *testing.T) {
	dataDir := t.TempDir()
	app, err := New(Options{DataDir: dataDir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	var busyTimeout int
	if err := app.DB.QueryRow(`pragma busy_timeout`).Scan(&busyTimeout); err != nil {
		app.Close()
		t.Fatal(err)
	}
	if busyTimeout != 10000 {
		app.Close()
		t.Fatalf("expected busy_timeout=10000, got %d", busyTimeout)
	}
	app.Close()

	locker, err := sql.Open("sqlite", databasePath(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Close()
	tx, err := locker.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`insert into settings(key,value,updated_at) values('lock.test','held',datetime('now'))`); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}

	releaseErr := make(chan error, 1)
	go func() {
		time.Sleep(250 * time.Millisecond)
		releaseErr <- tx.Commit()
	}()

	if err := MigrateDataDir(Options{DataDir: dataDir, Version: "test"}); err != nil {
		t.Fatalf("MigrateDataDir failed under transient write lock: %v", err)
	}
	if err := <-releaseErr; err != nil {
		t.Fatal(err)
	}
}

func TestMigrateDataDirRollsBackPartialDatabaseAndFileFailures(t *testing.T) {
	t.Run("mid_db_migration_trigger_abort", func(t *testing.T) {
		dataDir := t.TempDir()
		dbPath := databasePath(dataDir)
		if err := os.MkdirAll(filepath.Dir(dbPath), 0755); err != nil {
			t.Fatal(err)
		}
		rawDB, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		_, err = rawDB.Exec(`
			create table settings (key text primary key, value text not null, updated_at datetime);
			insert into settings(key,value,updated_at) values('keep.me','original',datetime('now'));
			create table assistant_sessions (
				id text primary key,
				user_id integer not null,
				title text,
				status text default 'legacy',
				messages_json text not null default '[]',
				created_at datetime,
				updated_at datetime
			);
			insert into assistant_sessions(id,user_id,title,status) values('s1',1,'hello','legacy');
			create trigger abort_assistant_update
			before update on assistant_sessions
			begin
				select raise(abort, 'forced migration failure');
			end;
		`)
		if err != nil {
			rawDB.Close()
			t.Fatal(err)
		}
		rawDB.Close()

		if err := MigrateDataDir(Options{DataDir: dataDir, Version: "test"}); err == nil {
			t.Fatal("expected MigrateDataDir to fail when trigger aborts normalization")
		}
		if _, err := New(Options{DataDir: dataDir, Version: "test"}); err == nil {
			t.Fatal("expected direct New() to fail when trigger aborts normalization")
		}

		verifyDB, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer verifyDB.Close()

		rows, err := verifyDB.Query(`pragma table_info(assistant_sessions)`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var cid int
			var name, typ string
			var notNull, pk int
			var dflt any
			if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
				t.Fatal(err)
			}
			if name == "runtime_version" {
				t.Fatalf("partial DDL leaked: assistant_sessions.runtime_version was committed despite rollback")
			}
		}

		var settingVal, statusVal, integrity string
		if err := verifyDB.QueryRow(`select value from settings where key='keep.me'`).Scan(&settingVal); err != nil || settingVal != "original" {
			t.Fatalf("settings damaged: val=%q err=%v", settingVal, err)
		}
		if err := verifyDB.QueryRow(`select status from assistant_sessions where id='s1'`).Scan(&statusVal); err != nil || statusVal != "legacy" {
			t.Fatalf("assistant_sessions row damaged: status=%q err=%v", statusVal, err)
		}
		if err := verifyDB.QueryRow(`pragma integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
			t.Fatalf("sqlite integrity check failed: %q err=%v", integrity, err)
		}
	})

	t.Run("mid_file_layout_failure", func(t *testing.T) {
		dataDir := t.TempDir()
		app, err := New(Options{DataDir: dataDir, Version: "test"})
		if err != nil {
			t.Fatal(err)
		}
		if err := app.EnsureBaseLayout(); err != nil {
			app.Close()
			t.Fatal(err)
		}
		if _, err := app.DB.Exec(`insert into settings(key,value,updated_at) values('layout.test','before',datetime('now'))`); err != nil {
			app.Close()
			t.Fatal(err)
		}
		app.Close()

		// Simulate upgrading from learning v3 with a non-empty directory blocking gen/fakeiprule.txt.
		_ = os.Remove(filepath.Join(dataDir, mosDNSLearningMigrationMarker))
		v3Marker := filepath.Join(dataDir, "data", "mosdns-learning-v3")
		if err := os.WriteFile(v3Marker, []byte("3\n"), 0644); err != nil {
			t.Fatal(err)
		}
		customCfgPath := filepath.Join(dataDir, "configs", "mosdns", "config.yaml")
		origCfg, err := os.ReadFile(customCfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(origCfg), "custom_marker") {
			origCfg = append(origCfg, []byte("\n# custom_marker\n")...)
		}
		if err := os.WriteFile(customCfgPath, origCfg, 0644); err != nil {
			t.Fatal(err)
		}
		// Force ensureMosDNSLearningSafety to detect a change so it tries to write configs/mosdns/gen/fakeiprule.txt.
		subCfgPath := filepath.Join(dataDir, "configs", "mosdns", "sub_config", "cache.yaml")
		if err := os.WriteFile(subCfgPath, []byte("plugins:\n  - tag: lazy_cache\n    type: cache\n    args:\n      size: 1024\n      lazy_cache_ttl: 86400\n"), 0644); err != nil {
			t.Fatal(err)
		}
		blockerDir := filepath.Join(dataDir, "configs", "mosdns", "gen", "fakeiprule.txt")
		_ = os.Remove(blockerDir)
		if err := os.MkdirAll(filepath.Join(blockerDir, "nested"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(blockerDir, "nested", "keep.txt"), []byte("keep"), 0644); err != nil {
			t.Fatal(err)
		}

		if err := MigrateDataDir(Options{DataDir: dataDir, Version: "test"}); err == nil {
			t.Fatal("expected MigrateDataDir to fail when EnsureBaseLayout cannot write gen/fakeiprule.txt")
		}
		gotCfg, err := os.ReadFile(customCfgPath)
		if err != nil || string(gotCfg) != string(origCfg) {
			t.Fatalf("live mosdns config.yaml modified despite failed dry-run: err=%v", err)
		}
		if _, err := os.Stat(filepath.Join(dataDir, mosDNSLearningMigrationMarker)); !os.IsNotExist(err) {
			t.Fatalf("migration marker should not exist after failed migration: err=%v", err)
		}
		matches, err := filepath.Glob(filepath.Join(dataDir, ".msf-migrate-*"))
		if err != nil || len(matches) != 0 {
			t.Fatalf("temporary migration directories leaked: %v err=%v", matches, err)
		}
		verifyDB, err := sql.Open("sqlite", databasePath(dataDir))
		if err != nil {
			t.Fatal(err)
		}
		defer verifyDB.Close()
		var val string
		if err := verifyDB.QueryRow(`select value from settings where key='layout.test'`).Scan(&val); err != nil || val != "before" {
			t.Fatalf("live DB damaged: val=%q err=%v", val, err)
		}
	})
}
