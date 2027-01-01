package server

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// MigrateDataDir validates database and layout migrations against an isolated
// snapshot before applying them to opts.DataDir, rolling back database state
// if the live apply step fails after dry-run validation succeeds.
func MigrateDataDir(opts Options) error {
	return migrateDataDir(opts, false)
}

// MigrateDataDirDryRun validates database and layout migrations against an
// isolated snapshot without modifying opts.DataDir or the live SQLite WAL.
func MigrateDataDirDryRun(opts Options) error {
	return migrateDataDir(opts, true)
}

func migrateDataDir(opts Options, dryRunOnly bool) error {
	if opts.DataDir == "" {
		return fmt.Errorf("data dir is required")
	}
	if err := os.MkdirAll(opts.DataDir, 0755); err != nil {
		return err
	}
	stageRoot, err := os.MkdirTemp(opts.DataDir, ".msf-migrate-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(stageRoot) }()

	liveDB := databasePath(opts.DataDir)
	snapshotDB := filepath.Join(stageRoot, "snapshot.db")
	hasSnapshot := false
	if info, statErr := os.Stat(liveDB); statErr == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("database path %s is not a regular file", liveDB)
		}
		db, openErr := openSQLiteDB(liveDB)
		if openErr != nil {
			return fmt.Errorf("open database for migration snapshot: %w", openErr)
		}
		escaped := strings.ReplaceAll(snapshotDB, "'", "''")
		_, vacuumErr := db.Exec(fmt.Sprintf("VACUUM INTO '%s'", escaped))
		closeErr := db.Close()
		if vacuumErr != nil {
			return fmt.Errorf("snapshot database for migration: %w", vacuumErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close database after migration snapshot: %w", closeErr)
		}
		hasSnapshot = true
	} else if !os.IsNotExist(statErr) {
		return statErr
	}

	dryRunDir := filepath.Join(stageRoot, "dryrun")
	if err := os.MkdirAll(dryRunDir, 0755); err != nil {
		return err
	}
	if hasSnapshot {
		dryDB := databasePath(dryRunDir)
		if err := os.MkdirAll(filepath.Dir(dryDB), 0755); err != nil {
			return err
		}
		if err := copyRegularFile(snapshotDB, dryDB, 0644); err != nil {
			return err
		}
	}
	for _, rel := range []string{"configs", "data"} {
		src := filepath.Join(opts.DataDir, rel)
		if _, err := os.Stat(src); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return err
		}
		dst := filepath.Join(dryRunDir, rel)
		if err := copyTreeForMigrationDryRun(src, dst, rel == "data"); err != nil {
			return err
		}
	}

	dryOpts := opts
	dryOpts.DataDir = dryRunDir
	dryApp, err := New(dryOpts)
	if err != nil {
		return err
	}
	layoutErr := dryApp.EnsureBaseLayout()
	dryApp.Close()
	if layoutErr != nil {
		return layoutErr
	}
	if dryRunOnly {
		return nil
	}

	liveApp, err := New(opts)
	if err == nil {
		err = liveApp.EnsureBaseLayout()
		liveApp.Close()
	}
	if err != nil {
		if hasSnapshot {
			if restoreErr := restoreDatabaseSnapshot(snapshotDB, liveDB); restoreErr != nil {
				return fmt.Errorf("migration failed (%v) and database rollback failed: %w", err, restoreErr)
			}
		}
		return err
	}
	return nil
}

func restoreDatabaseSnapshot(snapshotDB, liveDB string) error {
	if err := os.MkdirAll(filepath.Dir(liveDB), 0755); err != nil {
		return err
	}
	tmpPath := liveDB + ".restore.tmp"
	if err := copyRegularFile(snapshotDB, tmpPath, 0644); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	_ = os.Remove(liveDB + "-wal")
	_ = os.Remove(liveDB + "-shm")
	if err := os.Rename(tmpPath, liveDB); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func copyTreeForMigrationDryRun(src, dst string, isDataDir bool) error {
	return filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return os.MkdirAll(dst, 0755)
		}
		slashRel := filepath.ToSlash(rel)
		if isDataDir && (slashRel == "binaries" || strings.HasPrefix(slashRel, "binaries/")) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".pid") || strings.HasSuffix(d.Name(), ".sock") {
			return nil
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0755)
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		return copyRegularFile(path, target, info.Mode().Perm())
	})
}

func copyRegularFile(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
