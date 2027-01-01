package server

import (
	"archive/zip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	maxRestoreEntries         = 4096
	maxRestoreSingleFileBytes = int64(128 << 20)
	maxRestoreTotalBytes      = int64(512 << 20)
)

type fullBackupManifest struct {
	FormatVersion int      `json:"format_version"`
	CreatedAt     string   `json:"created_at"`
	Includes      []string `json:"includes"`
}

// createFullBackupArchive streams a consistent SQLite VACUUM INTO snapshot
// plus regular files under configs/ (excluding logs, symlinks, and sockets)
// into a 0600 temporary zip file and atomically renames it into destZipPath.
func (a *App) createFullBackupArchive(ctx context.Context, destZipPath string) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(destZipPath), 0o755); err != nil {
		return 0, err
	}
	tmpWorkDir, err := os.MkdirTemp(filepath.Dir(destZipPath), ".msf-backup-work-*")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(tmpWorkDir)
	_ = os.Chmod(tmpWorkDir, 0o700)

	dbSnapPath := filepath.Join(tmpWorkDir, "msf.db")
	if _, err := a.DB.ExecContext(ctx, `VACUUM INTO ?`, dbSnapPath); err != nil {
		return 0, fmt.Errorf("sqlite vacuum into snapshot: %w", err)
	}

	tmpZip, err := os.CreateTemp(filepath.Dir(destZipPath), ".msf-backup-*.zip")
	if err != nil {
		return 0, err
	}
	tmpZipPath := tmpZip.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmpZip.Close()
			_ = os.Remove(tmpZipPath)
		}
	}()
	if err := tmpZip.Chmod(0o600); err != nil {
		return 0, err
	}

	zw := zip.NewWriter(tmpZip)
	manifestBytes, err := json.MarshalIndent(fullBackupManifest{
		FormatVersion: 2,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		Includes:      []string{"configs", "database/msf.db"},
	}, "", "  ")
	if err != nil {
		_ = zw.Close()
		return 0, err
	}
	mw, err := zw.Create("manifest.json")
	if err != nil {
		_ = zw.Close()
		return 0, err
	}
	if _, err := mw.Write(manifestBytes); err != nil {
		_ = zw.Close()
		return 0, err
	}

	streamFileToZip := func(zipName, diskPath string, mode os.FileMode) error {
		in, err := os.Open(diskPath)
		if err != nil {
			return err
		}
		defer in.Close()
		hdr := &zip.FileHeader{
			Name:   zipName,
			Method: zip.Deflate,
		}
		hdr.SetMode(mode.Perm())
		if fi, statErr := in.Stat(); statErr == nil {
			hdr.Modified = fi.ModTime()
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		_, err = io.Copy(w, in)
		return err
	}

	if err := streamFileToZip("database/msf.db", dbSnapPath, 0o600); err != nil {
		_ = zw.Close()
		return 0, err
	}

	configsRoot := filepath.Join(a.DataDir, "configs")
	if info, statErr := os.Lstat(configsRoot); statErr == nil && info.IsDir() {
		err = filepath.WalkDir(configsRoot, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			rel, err := filepath.Rel(configsRoot, path)
			if err != nil || rel == "." {
				return err
			}
			slashRel := filepath.ToSlash(rel)
			if d.IsDir() {
				if slashRel == "logs" || strings.HasPrefix(slashRel, "logs/") {
					return filepath.SkipDir
				}
				return nil
			}
			if slashRel == "logs" || strings.HasPrefix(slashRel, "logs/") {
				return nil
			}
			if !d.Type().IsRegular() || strings.HasSuffix(strings.ToLower(slashRel), ".sock") {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			return streamFileToZip("configs/"+slashRel, path, fi.Mode())
		})
		if err != nil {
			_ = zw.Close()
			return 0, err
		}
	}

	if err := zw.Close(); err != nil {
		return 0, err
	}
	if err := tmpZip.Sync(); err != nil {
		return 0, err
	}
	info, err := tmpZip.Stat()
	if err != nil {
		return 0, err
	}
	size := info.Size()
	if err := tmpZip.Close(); err != nil {
		return 0, err
	}
	if err := os.Chmod(tmpZipPath, 0o600); err != nil {
		return 0, err
	}
	if err := os.Rename(tmpZipPath, destZipPath); err != nil {
		return 0, err
	}
	committed = true
	return size, nil
}

type stagedRestoreResult struct {
	stageDir             string
	isFullBackup         bool
	dbTempPath           string
	containsMihomoConfig bool
	cleanupExtra         func()
}

// Merge into a sibling directory so partial backups retain unrelated files.
// Only a fully extracted tree can replace the live directory.
func stageConfigArchive(src, dest string) (string, error) {
	res, err := stageConfigArchiveDetailed(src, dest, false)
	if err != nil {
		return "", err
	}
	if res.cleanupExtra != nil {
		res.cleanupExtra()
	}
	return res.stageDir, nil
}

func stageConfigArchiveDetailed(src, dest string, allowFullBackup bool) (*stagedRestoreResult, error) {
	archive, err := zip.OpenReader(src)
	if err != nil {
		return nil, err
	}
	defer archive.Close()
	if len(archive.File) > maxRestoreEntries {
		return nil, fmt.Errorf("archive exceeds max entry limit (%d > %d)", len(archive.File), maxRestoreEntries)
	}
	hasManifest := false
	for _, f := range archive.File {
		if f.Name == "manifest.json" {
			hasManifest = true
			break
		}
	}
	isFull := allowFullBackup && hasManifest

	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return nil, err
	}
	stage, err := os.MkdirTemp(filepath.Dir(dest), ".msf-restore-*")
	if err != nil {
		return nil, err
	}
	var dbTmpDir string
	ready := false
	defer func() {
		if !ready {
			_ = os.RemoveAll(stage)
			if dbTmpDir != "" {
				_ = os.RemoveAll(dbTmpDir)
			}
		}
	}()
	mode := os.FileMode(0o755)
	info, err := os.Lstat(dest)
	if err == nil {
		if !info.IsDir() {
			return nil, fmt.Errorf("invalid restore destination %s", dest)
		}
		mode = info.Mode().Perm()
		if err := copyDir(dest, stage); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	var totalExtracted int64
	var dbTempPath string
	containsMihomoCfg := false

	for _, f := range archive.File {
		if isFull {
			if f.Name == "manifest.json" {
				if !f.Mode().IsRegular() {
					return nil, fmt.Errorf("restore %q: expected a regular file", f.Name)
				}
				n, err := readZipEntryBounded(f, 1<<20, &totalExtracted)
				if err != nil {
					return nil, fmt.Errorf("restore %q: %w", f.Name, err)
				}
				var m fullBackupManifest
				if err := json.Unmarshal(n, &m); err != nil || m.FormatVersion < 1 {
					return nil, fmt.Errorf("invalid backup manifest.json")
				}
				continue
			}
			if f.Name == "database/msf.db" {
				if !f.Mode().IsRegular() {
					return nil, fmt.Errorf("restore %q: expected a regular file", f.Name)
				}
				dbTmpDir, err = os.MkdirTemp(filepath.Dir(dest), ".msf-restore-db-*")
				if err != nil {
					return nil, err
				}
				_ = os.Chmod(dbTmpDir, 0o700)
				dbTempPath = filepath.Join(dbTmpDir, "msf.db")
				if err := extractZipFileToPath(f, dbTempPath, 0o600, &totalExtracted); err != nil {
					return nil, fmt.Errorf("restore %q: %w", f.Name, err)
				}
				continue
			}
			if f.Name == "configs" || f.Name == "configs/" || f.Name == "database" || f.Name == "database/" {
				continue
			}
			if !strings.HasPrefix(f.Name, "configs/") {
				return nil, fmt.Errorf("restore %q: unexpected archive entry outside configs/", f.Name)
			}
			stripped := strings.TrimPrefix(f.Name, "configs/")
			if stripped == "" {
				continue
			}
			if stripped == "mihomo/config.yaml" {
				containsMihomoCfg = true
			}
			if err := extractConfigEntryNamed(stage, stripped, f, &totalExtracted); err != nil {
				return nil, fmt.Errorf("restore %q: %w", f.Name, err)
			}
			continue
		}

		if f.Name == "mihomo/config.yaml" || f.Name == "config.yaml" {
			containsMihomoCfg = true
		}
		if err := extractConfigEntryNamed(stage, f.Name, f, &totalExtracted); err != nil {
			return nil, fmt.Errorf("restore %q: %w", f.Name, err)
		}
	}
	if err := os.Chmod(stage, mode); err != nil {
		return nil, err
	}
	ready = true
	cleanupExtra := func() {
		if dbTmpDir != "" {
			_ = os.RemoveAll(dbTmpDir)
		}
	}
	return &stagedRestoreResult{
		stageDir:             stage,
		isFullBackup:         isFull,
		dbTempPath:           dbTempPath,
		containsMihomoConfig: containsMihomoCfg,
		cleanupExtra:         cleanupExtra,
	}, nil
}

func readZipEntryBounded(file *zip.File, limit int64, totalExtracted *int64) ([]byte, error) {
	if limit <= 0 || limit > maxRestoreSingleFileBytes {
		limit = maxRestoreSingleFileBytes
	}
	in, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer in.Close()
	data, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("archive entry exceeds max file size limit (%d bytes)", limit)
	}
	*totalExtracted += int64(len(data))
	if *totalExtracted > maxRestoreTotalBytes {
		return nil, fmt.Errorf("archive exceeds max total extracted size (%d bytes)", maxRestoreTotalBytes)
	}
	return data, nil
}

func extractZipFileToPath(file *zip.File, target string, perm os.FileMode, totalExtracted *int64) error {
	in, err := file.Open()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		_ = in.Close()
		return err
	}
	remaining := maxRestoreTotalBytes - *totalExtracted
	if remaining < 0 {
		remaining = 0
	}
	limit := maxRestoreSingleFileBytes
	if remaining < limit {
		limit = remaining
	}
	n, copyErr := io.Copy(out, io.LimitReader(in, limit+1))
	closeErr := errors.Join(out.Close(), in.Close())
	if copyErr != nil {
		return errors.Join(copyErr, closeErr)
	}
	if n > maxRestoreSingleFileBytes {
		return fmt.Errorf("archive entry exceeds max single-file size (%d bytes)", maxRestoreSingleFileBytes)
	}
	*totalExtracted += n
	if *totalExtracted > maxRestoreTotalBytes {
		return fmt.Errorf("archive exceeds max total extracted size (%d bytes)", maxRestoreTotalBytes)
	}
	return closeErr
}

func extractConfigEntry(stage string, file *zip.File) error {
	var total int64
	return extractConfigEntryNamed(stage, file.Name, file, &total)
}

func extractConfigEntryNamed(stage, relName string, file *zip.File, totalExtracted *int64) error {
	name := filepath.FromSlash(relName)
	if !filepath.IsLocal(name) || strings.Contains(name, "\\") {
		return fmt.Errorf("invalid archive path")
	}
	target := filepath.Join(stage, name)
	if file.FileInfo().IsDir() {
		return os.MkdirAll(target, file.Mode().Perm())
	}
	if !file.Mode().IsRegular() {
		return fmt.Errorf("expected a regular file")
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	perm := file.Mode().Perm()
	if perm == 0 {
		perm = 0o644
	}
	return extractZipFileToPath(file, target, perm, totalExtracted)
}

func publishConfigArchive(stage, dest string) error {
	if _, err := os.Lstat(dest); os.IsNotExist(err) {
		return os.Rename(stage, dest)
	} else if err != nil {
		return err
	}
	return exchangeConfigDirs(stage, dest)
}

func restoreZipToDir(src, dest string) error {
	stage, err := stageConfigArchive(src, dest)
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	return publishConfigArchive(stage, dest)
}

func validateBackupSQLiteFile(ctx context.Context, dbPath string) (string, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return "", fmt.Errorf("open backup database: %w", err)
	}
	defer db.Close()
	var check string
	if err := db.QueryRowContext(ctx, `PRAGMA quick_check`).Scan(&check); err != nil {
		return "", fmt.Errorf("backup database quick_check: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(check), "ok") {
		return "", fmt.Errorf("backup database failed integrity check: %s", check)
	}
	var selected string
	err = db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, mihomoAppliedUserConfigKey).Scan(&selected)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		// Older/partial backup DB might not have settings table; treat as empty.
		selected = ""
	}
	return selected, nil
}

func quoteSQLiteIdent(ident string) string {
	return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"`
}

func queryTableColumns(ctx context.Context, conn *sql.Conn, schema, table string) ([]string, error) {
	rows, err := conn.QueryContext(ctx, fmt.Sprintf(`PRAGMA %s.table_info(%s)`, schema, quoteSQLiteIdent(table)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols = append(cols, name)
	}
	return cols, rows.Err()
}

func copyRestoredDatabaseInTx(ctx context.Context, conn *sql.Conn) error {
	mainTables := map[string]bool{}
	mRows, err := conn.QueryContext(ctx, `SELECT name FROM main.sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return err
	}
	for mRows.Next() {
		var name string
		if err := mRows.Scan(&name); err != nil {
			_ = mRows.Close()
			return err
		}
		mainTables[name] = true
	}
	if err := mRows.Err(); err != nil {
		_ = mRows.Close()
		return err
	}
	_ = mRows.Close()

	var restoreTables []string
	rRows, err := conn.QueryContext(ctx, `SELECT name FROM restore_src.sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return err
	}
	for rRows.Next() {
		var name string
		if err := rRows.Scan(&name); err != nil {
			_ = rRows.Close()
			return err
		}
		if mainTables[name] {
			restoreTables = append(restoreTables, name)
		}
	}
	if err := rRows.Err(); err != nil {
		_ = rRows.Close()
		return err
	}
	_ = rRows.Close()

	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		return err
	}
	for _, table := range restoreTables {
		mainCols, err := queryTableColumns(ctx, conn, "main", table)
		if err != nil {
			return err
		}
		srcCols, err := queryTableColumns(ctx, conn, "restore_src", table)
		if err != nil {
			return err
		}
		srcSet := make(map[string]bool, len(srcCols))
		for _, c := range srcCols {
			srcSet[c] = true
		}
		var shared []string
		for _, c := range mainCols {
			if srcSet[c] {
				shared = append(shared, quoteSQLiteIdent(c))
			}
		}
		if len(shared) == 0 {
			continue
		}
		qt := quoteSQLiteIdent(table)
		if _, err := conn.ExecContext(ctx, `DELETE FROM main.`+qt); err != nil {
			return fmt.Errorf("clear table %s: %w", table, err)
		}
		colList := strings.Join(shared, ", ")
		if _, err := conn.ExecContext(ctx, fmt.Sprintf(`INSERT INTO main.%s (%s) SELECT %s FROM restore_src.%s`, qt, colList, colList, qt)); err != nil {
			return fmt.Errorf("restore table %s: %w", table, err)
		}
	}
	return nil
}

// Explicit restores must preserve the user's selection on failure. Startup
// reconciliation may instead clear an unusable selection to keep the UI up.
func (a *App) restoreConfigArchive(ctx context.Context, src, destRel string) error {
	dest, err := a.safePath(destRel)
	if err != nil {
		return err
	}
	staged, err := stageConfigArchiveDetailed(src, dest, destRel == "configs")
	if err != nil {
		return err
	}
	stage := staged.stageDir
	keepBackup := false
	defer func() {
		if staged.cleanupExtra != nil {
			staged.cleanupExtra()
		}
		if !keepBackup {
			_ = os.RemoveAll(stage)
		}
	}()

	var selected string
	if staged.dbTempPath != "" {
		selected, err = validateBackupSQLiteFile(ctx, staged.dbTempPath)
		if err != nil {
			return err
		}
	} else {
		err = a.DB.QueryRowContext(ctx, "SELECT value FROM settings WHERE key=?", mihomoAppliedUserConfigKey).Scan(&selected)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}

	dir := stage
	if destRel == "configs" {
		dir = filepath.Join(stage, "mihomo")
	}

	var rel string
	updatedMihomoActive := false
	if strings.TrimSpace(selected) != "" {
		rel, err = a.mihomoUserConfigRel("", selected)
		if err != nil {
			return err
		}
		content, err := os.ReadFile(filepath.Join(dir, "user_configs", filepath.Base(rel)))
		if err != nil {
			return fmt.Errorf("read selected config: %w", err)
		}
		if validation := a.validateMihomoCandidateInDir(ctx, string(content), dir); !validation.Valid {
			return fmt.Errorf("invalid selected config: %s", validation.Error)
		}
		active := filepath.Join(dir, "config.yaml")
		if err := os.WriteFile(active, []byte(a.injectMihomoControllerSecret(string(content))), 0o600); err != nil {
			return err
		}
		updatedMihomoActive = true
	} else if staged.containsMihomoConfig && (destRel == "configs" || destRel == "configs/mihomo") {
		active := filepath.Join(dir, "config.yaml")
		if content, readErr := os.ReadFile(active); readErr == nil {
			if validation := a.validateMihomoCandidateInDir(ctx, string(content), dir); !validation.Valid {
				return fmt.Errorf("invalid mihomo config: %s", validation.Error)
			}
			if err := os.WriteFile(active, []byte(a.injectMihomoControllerSecret(string(content))), 0o600); err != nil {
				return err
			}
			updatedMihomoActive = true
		}
	}

	if staged.dbTempPath != "" {
		conn, err := a.DB.Conn(ctx)
		if err != nil {
			return err
		}
		defer conn.Close()
		if _, err := conn.ExecContext(ctx, `ATTACH DATABASE ? AS restore_src`, staged.dbTempPath); err != nil {
			return fmt.Errorf("attach backup database: %w", err)
		}
		defer func() {
			_, _ = conn.ExecContext(context.Background(), `DETACH DATABASE restore_src`)
		}()
		if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
			return fmt.Errorf("begin restore transaction: %w", err)
		}
		committed := false
		defer func() {
			if !committed {
				_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
			}
		}()
		if err := copyRestoredDatabaseInTx(ctx, conn); err != nil {
			return err
		}
		if err := publishConfigArchive(stage, dest); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
			if undoErr := publishConfigArchive(dest, stage); undoErr != nil {
				keepBackup = true
				return fmt.Errorf("commit db restore: %w; recover directory at %s: %w", err, stage, undoErr)
			}
			return err
		}
		committed = true
		_, _ = conn.ExecContext(context.Background(), `DETACH DATABASE restore_src`)
		_ = conn.Close()
		// Re-inject controller secret using the restored DB secret if mihomo/config.yaml exists.
		activePath := filepath.Join(dest, "mihomo", "config.yaml")
		if b, readErr := os.ReadFile(activePath); readErr == nil {
			_ = atomicWriteFile(activePath, []byte(a.injectMihomoControllerSecret(string(b))), 0o600)
		}
		a.ensureChinaUDPBypassCache()
		a.ensureGameUDPBypassCache()
		a.clearMihomoConfigIssues()
		return nil
	}

	if !updatedMihomoActive {
		return publishConfigArchive(stage, dest)
	}

	previous, readErr := a.readTextFile(mihomoActiveConfigRelPath)
	if readErr != nil && !os.IsNotExist(readErr) {
		return readErr
	}
	tx, err := a.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if readErr == nil {
		if _, err := insertConfigHistory(tx, "mihomo", mihomoActiveConfigRelPath, previous, "auto backup before config restore", "system"); err != nil {
			return err
		}
	}
	if strings.TrimSpace(rel) != "" {
		_, err = tx.Exec(`insert or replace into settings(key,value,updated_at) values(?,?,?),(?,?,?)`,
			mihomoConfigModeKey, "custom", time.Now(), mihomoAppliedUserConfigKey, rel, time.Now())
		if err != nil {
			return err
		}
	}
	if err := publishConfigArchive(stage, dest); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		if undoErr := publishConfigArchive(dest, stage); undoErr != nil {
			keepBackup = true
			return fmt.Errorf("commit restore: %w; recover directory at %s: %w", err, stage, undoErr)
		}
		return err
	}
	a.clearMihomoConfigIssues()
	return nil
}
