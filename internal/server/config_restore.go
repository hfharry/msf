package server

import (
	"archive/zip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Merge into a sibling directory so partial backups retain unrelated files.
// Only a fully extracted tree can replace the live directory.
func stageConfigArchive(src, dest string) (string, error) {
	archive, err := zip.OpenReader(src)
	if err != nil {
		return "", err
	}
	defer archive.Close()
	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		return "", err
	}
	stage, err := os.MkdirTemp(filepath.Dir(dest), ".msf-restore-*")
	if err != nil {
		return "", err
	}
	ready := false
	defer func() {
		if !ready {
			_ = os.RemoveAll(stage)
		}
	}()
	mode := os.FileMode(0755)
	info, err := os.Lstat(dest)
	if err == nil {
		if !info.IsDir() {
			return "", fmt.Errorf("invalid restore destination %s", dest)
		}
		mode = info.Mode().Perm()
		if err := copyDir(dest, stage); err != nil {
			return "", err
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}
	for _, f := range archive.File {
		if err := extractConfigEntry(stage, f); err != nil {
			return "", fmt.Errorf("restore %q: %w", f.Name, err)
		}
	}
	if err := os.Chmod(stage, mode); err != nil {
		return "", err
	}
	ready = true
	return stage, nil
}

func extractConfigEntry(stage string, file *zip.File) error {
	name := filepath.FromSlash(file.Name)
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
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	in, err := file.Open()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, file.Mode().Perm())
	if err != nil {
		_ = in.Close()
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Close(), in.Close())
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

// Explicit restores must preserve the user's selection on failure. Startup
// reconciliation may instead clear an unusable selection to keep the UI up.
func (a *App) restoreConfigArchive(ctx context.Context, src, destRel string) error {
	dest, err := a.safePath(destRel)
	if err != nil {
		return err
	}
	var selected string
	err = a.DB.QueryRowContext(ctx, "SELECT value FROM settings WHERE key=?", mihomoAppliedUserConfigKey).Scan(&selected)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if strings.TrimSpace(selected) == "" {
		return restoreZipToDir(src, dest)
	}
	rel, err := a.mihomoUserConfigRel("", selected)
	if err != nil {
		return err
	}
	stage, err := stageConfigArchive(src, dest)
	if err != nil {
		return err
	}
	keepBackup := false
	defer func() {
		if !keepBackup {
			_ = os.RemoveAll(stage)
		}
	}()
	dir := stage
	if destRel == "configs" {
		dir = filepath.Join(stage, "mihomo")
	}
	content, err := os.ReadFile(filepath.Join(dir, "user_configs", filepath.Base(rel)))
	if err != nil {
		return fmt.Errorf("read selected config: %w", err)
	}
	if validation := a.validateMihomoCandidateInDir(ctx, string(content), dir); !validation.Valid {
		return fmt.Errorf("invalid selected config: %s", validation.Error)
	}
	active := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(active, []byte(a.injectMihomoControllerSecret(string(content))), 0600); err != nil {
		return err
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
	_, err = tx.Exec(`insert or replace into settings(key,value,updated_at) values(?,?,?),(?,?,?)`,
		mihomoConfigModeKey, "custom", time.Now(), mihomoAppliedUserConfigKey, rel, time.Now())
	if err != nil {
		return err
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
