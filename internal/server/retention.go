package server

import (
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Retention limits for unbounded-growth tables and update artifacts.  Every
// config history row carries a full config snapshot (~tens of KB), so
// unpruned histories grow without bound; audit logs are smaller but also
// never expired on their own.  Starred (is_stable) histories are always kept.
const (
	retentionHistoryKeep        = 500
	retentionHistoryDeletedDays = 30
	retentionAuditKeep          = 20000
	retentionAuditDays          = 90
	retentionUpdatesKeep        = 2
	retentionBackupsKeep        = 20
	retentionAssistantDays      = 30
	retentionRefreshTokenDays   = 7
	retentionInterval           = 24 * time.Hour
)

// applyRetentionPolicies prunes history/audit tables and stale update
// artifacts.  Failures are logged, never fatal: retention must not block
// startup.
func (a *App) applyRetentionPolicies() {
	a.pruneConfigHistories()
	a.pruneAuditLogs()
	a.pruneRefreshTokens()
	a.pruneAssistantArtifacts()
	a.pruneUpdateArtifacts()
	a.pruneBackupArchives()
	a.checkpointWALPassive()
}

func (a *App) pruneAssistantArtifacts() {
	cutoff := time.Now().AddDate(0, 0, -retentionAssistantDays)
	if _, err := a.DB.Exec(`delete from assistant_tool_runs where status in ('completed','failed','error','stopped','rejected','expired','cancelled') and created_at < ?`, cutoff); err != nil {
		log.Printf("prune assistant_tool_runs: %v", err)
	}
	if _, err := a.DB.Exec(`delete from assistant_pending_actions where status in ('completed','failed','error','stopped','rejected','expired','cancelled','approved') and coalesce(decided_at, expires_at, created_at) < ?`, cutoff); err != nil {
		log.Printf("prune assistant_pending_actions: %v", err)
	}
	if _, err := a.DB.Exec(`delete from assistant_runtime_checkpoints where status != 'active' and coalesce(updated_at, expires_at, created_at) < ?`, cutoff); err != nil {
		log.Printf("prune assistant_runtime_checkpoints: %v", err)
	}
	if _, err := a.DB.Exec(`delete from assistant_sessions where status in ('idle','completed','failed','error','stopped') and updated_at < ?`, cutoff); err != nil {
		log.Printf("prune assistant_sessions: %v", err)
	}
}

func (a *App) pruneBackupArchives() {
	backupDir := filepath.Join(a.DataDir, "backups")
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		return
	}
	type backupItem struct {
		name    string
		modTime time.Time
	}
	var items []backupItem
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".zip") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		items = append(items, backupItem{name: entry.Name(), modTime: info.ModTime()})
	}
	if len(items) <= retentionBackupsKeep {
		return
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].modTime.Equal(items[j].modTime) {
			return items[i].name < items[j].name
		}
		return items[i].modTime.Before(items[j].modTime)
	})
	for _, item := range items[:len(items)-retentionBackupsKeep] {
		target := filepath.Join(backupDir, item.name)
		if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
			log.Printf("prune backup archive %s: %v", target, err)
		}
	}
}

func (a *App) checkpointWALPassive() {
	if a == nil || a.DB == nil {
		return
	}
	if _, err := a.DB.Exec(`PRAGMA wal_checkpoint(PASSIVE)`); err != nil {
		log.Printf("wal_checkpoint passive: %v", err)
	}
}

func (a *App) pruneRefreshTokens() {
	cutoff := time.Now().AddDate(0, 0, -retentionRefreshTokenDays)
	if _, err := a.DB.Exec(`delete from refresh_tokens where (revoked=true and created_at < ?) or (expires_at is not null and expires_at < ?)`, cutoff, cutoff); err != nil {
		log.Printf("prune refresh_tokens: %v", err)
	}
}

func (a *App) pruneConfigHistories() {
	deletedBefore := time.Now().AddDate(0, 0, -retentionHistoryDeletedDays)
	if _, err := a.DB.Exec(`delete from config_histories where deleted_at is not null and deleted_at < ?`, deletedBefore); err != nil {
		log.Printf("prune deleted config_histories: %v", err)
	}
	if _, err := a.DB.Exec(`delete from config_histories where deleted_at is null and coalesce(is_stable,0)=0 and id not in (
		select id from config_histories where deleted_at is null and coalesce(is_stable,0)=0 order by id desc limit ?
	)`, retentionHistoryKeep); err != nil {
		log.Printf("prune config_histories by count: %v", err)
	}
}

func (a *App) pruneAuditLogs() {
	createdBefore := time.Now().AddDate(0, 0, -retentionAuditDays)
	if _, err := a.DB.Exec(`delete from audit_logs where created_at < ?`, createdBefore); err != nil {
		log.Printf("prune audit_logs by age: %v", err)
	}
	if _, err := a.DB.Exec(`delete from audit_logs where id not in (
		select id from audit_logs order by id desc limit ?
	)`, retentionAuditKeep); err != nil {
		log.Printf("prune audit_logs by count: %v", err)
	}
}

// pruneUpdateArtifacts keeps only the newest install-* staging directories
// and the newest downloaded archives under data/updates.  Each failed or
// superseded install leaves a full extracted copy (~100MB) behind otherwise.
func (a *App) pruneUpdateArtifacts() {
	updatesDir := filepath.Join(a.DataDir, "data", "updates")
	entries, err := os.ReadDir(updatesDir)
	if err != nil {
		return
	}
	pruneNamed := func(names []string, isDir bool) {
		if len(names) <= retentionUpdatesKeep {
			return
		}
		sort.Strings(names) // names are timestamp-prefixed; newest sorts last
		for _, name := range names[:len(names)-retentionUpdatesKeep] {
			target := filepath.Join(updatesDir, name)
			var removeErr error
			if isDir {
				removeErr = os.RemoveAll(target)
			} else {
				removeErr = os.Remove(target)
			}
			if removeErr != nil {
				log.Printf("prune update artifact %s: %v", target, removeErr)
			}
		}
	}
	var installDirs, archives []string
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "install-") && entry.IsDir() {
			installDirs = append(installDirs, name)
			continue
		}
		if entry.IsDir() {
			continue
		}
		switch filepath.Ext(name) {
		case ".gz", ".zip", ".tgz", ".xz", ".bz2":
			archives = append(archives, name)
		}
	}
	pruneNamed(installDirs, true)
	pruneNamed(archives, false)
}

// startRetentionLoop applies retention once at startup and then daily.
func (a *App) startRetentionLoop() {
	bgDone := a.BackgroundContext().Done()
	a.bgWG.Add(1)
	go func() {
		defer a.bgWG.Done()
		a.applyRetentionPolicies()
		ticker := time.NewTicker(retentionInterval)
		defer ticker.Stop()
		for {
			select {
			case <-bgDone:
				return
			case <-ticker.C:
				a.applyRetentionPolicies()
			}
		}
	}()
}
