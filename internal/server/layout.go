package server

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	sqliteBusyTimeoutMS    = 10000
	sqliteJournalSizeLimit = 64 * 1024 * 1024
)

func databasePath(dataDir string) string {
	return filepath.Join(dataDir, "database", "msf.db")
}

// openSQLiteDB opens a single-connection SQLite handle with a shared busy
// timeout and WAL/synchronous/journal_size_limit PRAGMAs baked into the DSN
// so every connection inherits consistent durability and lock-wait behavior.
func openSQLiteDB(dbPath string) (*sql.DB, error) {
	dsn := dbPath
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file::memory:") {
		sep := "?"
		if strings.Contains(dbPath, "?") {
			sep = "&"
		}
		dsn = fmt.Sprintf(
			"%s%s_pragma=busy_timeout(%d)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=journal_size_limit(%d)",
			dbPath, sep, sqliteBusyTimeoutMS, sqliteJournalSizeLimit,
		)
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	if _, err := db.Exec(fmt.Sprintf("pragma busy_timeout = %d", sqliteBusyTimeoutMS)); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("configure sqlite busy_timeout: %w", err)
	}
	return db, nil
}

func (a *App) ensureRuntimeLayout() error {
	for rel, content := range map[string]string{
		"configs/supervisor/supervisord.conf":    a.renderSupervisorConf(),
		"configs/supervisor/services/mihomo.ini": a.renderSupervisorService("mihomo"),
		"configs/supervisor/services/mosdns.ini": a.renderSupervisorService("mosdns"),
	} {
		path := filepath.Join(a.DataDir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			return err
		}
	}
	files := map[string]string{
		"logs/supervisor/supervisord.log":      "",
		"logs/msf.log":                         "",
		"configs/logs/mosdns.log":              "",
		"configs/mosdns/cache/.keep":           "",
		"configs/mosdns/unpack/.keep":          "",
		"configs/network/history/.keep":        "",
		"data/binaries/supervisord/.keep":      "",
		"configs/mihomo/proxy_providers/.keep": "",
		"configs/mihomo/user_configs/.keep":    "",
		"configs/mihomo/ui/.keep":              "",
		"configs/singbox/rules/.keep":          "",
		"configs/singbox/user_configs/.keep":   "",
		"data/binaries/singbox/.keep":          "",
		"configs/mosdns/adguard/.keep":         "",
		"configs/mosdns/gen/.keep":             "",
		"configs/mosdns/genblank/.keep":        "",
		"configs/mosdns/srs/.keep":             "",
		"configs/mosdns/webinfo/.keep":         "",
		"configs/mosdns/sub_config/.keep":      "",
		"configs/mosdns/rule/.keep":            "",
	}
	for rel, content := range files {
		path := filepath.Join(a.DataDir, rel)
		if _, err := os.Stat(path); err == nil {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			return err
		}
	}
	configPath := filepath.Join(a.DataDir, "configs/mihomo/config.yaml")
	backupPath := filepath.Join(a.DataDir, "configs/mihomo/config.yaml.backup")
	if _, err := os.Stat(backupPath); os.IsNotExist(err) {
		if b, readErr := os.ReadFile(configPath); readErr == nil {
			if err := os.WriteFile(backupPath, b, 0644); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a *App) renderSupervisorConf() string {
	return fmt.Sprintf(`[unix_http_server]
file=%s

[supervisord]
logfile=%s
pidfile=%s
nodaemon=false

[rpcinterface:supervisor]
supervisor.rpcinterface_factory = supervisor.rpcinterface:make_main_rpcinterface

[supervisorctl]
serverurl=unix://%s

[include]
files = %s
`, filepath.Join(a.DataDir, "configs/supervisor/supervisor.sock"),
		filepath.Join(a.DataDir, "logs/supervisor/supervisord.log"),
		filepath.Join(a.DataDir, "data/supervisord.pid"),
		filepath.Join(a.DataDir, "configs/supervisor/supervisor.sock"),
		filepath.Join(a.DataDir, "configs/supervisor/services/*.ini"))
}

func (a *App) renderSupervisorService(name string) string {
	switch name {
	case "mihomo":
		return fmt.Sprintf(`[program:mihomo]
command=%s -d %s -f %s
directory=%s
autostart=false
autorestart=true
stdout_logfile=%s
stderr_logfile=%s
`, filepath.Join(a.DataDir, "data/binaries/mihomo/mihomo"),
			filepath.Join(a.DataDir, "configs/mihomo"),
			filepath.Join(a.DataDir, "configs/mihomo/config.yaml"),
			filepath.Join(a.DataDir, "configs/mihomo"),
			filepath.Join(a.DataDir, "logs/mihomo.out.log"),
			filepath.Join(a.DataDir, "logs/mihomo.err.log"))
	default:
		return fmt.Sprintf(`[program:mosdns]
command=%s start --dir %s
directory=%s
autostart=false
autorestart=true
stdout_logfile=%s
stderr_logfile=%s
`, filepath.Join(a.DataDir, "data/binaries/mosdns/mosdns"),
			filepath.Join(a.DataDir, "configs/mosdns"),
			filepath.Join(a.DataDir, "configs/mosdns"),
			filepath.Join(a.DataDir, "logs/mosdns.out.log"),
			filepath.Join(a.DataDir, "logs/mosdns.err.log"))
	}
}
