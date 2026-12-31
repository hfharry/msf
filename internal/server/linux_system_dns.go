package server

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const linuxResolvManagedHeader = "# Managed by MSF"

var linuxResolvConfPath = "/etc/resolv.conf"

type linuxResolvBackup struct {
	WasSymlink bool   `json:"was_symlink"`
	Target     string `json:"target,omitempty"`
	Content    string `json:"content,omitempty"`
	Mode       uint32 `json:"mode,omitempty"`
	CapturedAt string `json:"captured_at"`
}

func linuxResolvBackupPath(dataDir string) string {
	return filepath.Join(dataDir, "data", "linux-resolv-backup.json")
}

func (a *App) applyLinuxSystemDNS(cfg SetupConfig) error {
	if platformNetworkGOOS != "linux" || platformNetworkEUID() != 0 || IsDockerRuntime() {
		return nil
	}
	if !cfg.AutoSetDNS || !cfg.MosDNSEnabled {
		return restoreLinuxSystemDNSAtPath(a.DataDir, linuxResolvConfPath, cfg)
	}
	return applyLinuxSystemDNSToPath(a.DataDir, linuxResolvConfPath, cfg)
}

func (a *App) restoreLinuxSystemDNS(cfg SetupConfig) error {
	if platformNetworkGOOS != "linux" || platformNetworkEUID() != 0 || IsDockerRuntime() {
		return nil
	}
	return restoreLinuxSystemDNSAtPath(a.DataDir, linuxResolvConfPath, cfg)
}

func applyLinuxSystemDNSToPath(dataDir, resolvPath string, cfg SetupConfig) error {
	dnsOn := strings.TrimSpace(cfg.DNSOn)
	if dnsOn == "" {
		dnsOn = "127.0.0.1"
	}
	backupPath := linuxResolvBackupPath(dataDir)
	var preservedLines []string
	if existing, err := os.ReadFile(resolvPath); err == nil {
		scanner := bufio.NewScanner(strings.NewReader(string(existing)))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			lower := strings.ToLower(line)
			if strings.HasPrefix(lower, "search ") || strings.HasPrefix(lower, "domain ") || strings.HasPrefix(lower, "options ") {
				preservedLines = append(preservedLines, line)
			}
		}
		if _, statErr := os.Stat(backupPath); os.IsNotExist(statErr) && !strings.Contains(string(existing), linuxResolvManagedHeader) {
			if err := captureLinuxResolvBackup(backupPath, resolvPath, existing); err != nil {
				return err
			}
		}
	} else if _, statErr := os.Stat(backupPath); os.IsNotExist(statErr) {
		if target, linkErr := os.Readlink(resolvPath); linkErr == nil {
			if err := writeLinuxResolvBackup(backupPath, linuxResolvBackup{
				WasSymlink: true,
				Target:     target,
				CapturedAt: time.Now().UTC().Format(time.RFC3339),
			}); err != nil {
				return err
			}
		}
	}
	var b strings.Builder
	b.WriteString(linuxResolvManagedHeader + "\n")
	for _, line := range preservedLines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "nameserver %s\n", dnsOn)
	return writeFileAtomicInDir(resolvPath, []byte(b.String()), 0o644)
}

func restoreLinuxSystemDNSAtPath(dataDir, resolvPath string, cfg SetupConfig) error {
	backupPath := linuxResolvBackupPath(dataDir)
	raw, err := os.ReadFile(backupPath)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		// No backup on disk: only touch resolvPath if it is explicitly MSF-managed.
		cur, readErr := os.ReadFile(resolvPath)
		if readErr != nil || !strings.Contains(string(cur), linuxResolvManagedHeader) {
			return nil
		}
		dnsOff := strings.TrimSpace(cfg.DNSOff)
		if dnsOff == "" {
			dnsOff = "223.5.5.5"
		}
		return writeFileAtomicInDir(resolvPath, []byte(fmt.Sprintf("nameserver %s\n", dnsOff)), 0o644)
	}
	var backup linuxResolvBackup
	if err := json.Unmarshal(raw, &backup); err != nil {
		return err
	}
	if backup.WasSymlink && backup.Target != "" {
		if err := atomicReplaceSymlink(resolvPath, backup.Target); err != nil {
			return err
		}
	} else {
		mode := os.FileMode(backup.Mode)
		if mode == 0 {
			mode = 0o644
		}
		if err := writeFileAtomicInDir(resolvPath, []byte(backup.Content), mode); err != nil {
			return err
		}
	}
	if err := os.Remove(backupPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func captureLinuxResolvBackup(backupPath, resolvPath string, content []byte) error {
	info, err := os.Lstat(resolvPath)
	if err != nil {
		return err
	}
	backup := linuxResolvBackup{
		CapturedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(resolvPath)
		if err != nil {
			return err
		}
		backup.WasSymlink = true
		backup.Target = target
	} else {
		backup.Content = string(content)
		backup.Mode = uint32(info.Mode().Perm())
	}
	return writeLinuxResolvBackup(backupPath, backup)
}

func writeLinuxResolvBackup(backupPath string, backup linuxResolvBackup) error {
	data, err := json.MarshalIndent(backup, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomicInDir(backupPath, data, 0o600)
}

func writeFileAtomicInDir(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".msf-resolv-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func atomicReplaceSymlink(linkPath, target string) error {
	dir := filepath.Dir(linkPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmpPath := filepath.Join(dir, fmt.Sprintf(".msf-symlink-%d-%d", os.Getpid(), time.Now().UnixNano()))
	_ = os.Remove(tmpPath)
	if err := os.Symlink(target, tmpPath); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, linkPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
