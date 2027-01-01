package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const linuxSysctlBackupFileName = "linux-sysctl-backup.json"

var linuxSysctlProcRoot = "/proc/sys"

type linuxSysctlBackup struct {
	Version    int               `json:"version"`
	Values     map[string]string `json:"values"`
	CapturedAt string            `json:"captured_at"`
}

func linuxSysctlBackupPath(dataDir string) string {
	return filepath.Join(dataDir, "data", linuxSysctlBackupFileName)
}

func readLinuxSysctl(rel string) (string, error) {
	b, err := os.ReadFile(filepath.Join(linuxSysctlProcRoot, filepath.FromSlash(rel)))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func writeLinuxSysctl(rel, val string) error {
	path := filepath.Join(linuxSysctlProcRoot, filepath.FromSlash(rel))
	return os.WriteFile(path, []byte(strings.TrimSpace(val)+"\n"), 0o644)
}

func shouldManageLinuxSysctls() bool {
	if linuxSysctlProcRoot != "/proc/sys" {
		return true
	}
	return platformNetworkGOOS == "linux" && platformNetworkEUID() == 0 && !IsDockerRuntime()
}

// applyLinuxGatewaySysctls snapshots original kernel forwarding / rp_filter /
// accept_ra values once to data/linux-sysctl-backup.json and applies the
// minimum settings required for Linux LAN gateway forwarding (both TUN and
// bypassed NFT traffic such as @china_udp_ipv4 / @game_udp_bypass / NTP).
func (a *App) applyLinuxGatewaySysctls(cfg SetupConfig) error {
	if a == nil || a.DataDir == "" || !shouldManageLinuxSysctls() {
		return nil
	}
	cfg.defaults()
	iface := strings.TrimSpace(cfg.SelectedInterface)

	type sysctlUpdate struct {
		key string
		val string
	}
	var desired []sysctlUpdate
	if _, err := readLinuxSysctl("net/ipv4/ip_forward"); err == nil {
		desired = append(desired, sysctlUpdate{key: "net/ipv4/ip_forward", val: "1"})
	}

	if cfg.EnableIPv6 {
		// Ensure accept_ra=2 BEFORE enabling ipv6 forwarding so SLAAC hosts
		// keep receiving default IPv6 router advertisements.
		if iface != "" {
			key := fmt.Sprintf("net/ipv6/conf/%s/accept_ra", iface)
			if _, err := readLinuxSysctl(key); err == nil {
				desired = append(desired, sysctlUpdate{key: key, val: "2"})
			}
		}
		if _, err := readLinuxSysctl("net/ipv6/conf/all/accept_ra"); err == nil {
			desired = append(desired, sysctlUpdate{key: "net/ipv6/conf/all/accept_ra", val: "2"})
		}
		if _, err := readLinuxSysctl("net/ipv6/conf/all/forwarding"); err == nil {
			desired = append(desired, sysctlUpdate{key: "net/ipv6/conf/all/forwarding", val: "1"})
		}
	}

	// Linux evaluates effective rp_filter as max(all.rp_filter, iface.rp_filter).
	// Strict rp_filter=1 drops asymmetric side-router / TUN packets, and when
	// src_valid_mark=1 (e.g. WireGuard) drops TProxy fwmark 1 -> table 100 lo
	// packets as Martians unless rp_filter=0.
	rpTarget := "2"
	if v, err := readLinuxSysctl("net/ipv4/conf/all/src_valid_mark"); err == nil && v == "1" {
		rpTarget = "0"
	}
	rpKeys := []string{"net/ipv4/conf/all/rp_filter"}
	if iface != "" {
		rpKeys = append(rpKeys, fmt.Sprintf("net/ipv4/conf/%s/rp_filter", iface))
	}
	for _, key := range rpKeys {
		cur, err := readLinuxSysctl(key)
		if err != nil {
			continue
		}
		if cur == "1" || (rpTarget == "0" && cur != "0") {
			desired = append(desired, sysctlUpdate{key: key, val: rpTarget})
		}
	}

	if len(desired) == 0 {
		return nil
	}

	backupPath := linuxSysctlBackupPath(a.DataDir)
	backup := linuxSysctlBackup{
		Version:    1,
		Values:     map[string]string{},
		CapturedAt: nowString(),
	}
	if raw, err := os.ReadFile(backupPath); err == nil {
		var existing linuxSysctlBackup
		if json.Unmarshal(raw, &existing) == nil && existing.Values != nil {
			backup = existing
		}
	}

	backupDirty := false
	var toApply []sysctlUpdate
	for _, item := range desired {
		cur, err := readLinuxSysctl(item.key)
		if err != nil {
			continue
		}
		if cur == item.val {
			continue
		}
		if _, recorded := backup.Values[item.key]; !recorded {
			backup.Values[item.key] = cur
			backupDirty = true
		}
		toApply = append(toApply, item)
	}
	if backupDirty {
		backup.CapturedAt = time.Now().UTC().Format(time.RFC3339)
		body, err := json.MarshalIndent(backup, "", "  ")
		if err != nil {
			return err
		}
		if err := atomicWriteFile(backupPath, append(body, '\n'), 0o600); err != nil {
			return fmt.Errorf("persist linux sysctl backup: %w", err)
		}
	}
	var errs []error
	for _, item := range toApply {
		if err := writeLinuxSysctl(item.key, item.val); err != nil {
			errs = append(errs, fmt.Errorf("set sysctl %s=%s: %w", item.key, item.val, err))
		}
	}
	return errors.Join(errs...)
}

func restoreLinuxGatewaySysctls(dataDir string) error {
	if strings.TrimSpace(dataDir) == "" || !shouldManageLinuxSysctls() {
		return nil
	}
	backupPath := linuxSysctlBackupPath(dataDir)
	raw, err := os.ReadFile(backupPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var backup linuxSysctlBackup
	if err := json.Unmarshal(raw, &backup); err != nil {
		return fmt.Errorf("decode linux sysctl backup: %w", err)
	}
	keys := make([]string, 0, len(backup.Values))
	for k := range backup.Values {
		keys = append(keys, k)
	}
	// Restore ipv6 forwarding before accept_ra so RA acceptance isn't dropped
	// while forwarding is still active.
	sort.Slice(keys, func(i, j int) bool {
		if keys[i] == "net/ipv6/conf/all/forwarding" {
			return true
		}
		if keys[j] == "net/ipv6/conf/all/forwarding" {
			return false
		}
		return keys[i] < keys[j]
	})
	var errs []error
	for _, key := range keys {
		if err := writeLinuxSysctl(key, backup.Values[key]); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("restore sysctl %s=%s: %w", key, backup.Values[key], err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	_ = os.Remove(backupPath)
	return nil
}

func inspectLinuxGatewaySysctls(cfg SetupConfig) map[string]any {
	cfg.defaults()
	iface := strings.TrimSpace(cfg.SelectedInterface)
	readOrEmpty := func(rel string) string {
		v, err := readLinuxSysctl(rel)
		if err != nil {
			return ""
		}
		return v
	}
	values := map[string]string{
		"net.ipv4.ip_forward":              readOrEmpty("net/ipv4/ip_forward"),
		"net.ipv4.conf.all.rp_filter":      readOrEmpty("net/ipv4/conf/all/rp_filter"),
		"net.ipv4.conf.all.src_valid_mark": readOrEmpty("net/ipv4/conf/all/src_valid_mark"),
		"net.ipv6.conf.all.forwarding":     readOrEmpty("net/ipv6/conf/all/forwarding"),
		"net.ipv6.conf.all.accept_ra":      readOrEmpty("net/ipv6/conf/all/accept_ra"),
	}
	if iface != "" {
		values["net.ipv4.conf."+iface+".rp_filter"] = readOrEmpty(fmt.Sprintf("net/ipv4/conf/%s/rp_filter", iface))
		values["net.ipv6.conf."+iface+".accept_ra"] = readOrEmpty(fmt.Sprintf("net/ipv6/conf/%s/accept_ra", iface))
	}
	var warnings []string
	if values["net.ipv4.ip_forward"] == "0" {
		warnings = append(warnings, "net.ipv4.ip_forward=0 会导致 TUN 与 NFT 国内/游戏 UDP 旁路转发流量被内核丢弃")
	}
	if cfg.EnableIPv6 && values["net.ipv6.conf.all.forwarding"] == "0" {
		warnings = append(warnings, "net.ipv6.conf.all.forwarding=0 会导致 IPv6 转发与直连旁路流量被内核丢弃")
	}
	if values["net.ipv4.conf.all.rp_filter"] == "1" || (iface != "" && values["net.ipv4.conf."+iface+".rp_filter"] == "1") {
		if values["net.ipv4.conf.all.src_valid_mark"] == "1" {
			warnings = append(warnings, "rp_filter=1 与 src_valid_mark=1 同时开启会丢弃 TProxy table 100 UDP 报文，需将 rp_filter 调整为 0")
		} else {
			warnings = append(warnings, "严格反向路径校验 rp_filter=1 可能导致旁路由非对称/TUN 转发丢包，建议设为 2 或 0")
		}
	}
	return map[string]any{
		"values":   values,
		"warnings": warnings,
	}
}
