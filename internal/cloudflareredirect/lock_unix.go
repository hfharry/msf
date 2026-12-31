//go:build !windows

package cloudflareredirect

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func daemonLockPath(dataDir string) string {
	return filepath.Join(dataDir, "data", "cloudflare-redirect", "daemon.lock")
}

func acquireDaemonLock(dataDir string) (func(), error) {
	lockPath := daemonLockPath(dataDir)
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("cloudflare-redirect daemon is already running (lock %s busy): %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
