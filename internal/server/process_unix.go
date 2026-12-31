//go:build !windows

package server

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// signalManagedProcess signals a managed child's process group when the child
// leads its own group, falling back to the direct PID while refusing unsafe targets.
func signalManagedProcess(pid int, sig syscall.Signal) error {
	selfPID := os.Getpid()
	selfPGID := syscall.Getpgrp()
	if pid <= 1 || pid == selfPID || pid == selfPGID {
		return fmt.Errorf("refusing to signal unsafe pid %d", pid)
	}
	pgid, pgidErr := syscall.Getpgid(pid)
	var groupErr error
	if pgidErr == nil && pgid == pid && pgid != selfPGID {
		groupErr = syscall.Kill(-pid, sig)
		if groupErr == nil {
			// Also check/signal the leader PID only when the group call fails.
			return nil
		}
	}
	directErr := syscall.Kill(pid, sig)
	if directErr == nil {
		return nil
	}
	if errors.Is(directErr, syscall.ESRCH) && (groupErr == nil || errors.Is(groupErr, syscall.ESRCH)) {
		return directErr
	}
	if groupErr != nil && !errors.Is(groupErr, syscall.ESRCH) {
		return errors.Join(groupErr, directErr)
	}
	return directErr
}
