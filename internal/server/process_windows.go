//go:build windows

package server

import (
	"os"
	"syscall"
)

func signalManagedProcess(pid int, sig syscall.Signal) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Signal(sig)
}
