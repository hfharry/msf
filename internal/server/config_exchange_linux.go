package server

import "golang.org/x/sys/unix"

func exchangeConfigDirs(stage, dest string) error {
	return unix.Renameat2(unix.AT_FDCWD, stage, unix.AT_FDCWD, dest, unix.RENAME_EXCHANGE)
}
