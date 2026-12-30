package server

import "golang.org/x/sys/unix"

func exchangeConfigDirs(stage, dest string) error {
	return unix.RenamexNp(stage, dest, unix.RENAME_SWAP)
}
