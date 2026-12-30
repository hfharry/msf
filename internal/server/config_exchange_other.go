//go:build !linux && !darwin

package server

import "errors"

func exchangeConfigDirs(stage, dest string) error {
	return errors.New("atomic configuration directory exchange requires Linux or macOS")
}
