package server

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	maxExtractedEntryBytes   int64 = 256 << 20
	maxExtractedArchiveBytes int64 = 512 << 20
)

// atomicWriteFile writes data to a temporary sibling file with the target
// permissions, fsyncs it, and atomically renames it into place.
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".msf-atomic-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// copyWithLimit copies up to maxBytes from src into dst and returns an
// explicit error if src yields more than maxBytes.
func copyWithLimit(dst io.Writer, src io.Reader, maxBytes int64) (int64, error) {
	if maxBytes < 0 {
		return 0, fmt.Errorf("invalid max copy limit %d", maxBytes)
	}
	n, err := io.Copy(dst, io.LimitReader(src, maxBytes+1))
	if err != nil {
		return n, err
	}
	if n > maxBytes {
		return n, fmt.Errorf("stream exceeds maximum allowed size of %d bytes", maxBytes)
	}
	return n, nil
}
