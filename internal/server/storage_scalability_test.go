package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLogRotationCoversMosDNSCoreLogAndCapsBackupTailSize(t *testing.T) {
	app := newTestApp(t)

	managed := app.managedLogPaths()
	joinedManaged := strings.Join(managed, "\n")
	for _, wantSuffix := range []string{
		filepath.Join("logs", "mosdns.log"),
		filepath.Join("configs", "logs", "mosdns.log"),
		filepath.Join("logs", "cloudflare-redirect.log"),
	} {
		if !strings.Contains(joinedManaged, wantSuffix) {
			t.Fatalf("managedLogPaths missing %q:\n%s", wantSuffix, joinedManaged)
		}
	}

	mosPaths := strings.Join(app.logPaths("mosdns"), "\n")
	if !strings.Contains(mosPaths, filepath.Join("logs", "mosdns.log")) {
		t.Fatalf("logPaths(\"mosdns\") missing logs/mosdns.log:\n%s", mosPaths)
	}

	if logRotateInterval > 5*time.Minute {
		t.Fatalf("expected logRotateInterval <= 5m, got %s", logRotateInterval)
	}

	// Verify .1 backup retains at most `threshold` tail bytes even if log spiked far past threshold.
	logFile := filepath.Join(t.TempDir(), "mosdns.log")
	head := bytes.Repeat([]byte("A"), 2048)
	tail := bytes.Repeat([]byte("Z"), 1024)
	if err := os.WriteFile(logFile, append(head, tail...), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := rotateLogIfLarge(logFile, 1024, 2); err != nil {
		t.Fatalf("rotateLogIfLarge failed: %v", err)
	}
	backupRaw, err := os.ReadFile(logBackupPath(logFile, 1))
	if err != nil {
		t.Fatal(err)
	}
	if len(backupRaw) != 1024 {
		t.Fatalf("expected backup capped at threshold (1024 bytes), got %d", len(backupRaw))
	}
	if !bytes.Equal(backupRaw, tail) {
		t.Fatalf("expected backup to preserve the tail bytes")
	}
	curInfo, err := os.Stat(logFile)
	if err != nil || curInfo.Size() != 0 {
		t.Fatalf("expected source log truncated to 0, size=%d err=%v", curInfo.Size(), err)
	}

	// Verify fallback truncation even when .1 backup creation fails (e.g. unwritable backup dir/path).
	failLog := filepath.Join(t.TempDir(), "enospc.log")
	if err := os.WriteFile(failLog, bytes.Repeat([]byte("X"), 2048), 0o644); err != nil {
		t.Fatal(err)
	}
	// Create a directory where the .rotating temp file would go so backup copy fails.
	if err := os.MkdirAll(logBackupPath(failLog, 1)+".rotating", 0o755); err != nil {
		t.Fatal(err)
	}
	_ = rotateLogIfLarge(failLog, 1024, 1)
	failInfo, err := os.Stat(failLog)
	if err != nil || failInfo.Size() != 0 {
		t.Fatalf("expected source log truncated to 0 even when backup fails, size=%d err=%v", failInfo.Size(), err)
	}
}

func TestSlowDownloadProgressThrottlesIntermediateCallbacks(t *testing.T) {
	app := newTestApp(t)
	payload := bytes.Repeat([]byte("0123456789abcdef"), 64*1024) // 1 MiB
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1048576")
		for off := 0; off < len(payload); off += 4096 {
			_, _ = w.Write(payload[off : off+4096])
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
	}))
	defer srv.Close()

	var events []DownloadEvent
	dest := filepath.Join(t.TempDir(), "blob.bin")
	if err := app.downloadResolvedURLContext(t.Context(), srv.URL+"/blob.bin", dest, func(ev DownloadEvent) {
		events = append(events, ev)
	}); err != nil {
		t.Fatalf("download failed: %v", err)
	}
	// Without throttling, 256 flushed chunks would emit 256+ events; with 250ms throttle, only a few events fire.
	if len(events) > 20 {
		t.Fatalf("expected throttled progress callbacks (<=20), got %d", len(events))
	}
	if len(events) == 0 {
		t.Fatal("expected at least initial connected event")
	}
}
