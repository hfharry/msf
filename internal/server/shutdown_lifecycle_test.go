package server

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAppSignalShutdownClosesSSEStreamsAndStopsMaintenanceLoops(t *testing.T) {
	app := newTestApp(t)
	app.StartMaintenanceTasks()
	token := tokenForRole(t, app, "admin")

	srv := httptest.NewServer(app.Router())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/v1/events/monitor?token=" + token)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	reader := bufio.NewReader(resp.Body)
	firstLine, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(firstLine, "event:") {
		t.Fatalf("expected initial SSE event line, got %q err=%v", firstLine, err)
	}

	eofDone := make(chan error, 1)
	go func() {
		_, readErr := io.Copy(io.Discard, reader)
		eofDone <- readErr
	}()

	start := time.Now()
	app.SignalShutdown()
	select {
	case err := <-eofDone:
		if err != nil {
			t.Fatalf("SSE read after SignalShutdown returned err=%v", err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("SSE stream did not terminate promptly after SignalShutdown")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("SSE stream took too long to terminate: %s", elapsed)
	}

	closeDone := make(chan struct{})
	go func() {
		app.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("App.Close hung waiting for maintenance loops")
	}
}

func TestShutdownRuntimeRespectsDockerCleanupOptOutAndClearsAtMostOnce(t *testing.T) {
	app := newTestApp(t)
	app.setSetting(nftDesiredKey, "true")

	var clears int
	oldClear := linuxClearNFTForShutdown
	oldEUID := platformNetworkEUID
	oldGOOS := platformNetworkGOOS
	linuxClearNFTForShutdown = func(ctx context.Context, a *App) error {
		clears++
		return nil
	}
	platformNetworkEUID = func() int { return 0 }
	platformNetworkGOOS = "linux"
	t.Cleanup(func() {
		linuxClearNFTForShutdown = oldClear
		platformNetworkEUID = oldEUID
		platformNetworkGOOS = oldGOOS
	})

	// Docker opt-out must skip clearNFT completely.
	t.Setenv("MSF_RUNTIME", "docker")
	t.Setenv("MSF_DOCKER_CLEANUP_NETWORK_ON_EXIT", "false")
	if err := app.ShutdownRuntime(context.Background()); err != nil {
		t.Fatalf("ShutdownRuntime under docker opt-out failed: %v", err)
	}
	if clears != 0 {
		t.Fatalf("expected 0 clearNFT calls when docker cleanup opt-out is false, got %d", clears)
	}

	// Standard Linux systemd shutdown must clear NFT exactly once (no redundant second call).
	t.Setenv("MSF_RUNTIME", "")
	if err := app.ShutdownRuntime(context.Background()); err != nil {
		t.Fatalf("ShutdownRuntime on linux failed: %v", err)
	}
	if clears != 1 {
		t.Fatalf("expected exactly 1 clearNFT call on Linux shutdown, got %d", clears)
	}
}

func TestCleanupManagedLinuxNetworkDeletesOnlyExactPolicyRulePriorities(t *testing.T) {
	var calls []string
	runner := func(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
		cmd := name + " " + strings.Join(args, " ")
		calls = append(calls, cmd)
		switch cmd {
		case "ip -N rule show":
			return []byte("0:\tfrom all lookup local\n32764:\tfrom 192.168.50.0/24 fwmark 0x1/0xff lookup 100\n32765:\tfrom all fwmark 0x1 lookup 100\n32766:\tfrom all lookup main\n"), nil
		case "ip -6 -N rule show":
			return []byte("0:\tfrom all lookup local\n32763:\tfrom all fwmark 0x1 lookup 100\n32764:\tfrom fd00::/8 fwmark 0x1 lookup 100\n"), nil
		default:
			return nil, nil
		}
	}
	if err := cleanupManagedLinuxNetworkWithRunner(context.Background(), runner); err != nil {
		t.Fatalf("cleanup failed: %v", err)
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "nft delete table inet msf") {
		t.Fatalf("expected nft delete table inet msf, got:\n%s", joined)
	}
	if !strings.Contains(joined, "ip rule del pref 32765") {
		t.Fatalf("expected exact IPv4 pref 32765 deletion, got:\n%s", joined)
	}
	if !strings.Contains(joined, "ip -6 rule del pref 32763") {
		t.Fatalf("expected exact IPv6 pref 32763 deletion, got:\n%s", joined)
	}
	if strings.Contains(joined, "32764") || strings.Contains(joined, "del fwmark 1") {
		t.Fatalf("must not delete third-party rule 32764 or use wildcard del fwmark 1, got:\n%s", joined)
	}
}
