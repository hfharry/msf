package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTelemetryMosDNSIdleNoBurstAndBackoffOn404(t *testing.T) {
	// 1. [TEL-01] Idle 300-row ring with overlapping seen IDs must NOT trigger burst limit=2000.
	t.Run("idle_ring_no_burst", func(t *testing.T) {
		var burstCalls atomic.Int32
		var pollCalls atomic.Int32
		var phase atomic.Int32
		baseTime := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v2/audit/logs" {
				http.NotFound(w, r)
				return
			}
			limit := r.URL.Query().Get("limit")
			if limit == fmt.Sprintf("%d", telemetryMosDNSBurstLimit) {
				burstCalls.Add(1)
			}
			pollCalls.Add(1)
			p := phase.Load()
			rows := make([]map[string]any, 0, telemetryMosDNSPollLimit)
			for i := 0; i < telemetryMosDNSPollLimit; i++ {
				id := fmt.Sprintf("idle-%d", i)
				ts := baseTime.Unix()
				if p == 1 {
					id = fmt.Sprintf("burst-%d", i)
					ts = baseTime.Add(2 * time.Second).Unix()
				}
				rows = append(rows, map[string]any{
					"id":          id,
					"timestamp":   ts,
					"duration_ms": 12.5,
				})
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"data": rows})
		}))
		defer srv.Close()

		app := newTestApp(t)
		app.setSetting("mosdns_api_endpoint", srv.URL)

		// Bootstrap poll
		app.sampleMosDNSTrend(baseTime.Add(time.Second))
		if burstCalls.Load() != 0 {
			t.Fatalf("bootstrap should not burst, got %d", burstCalls.Load())
		}
		// Idle poll: same 300 rows, oldestSec == prevLatestSec, all IDs already seen -> NO burst!
		app.sampleMosDNSTrend(baseTime.Add(2 * time.Second))
		if burstCalls.Load() != 0 {
			t.Fatalf("idle ring with already-seen IDs triggered %d burst fetches (want 0)", burstCalls.Load())
		}
		// True burst: 300 brand-new unseen rows -> SHOULD burst!
		phase.Store(1)
		app.sampleMosDNSTrend(baseTime.Add(3 * time.Second))
		if burstCalls.Load() != 1 {
			t.Fatalf("true unseen 300-row burst should trigger 1 burst fetch, got %d", burstCalls.Load())
		}
	})

	// 2. [TEL-03] All 5 candidate endpoints returning 404 triggers negative-cache backoff.
	t.Run("all_404_backoff", func(t *testing.T) {
		var reqCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqCount.Add(1)
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(strings.Repeat("not found ", 30)))
		}))
		defer srv.Close()

		app := newTestApp(t)
		app.setSetting("mosdns_api_endpoint", srv.URL)
		t0 := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

		app.sampleMosDNSTrend(t0)
		firstCount := reqCount.Load()
		if firstCount != int32(len(mosdnsAuditCandidatePaths)) {
			t.Fatalf("initial probe count = %d, want %d", firstCount, len(mosdnsAuditCandidatePaths))
		}
		// Subsequent 1s polls during backoff window must make ZERO requests.
		for i := 1; i <= 5; i++ {
			app.sampleMosDNSTrend(t0.Add(time.Duration(i) * time.Second))
		}
		if got := reqCount.Load(); got != firstCount {
			t.Fatalf("404 backoff violated: total requests grew from %d to %d within 5s", firstCount, got)
		}
		// After backoff expires (>=35s), probing resumes.
		app.sampleMosDNSTrend(t0.Add(35 * time.Second))
		if got := reqCount.Load(); got <= firstCount {
			t.Fatalf("probing did not resume after backoff expiry: count=%d", got)
		}
	})
}

func TestTelemetryNTPBackwardClockJumpEvictsFutureStrandedSamples(t *testing.T) {
	s := newTelemetryHistoryStore()
	realNow := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	preNTPFuture := realNow.Add(2 * time.Hour)

	// Record future pre-NTP samples.
	s.recordSystem(systemHistorySample{TimestampSec: preNTPFuture.Unix(), CPUPercent: 99})
	s.recordMihomo(mihomoHistorySample{TimestampMs: preNTPFuture.Unix() * 1000, Connections: 99})

	// NTP jumps clock backward to realNow!
	s.recordSystem(systemHistorySample{TimestampSec: realNow.Unix(), CPUPercent: 15})
	s.recordSystem(systemHistorySample{TimestampSec: realNow.Add(time.Second).Unix(), CPUPercent: 20})
	s.recordMihomo(mihomoHistorySample{TimestampMs: realNow.Unix() * 1000, Connections: 7})
	s.recordMihomo(mihomoHistorySample{TimestampMs: realNow.Add(time.Second).Unix() * 1000, Connections: 8})

	sysHist := s.systemHistoryMaps(60)
	if len(sysHist) != 2 {
		t.Fatalf("systemHistoryMaps after backward NTP jump returned %d samples (want 2): %#v", len(sysHist), sysHist)
	}
	if ts := sysHist[len(sysHist)-1]["timestamp"]; ts != realNow.Add(time.Second).Unix() {
		t.Fatalf("system history frozen on future timestamp: got %v want %d", ts, realNow.Add(time.Second).Unix())
	}

	mihHist := s.mihomoHistoryPoints(60)
	if len(mihHist) != 2 {
		t.Fatalf("mihomoHistoryPoints after backward NTP jump returned %d samples (want 2): %#v", len(mihHist), mihHist)
	}
	if mihHist[len(mihHist)-1].TimestampMs != realNow.Add(time.Second).Unix()*1000 {
		t.Fatalf("mihomo history frozen on future timestamp: got %d", mihHist[len(mihHist)-1].TimestampMs)
	}
}

func TestTelemetryMihomoConnectionsNarrowDecodeAndCacheReuse(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/connections" {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"downloadTotal":12345,"uploadTotal":6789,"connections":[{"id":"a","metadata":{"host":"example.com"}},{"id":"b"}]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	app := newTestApp(t)
	cfgPath := filepath.Join(app.DataDir, "configs/mihomo/config.yaml")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
		t.Fatal(err)
	}
	addr := strings.TrimPrefix(srv.URL, "http://")
	if err := os.WriteFile(cfgPath, []byte("external-controller: "+addr+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	avail, count, down, up := app.fetchMihomoConnectionsSummaryWithClient(app.telemetry.httpClient)
	if !avail || count != 2 || down != 12345 || up != 6789 {
		t.Fatalf("unexpected narrow decode: avail=%v count=%d down=%v up=%v", avail, count, down, up)
	}
	app.telemetry.storeMihomoConnSummary(now, avail, count, down, up)
	before := hits.Load()

	// monitorMihomoConnectionSummary should reuse the fresh 1s cached summary without dialing /connections again.
	c2, d2, u2 := app.monitorMihomoConnectionSummary()
	if c2 != 2 || d2 != 12345 || u2 != 6789 {
		t.Fatalf("cached monitorMihomoConnectionSummary mismatch: c=%v d=%v u=%v", c2, d2, u2)
	}
	if hits.Load() != before {
		t.Fatalf("monitorMihomoConnectionSummary did not reuse fresh telemetry cache: hits grew from %d to %d", before, hits.Load())
	}
}

func TestTelemetryLoopBgWGShutdownAndSeenMapCap(t *testing.T) {
	oldCap := telemetrySeenMapRebuildThreshold
	telemetrySeenMapRebuildThreshold = 10
	t.Cleanup(func() { telemetrySeenMapRebuildThreshold = oldCap })

	app := newTestApp(t)
	app.startTelemetryHistoryLoop()
	time.Sleep(50 * time.Millisecond)

	// Populate mosdnsSeenIDs beyond threshold, verify compaction helper caps it cleanly.
	now := time.Now()
	app.telemetry.mu.Lock()
	for i := 0; i < 25; i++ {
		app.telemetry.mosdnsSeenIDs[fmt.Sprintf("id-%d", i)] = now.Unix()
		app.telemetry.mosdnsSeenFP[fmt.Sprintf("fp-%d", i)] = mosdnsFPState{maxCount: 1, bucketEndSec: now.Unix()}
	}
	app.telemetry.compactMosDNSSeenMapsLocked(now.Unix()-360, now.Unix()+5)
	idLen := len(app.telemetry.mosdnsSeenIDs)
	fpLen := len(app.telemetry.mosdnsSeenFP)
	app.telemetry.mu.Unlock()
	if idLen > telemetrySeenMapRebuildThreshold || fpLen > telemetrySeenMapRebuildThreshold {
		t.Fatalf("seen maps not capped: idLen=%d fpLen=%d limit=%d", idLen, fpLen, telemetrySeenMapRebuildThreshold)
	}

	app.stopTelemetryHistoryLoop()
	app.Close()
}

func TestAssistantReadRedactsSensitiveSecretsAndBlocksDatabase(t *testing.T) {
	app := newTestApp(t)
	tools := &assistantEinoToolSet{app: app, userID: 1, sessionID: "s1"}

	// 1. Reading MSF SQLite database files must be blocked.
	dbPath := databasePath(app.DataDir)
	if _, err := tools.readFile(context.Background(), assistantReadInput{Path: dbPath}); err == nil {
		t.Fatal("assistant readFile must block reading database/msf.db")
	}

	// 2. Reading YAML config with secret/password/token must redact secret values.
	secretYAML := filepath.Join(t.TempDir(), "secret.yaml")
	raw := "external-controller: 127.0.0.1:9090\nsecret: super-secret-controller-key\npassword: my-db-password\naccess_key_secret: ak-top-secret\n"
	if err := os.WriteFile(secretYAML, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := tools.readFile(context.Background(), assistantReadInput{Path: secretYAML})
	if err != nil {
		t.Fatalf("readFile on YAML failed: %v", err)
	}
	for _, leaked := range []string{"super-secret-controller-key", "my-db-password", "ak-top-secret"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("assistant readFile leaked secret %q in output:\n%s", leaked, out)
		}
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("assistant readFile output missing [REDACTED] marker:\n%s", out)
	}
}
