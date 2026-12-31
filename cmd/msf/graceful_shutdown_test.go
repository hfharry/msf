//go:build darwin || linux

package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scoltzero/msf/internal/server"
)

func TestServeDrainsInFlightDBWriteBeforeClosingOnSIGTERM(t *testing.T) {
	dataDir := t.TempDir()
	app, err := server.New(serverOptions(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	inFlightStarted := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/slow-db", func(w http.ResponseWriter, r *http.Request) {
		close(inFlightStarted)
		time.Sleep(250 * time.Millisecond)
		if _, dbErr := app.DB.Exec(`insert or replace into settings(key,value,updated_at) values('graceful.test','ok',datetime('now'))`); dbErr != nil {
			http.Error(w, dbErr.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	sigCtx, sigCancel := context.WithCancel(context.Background())

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- serveWithGracefulShutdown(sigCtx, app, srv, func() error {
			return srv.Serve(ln)
		})
	}()

	respCh := make(chan *http.Response, 1)
	reqErrCh := make(chan error, 1)
	go func() {
		resp, reqErr := http.Get("http://" + ln.Addr().String() + "/slow-db")
		if reqErr != nil {
			reqErrCh <- reqErr
			return
		}
		respCh <- resp
	}()

	select {
	case <-inFlightStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight handler did not start")
	}

	// Trigger SIGTERM equivalent while DB write handler is mid-flight.
	sigCancel()

	select {
	case reqErr := <-reqErrCh:
		t.Fatalf("in-flight request failed on shutdown: %v", reqErr)
	case resp := <-respCh:
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for drained in-flight DB write, got %d", resp.StatusCode)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight request did not finish")
	}

	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("serveWithGracefulShutdown returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serveWithGracefulShutdown did not return")
	}
}

func TestSystemdUnitAndOwnedRuntimeSpecsStayConsistent(t *testing.T) {
	dataDir := t.TempDir()
	specs := ownedRuntimeSpecs(dataDir)
	foundCF := false
	for _, s := range specs {
		if s.Name == "cloudflare-redirect" && strings.HasSuffix(s.PIDFile, filepath.Join("data", "cloudflare-redirect", "cloudflare-redirect.pid")) {
			foundCF = true
		}
	}
	if !foundCF {
		t.Fatalf("ownedRuntimeSpecs missing cloudflare-redirect PID file: %+v", specs)
	}

	unitBytes, err := os.ReadFile("../../packaging/systemd/msf.service")
	if err != nil {
		t.Fatal(err)
	}
	unit := string(unitBytes)
	if !strings.Contains(unit, "Environment=PATH=/usr/sbin:/sbin:/usr/bin:/bin") {
		t.Fatal("packaging/systemd/msf.service missing PATH environment")
	}
	if !strings.Contains(unit, "network-cleanup") {
		t.Fatal("packaging/systemd/msf.service ExecStopPost should invoke msf network-cleanup")
	}
	if strings.Contains(unit, "ip rule del fwmark 1 table 100") {
		t.Fatal("packaging/systemd/msf.service still contains wildcard ip rule del fwmark 1 table 100")
	}
}
