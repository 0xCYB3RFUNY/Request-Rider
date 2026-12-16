package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"intruder/engine/pkg/passive"
)

func TestReadyEndpointTransitionsOnShutdown(t *testing.T) {
	routes, err := newRouteManager()
	if err != nil {
		t.Fatalf("newRouteManager: %v", err)
	}
	s := &server{
		store:  passive.NewStore(),
		routes: routes,
	}

	// Ready before shutdown.
	rec := httptest.NewRecorder()
	s.ready(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("ready before shutdown = %d, want 200", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode ready body: %v", err)
	}
	if body["ready"] != true {
		t.Fatalf("ready = %v, want true", body["ready"])
	}

	// 503 during shutdown drain.
	s.shuttingDown.Store(true)
	rec2 := httptest.NewRecorder()
	s.ready(rec2, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("ready during shutdown = %d, want 503", rec2.Code)
	}
	if !strings.Contains(rec2.Body.String(), "SHUTTING_DOWN") {
		t.Fatalf("expected SHUTTING_DOWN reason, got %s", rec2.Body.String())
	}
}

func TestHealthReportsHardeningMetadata(t *testing.T) {
	t.Setenv(ssrfPolicyEnv, ssrfModeBlockCloudMetadata)
	t.Setenv("RR_MAX_TARGET_RESPONSE_BYTES", "1048576")
	t.Setenv(enablePprofEnv, "1")
	routes, err := newRouteManager()
	if err != nil {
		t.Fatalf("newRouteManager: %v", err)
	}
	s := &server{store: passive.NewStore(), routes: routes}

	rec := httptest.NewRecorder()
	s.health(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health status = %d, want 200", rec.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if payload["pprof_enabled"] != true {
		t.Fatalf("pprof_enabled = %v, want true", payload["pprof_enabled"])
	}
	ssrf, ok := payload["ssrf_policy"].(map[string]any)
	if !ok || ssrf["mode"] != ssrfModeBlockCloudMetadata {
		t.Fatalf("unexpected ssrf_policy: %#v", payload["ssrf_policy"])
	}
	bound, ok := payload["bound"].(map[string]any)
	if !ok || bound["target_response_body_limit_bytes"] != float64(1048576) {
		t.Fatalf("unexpected target_response_body_limit_bytes: %#v", payload["bound"])
	}
}

func TestTargetResponseBodyLimitProtectsAgainstLargeBodiesAndGzipBombs(t *testing.T) {
	t.Setenv("RR_MAX_TARGET_RESPONSE_BYTES", "128")

	// Plain body > 128 bytes is truncated safely without OOM.
	raw := strings.Repeat("A", 1024)
	data, truncated, err := readTargetResponseBody(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("readTargetResponseBody: %v", err)
	}
	if !truncated || len(data) != 128 {
		t.Fatalf("got len=%d truncated=%v, want len=128 truncated=true", len(data), truncated)
	}

	// Gzip decompression bomb (small compressed payload -> 64 KiB decompressed)
	// is bounded to 128 bytes cleanly.
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(bytes.Repeat([]byte("Z"), 65536))
	_ = gw.Close()

	gr, err := gzip.NewReader(bytes.NewReader(gzBuf.Bytes()))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gr.Close()

	decomp, decompTruncated, err := readTargetResponseBody(gr)
	if err != nil {
		t.Fatalf("readTargetResponseBody(gzip): %v", err)
	}
	if !decompTruncated || len(decomp) != 128 {
		t.Fatalf("gzip bomb not bounded: len=%d truncated=%v", len(decomp), decompTruncated)
	}
}

func TestOptionalPprofOnlyRegisteredWhenEnabledAndGuardedByLoopbackHost(t *testing.T) {
	t.Run("disabled by default", func(t *testing.T) {
		t.Setenv(enablePprofEnv, "")
		mux := http.NewServeMux()
		registerOptionalPprof(mux)
		rec := httptest.NewRecorder()
		withInternalAccess(mux).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8081/debug/pprof/", nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("pprof should be 404 when disabled, got %d", rec.Code)
		}
	})

	t.Run("enabled rejects non-loopback host and serves loopback", func(t *testing.T) {
		t.Setenv(enablePprofEnv, "1")
		mux := http.NewServeMux()
		registerOptionalPprof(mux)
		handler := withInternalAccess(mux)

		// DNS rebinding attempt against pprof is blocked.
		rebindReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8081/debug/pprof/", nil)
		rebindReq.Host = "evil.example:8081"
		rebindRec := httptest.NewRecorder()
		handler.ServeHTTP(rebindRec, rebindReq)
		if rebindRec.Code != http.StatusForbidden {
			t.Fatalf("pprof allowed non-loopback host: status=%d", rebindRec.Code)
		}

		// Loopback succeeds.
		okReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8081/debug/pprof/", nil)
		okReq.Host = "127.0.0.1:8081"
		okRec := httptest.NewRecorder()
		handler.ServeHTTP(okRec, okReq)
		if okRec.Code != http.StatusOK {
			t.Fatalf("loopback pprof failed: status=%d", okRec.Code)
		}
	})
}
