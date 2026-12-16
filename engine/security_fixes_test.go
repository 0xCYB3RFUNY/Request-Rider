package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"intruder/engine/pkg/passive"
)

// Regression tests for BB-01, BB-05 (HTTP API boundary) and BB-06 (identityGraphDumpFile).

func TestBB01AndBB05InlineCodeAndFileTemplatesRefusedByDefaultOnLocalEndpoint(t *testing.T) {
	t.Setenv("RR_ALLOW_INLINE_CODE_TEMPLATES", "")
	t.Setenv("RR_ALLOW_INLINE_FILE_TEMPLATES", "")

	routes, err := newRouteManager()
	if err != nil {
		t.Fatalf("newRouteManager: %v", err)
	}
	s := &server{store: passive.NewStore(), routes: routes}

	payload := map[string]any{
		"url": "http://127.0.0.1:9/",
		"templates": []map[string]any{
			{
				"name":    "inline-code.yaml",
				"content": "id: inline-code\ninfo:\n  name: inline code\n  severity: high\ncode:\n  - engine:\n      - sh\n    source: echo hi\n",
			},
			{
				"name":    "inline-file.yaml",
				"content": "id: inline-file\ninfo:\n  name: inline file\n  severity: high\nfile:\n  - extensions:\n      - txt\n",
			},
		},
	}
	raw, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/proxy/scanner/nuclei/local", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	s.scannerLocalRun(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resp scannerLocalResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(resp.Templates) != 2 {
		t.Fatalf("expected 2 template rows, got %d", len(resp.Templates))
	}
	if !strings.Contains(resp.Templates[0].Reason, "CODE_EXECUTION_DISABLED") {
		t.Fatalf("inline code template was not refused: %+v", resp.Templates[0])
	}
	if !strings.Contains(resp.Templates[1].Reason, "FILE_TEMPLATE_DISABLED") {
		t.Fatalf("inline file template was not refused: %+v", resp.Templates[1])
	}
}

func TestBB06IdentityGraphDumpFileNilPathAndPathTraversalAnd0600Perms(t *testing.T) {
	// 1. Omitted dump_path must use os.TempDir() and never create "./<nil>".
	res := &osintTransformResult{Metadata: map[string]interface{}{}}
	writtenPath, err := identityGraphDumpFile(res, "alice", map[string]interface{}{
		"dump_file": true,
	})
	if err != nil {
		t.Fatalf("identityGraphDumpFile with nil dump_path failed: %v", err)
	}
	defer os.Remove(writtenPath)
	if strings.Contains(writtenPath, "<nil>") {
		t.Fatalf("dump_path fell back to literal <nil>: %s", writtenPath)
	}
	if _, statErr := os.Stat("<nil>"); statErr == nil {
		_ = os.RemoveAll("<nil>")
		t.Fatal("literal ./<nil> directory was created")
	}
	// File must be 0600 (owner-only) because it holds plaintext credentials.
	info, err := os.Stat(writtenPath)
	if err != nil {
		t.Fatalf("stat dump file: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("dump file mode = %04o, want 0600", got)
	}

	// 2. Arbitrary path outside allowed roots must be rejected.
	if _, err := identityGraphDumpFile(res, "alice", map[string]interface{}{
		"dump_file": true,
		"dump_path": filepath.Join(string(os.PathSeparator), "etc"),
	}); err == nil {
		t.Fatal("expected arbitrary /etc dump_path to be rejected")
	}
}
