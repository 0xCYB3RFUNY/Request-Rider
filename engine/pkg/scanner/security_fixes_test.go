package scanner

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Regression tests for BB-01 and BB-05.

func TestBB01SanitizeShellInterpolationStripsCommandInjectionMetacharacters(t *testing.T) {
	raw := "http://example.test/a;id|cat</etc/passwd`uname`$(whoami)&echo\nnewline"
	got := sanitizeShellInterpolation(raw)
	for _, forbidden := range []string{";", "|", "&", "`", "$", "(", ")", "<", ">", "\n", "\r", "\"", "'"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("sanitizeShellInterpolation retained forbidden character %q in %q", forbidden, got)
		}
	}
	if !strings.Contains(got, "http://example.test/a") {
		t.Fatalf("sanitizeShellInterpolation stripped safe URL prefix: %q", got)
	}
}

func TestBB01DisableCodeTemplatesEnvBlocksExecution(t *testing.T) {
	t.Setenv("RR_DISABLE_CODE_TEMPLATES", "1")
	transport := &countingTransport{inner: http.DefaultTransport}
	run := RunTemplateLocally(context.Background(), codeEchoTemplate, "http://127.0.0.1:1/", transport)
	if run.Matched {
		t.Fatal("code template matched despite RR_DISABLE_CODE_TEMPLATES=1")
	}
	if !strings.Contains(run.Reason, "RR_DISABLE_CODE_TEMPLATES=1") {
		t.Fatalf("expected disable reason, got %q", run.Reason)
	}
}

func TestBB01TemplateHostProtocolDetection(t *testing.T) {
	if got := TemplateHostProtocol(codeEchoTemplate); got != "code" {
		t.Fatalf("TemplateHostProtocol(code) = %q, want code", got)
	}
	if got := TemplateHostProtocol(fileTemplate); got != "file" {
		t.Fatalf("TemplateHostProtocol(file) = %q, want file", got)
	}
	httpOnly := "id: http-only\ninfo:\n  name: safe\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/'\n"
	if got := TemplateHostProtocol(httpOnly); got != "" {
		t.Fatalf("TemplateHostProtocol(http) = %q, want empty", got)
	}
}

func TestBB05FileBlockWithNamedExtractorDoesNotPanic(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "sample.txt"), "TOKEN=EXAMPLE_VALUE_999\n")
	tmpl := `
id: file-named-extractor
info:
  name: named extractor regression
  severity: info
file:
  - extensions:
      - txt
    extractors:
      - type: regex
        name: extracted_token
        regex:
          - "TOKEN=[A-Z0-9_]+"
    matchers:
      - type: word
        part: body
        words:
          - "TOKEN="
`
	transport := &countingTransport{inner: http.DefaultTransport}
	run := RunTemplateLocally(context.Background(), tmpl, root, transport)
	if !run.Matched {
		t.Fatalf("expected file template match, reason=%q", run.Reason)
	}
	if len(run.ExtractLists["extracted_token"]) == 0 {
		t.Fatalf("expected named extractor output, got %#v", run.ExtractLists)
	}
}

func TestBB05FileScanRootRestrictsOutsideDirectories(t *testing.T) {
	allowed := t.TempDir()
	outside := t.TempDir()
	mustWrite(t, filepath.Join(outside, "secret.txt"), "FINDME")
	t.Setenv("RR_FILE_SCAN_ROOT", allowed)

	transport := &countingTransport{inner: http.DefaultTransport}
	run := RunTemplateLocally(context.Background(), fileTemplate, outside, transport)
	if run.Matched {
		t.Fatal("file template read outside RR_FILE_SCAN_ROOT")
	}
	if !strings.Contains(run.Reason, "RR_FILE_SCAN_ROOT") {
		t.Fatalf("expected RR_FILE_SCAN_ROOT refusal, got %q", run.Reason)
	}
	// Inside allowed root succeeds.
	mustWrite(t, filepath.Join(allowed, "ok.py"), "FINDME")
	okRun := RunTemplateLocally(context.Background(), fileTemplate, allowed, transport)
	if !okRun.Matched {
		t.Fatalf("file template inside allowed root failed: %q", okRun.Reason)
	}
	_ = os.RemoveAll(outside)
}
