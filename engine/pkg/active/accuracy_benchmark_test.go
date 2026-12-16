package active

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"
)

// ScannerAccuracyMetrics captures quantitative quality metrics for an active
// scanner evaluation run against labeled benchmark targets.
type ScannerAccuracyMetrics struct {
	TruePositives  int
	FalsePositives int
	FalseNegatives int
	Precision      float64
	Recall         float64
	Duration       time.Duration
	Reproducible   bool
}

// expectedBenchmarkModules returns the labeled ground-truth vulnerability
// modules intentionally embedded in newVulnerableBenchmarkServer.
func expectedBenchmarkModules() []string {
	return []string{
		"sqli",
		"xss",
		"redirect",
		"cors",
		"misconfig",
		"backup-files",
	}
}

func newVulnerableBenchmarkServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Deliberately reflect Origin with credentials (CORS misconfiguration)
		// and omit security headers.
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<a href="/search?q=hello&id=1">Search</a>
			<a href="/go?next=/home">Redirect</a>
			<a href="/app.php">App</a>
		</body></html>`)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		id := r.URL.Query().Get("id")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// Deliberately trigger SQL syntax error on quote injection in `id`.
		if strings.ContainsAny(id, "'\"") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprint(w, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near '' at line 1")
			return
		}
		// Deliberately reflect `q` unescaped (reflected XSS).
		_, _ = fmt.Fprintf(w, "<html><body>Results for %s (id=%s)</body></html>", q, html.EscapeString(id))
	})
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if next == "" {
			next = "/home"
		}
		// Deliberate unvalidated open redirect.
		http.Redirect(w, r, next, http.StatusFound)
	})
	mux.HandleFunc("/app.php", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, "<html><body>Application home</body></html>")
	})
	mux.HandleFunc("/app.php.bak", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprint(w, "<?php\n$db_host = 'localhost';\nfunction render_app() { return 'ok'; }\n")
	})
	return httptest.NewServer(mux)
}

func newHardenedCleanBenchmarkServer() *httptest.Server {
	mux := http.NewServeMux()
	setHardenedHeaders := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "geolocation=(), microphone=()")
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		w.Header().Set("Cache-Control", "no-store")
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		setHardenedHeaders(w)
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<a href="/search?q=hello&id=1">Search</a>
			<a href="/go?next=/home">Redirect</a>
		</body></html>`)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		setHardenedHeaders(w)
		q := html.EscapeString(r.URL.Query().Get("q"))
		id := html.EscapeString(r.URL.Query().Get("id"))
		_, _ = fmt.Fprintf(w, "<!doctype html><html><body>Results for %s (id=%s)</body></html>", q, id)
	})
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		setHardenedHeaders(w)
		// Strictly allow only relative /home path; never redirect externally.
		_, _ = fmt.Fprint(w, "<!doctype html><html><body>Safe internal destination</body></html>")
	})
	return httptest.NewServer(mux)
}

func findingSignatureSet(findings []Finding) map[string]bool {
	out := make(map[string]bool, len(findings))
	for _, f := range findings {
		out[f.Module+"|"+f.Title] = true
	}
	return out
}

func sortedModulesHit(findings []Finding) []string {
	seen := map[string]bool{}
	for _, f := range findings {
		seen[f.Module] = true
	}
	out := make([]string, 0, len(seen))
	for m := range seen {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

func TestActiveScannerAccuracyBenchmark(t *testing.T) {
	vulnSrv := newVulnerableBenchmarkServer()
	defer vulnSrv.Close()

	cleanSrv := newHardenedCleanBenchmarkServer()
	defer cleanSrv.Close()

	expectedModules := expectedBenchmarkModules()

	runScan := func(targetURL string) (*Report, time.Duration) {
		start := time.Now()
		report, err := NewScan(ScanRequest{
			URL:              targetURL,
			MaxPages:         15,
			MaxDepth:         2,
			Concurrency:      2,
			Timeout:          5 * time.Second,
			RoundTripper:     http.DefaultTransport,
			InterestingPaths: []string{},
		}, nil).Run(context.Background())
		if err != nil {
			t.Fatalf("scan of %s failed: %v", targetURL, err)
		}
		return report, time.Since(start)
	}

	// Run 1 and Run 2 on vulnerable benchmark target (measures TP, FN, Reproducibility, Performance).
	vulnReport1, dur1 := runScan(vulnSrv.URL + "/")
	vulnReport2, _ := runScan(vulnSrv.URL + "/")

	hitModules1 := map[string]bool{}
	for _, f := range vulnReport1.Findings {
		hitModules1[f.Module] = true
	}

	var tp, fn int
	for _, expected := range expectedModules {
		if hitModules1[expected] {
			tp++
		} else {
			fn++
		}
	}

	// Run against hardened clean server (measures False Positive Rate on active detectors).
	cleanReport, _ := runScan(cleanSrv.URL + "/")
	fp := 0
	var fpDetails []string
	for _, f := range cleanReport.Findings {
		// On a clean hardened HTTP (non-TLS) server, only TLS-only header
		// observations are out of scope; all injection/redirect/cors/backup
		// findings MUST be zero false positives.
		if f.Module == "sqli" || f.Module == "xss" || f.Module == "redirect" || f.Module == "cors" || f.Module == "backup-files" {
			fp++
			fpDetails = append(fpDetails, fmt.Sprintf("%s: %s (%s)", f.Module, f.Title, f.Endpoint))
		}
	}

	// Check reproducibility between two consecutive runs.
	sig1 := findingSignatureSet(vulnReport1.Findings)
	sig2 := findingSignatureSet(vulnReport2.Findings)
	reproducible := len(sig1) == len(sig2)
	if reproducible {
		for k := range sig1 {
			if !sig2[k] {
				reproducible = false
				break
			}
		}
	}

	precision := 1.0
	if tp+fp > 0 {
		precision = float64(tp) / float64(tp+fp)
	}
	recall := 0.0
	if tp+fn > 0 {
		recall = float64(tp) / float64(tp+fn)
	}

	metrics := ScannerAccuracyMetrics{
		TruePositives:  tp,
		FalsePositives: fp,
		FalseNegatives: fn,
		Precision:      precision,
		Recall:         recall,
		Duration:       dur1,
		Reproducible:   reproducible,
	}
	t.Logf(
		"Scanner Benchmark Metrics: TP=%d FP=%d FN=%d Precision=%.2f Recall=%.2f Reproducible=%v Duration=%v HitModules=%v",
		metrics.TruePositives, metrics.FalsePositives, metrics.FalseNegatives,
		metrics.Precision, metrics.Recall, metrics.Reproducible, metrics.Duration,
		sortedModulesHit(vulnReport1.Findings),
	)

	if metrics.FalsePositives > 0 {
		t.Fatalf("expected 0 false positives on hardened clean benchmark target, got %d: %v",
			metrics.FalsePositives, fpDetails)
	}
	if metrics.Recall < 1.0 {
		t.Fatalf("expected 100%% recall across benchmark vulnerability classes %v, got %.2f (hit=%v)",
			expectedModules, metrics.Recall, sortedModulesHit(vulnReport1.Findings))
	}
	if !metrics.Reproducible {
		t.Fatalf("scanner benchmark was not reproducible across two consecutive runs: run1=%d findings, run2=%d findings",
			len(sig1), len(sig2))
	}
}
