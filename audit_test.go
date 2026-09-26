package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEvaluateHeadersComplete(t *testing.T) {
	headers := http.Header{}
	headers.Set("Strict-Transport-Security", "max-age=31536000")
	headers.Set("Content-Security-Policy", "default-src 'self'")
	headers.Set("X-Content-Type-Options", "nosniff")
	headers.Set("X-Frame-Options", "DENY")
	headers.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	checks := evaluateHeaders(headers)
	for _, check := range checks {
		if !check.OK {
			t.Fatalf("%s should pass: %s", check.Name, check.Detail)
		}
	}
}

func TestEvaluateHeadersMissing(t *testing.T) {
	checks := evaluateHeaders(http.Header{})
	score := 0
	for _, check := range checks {
		if check.OK {
			score++
		}
	}
	if score != 0 {
		t.Fatalf("empty headers scored %d, want 0", score)
	}
}

func TestAuditOne(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=600")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	auditor := NewAuditor(server.Client(), 2)
	results := auditor.Audit(context.Background(), []string{server.URL})
	if len(results) != 1 {
		t.Fatalf("got %d results", len(results))
	}
	if results[0].Score != 5 {
		t.Fatalf("score = %d, want 5 (%s)", results[0].Score, results[0].Summary())
	}
}

func TestRunMinScore(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	dir := t.TempDir()
	list := filepath.Join(dir, "urls.txt")
	if err := os.WriteFile(list, []byte("# webhook receivers\n"+server.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut strings.Builder
	code := run([]string{list, "--min-score", "3"}, strings.NewReader(""), &out, &errOut)
	if code != 1 {
		t.Fatalf("code = %d, want 1; stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "1/5") {
		t.Fatalf("output missing score: %s", out.String())
	}
}
