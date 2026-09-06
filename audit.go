package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

type Check struct {
	Name   string
	OK     bool
	Detail string
}

type Result struct {
	URL    string
	Status int
	Score  int
	Checks []Check
	Err    error
}

func (r Result) Summary() string {
	if r.Err != nil {
		return r.Err.Error()
	}
	var failed []string
	for _, check := range r.Checks {
		if !check.OK {
			failed = append(failed, check.Name)
		}
	}
	if len(failed) == 0 {
		return "all five baseline headers present"
	}
	return "missing: " + strings.Join(failed, ", ")
}

type Auditor struct {
	client  *http.Client
	workers int
}

func NewAuditor(client *http.Client, workers int) *Auditor {
	if workers < 1 {
		workers = 1
	}
	return &Auditor{client: client, workers: workers}
}

func (a *Auditor) Audit(ctx context.Context, rawURLs []string) []Result {
	results := make([]Result, len(rawURLs))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for i := 0; i < a.workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				results[index] = a.auditOne(ctx, rawURLs[index])
			}
		}()
	}
	for index := range rawURLs {
		jobs <- index
	}
	close(jobs)
	wg.Wait()
	return results
}

func (a *Auditor) auditOne(ctx context.Context, raw string) Result {
	target, err := normalizeURL(raw)
	if err != nil {
		return Result{URL: raw, Err: err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return Result{URL: target, Err: err}
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return Result{URL: target, Err: err}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	checks := evaluateHeaders(resp.Header)
	score := 0
	for _, check := range checks {
		if check.OK {
			score++
		}
	}
	return Result{URL: target, Status: resp.StatusCode, Score: score, Checks: checks}
}

func normalizeURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("empty URL")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if parsed.Scheme == "" {
		parsed, err = url.Parse("https://" + raw)
		if err != nil {
			return "", err
		}
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("unsupported scheme %q", parsed.Scheme)
	}
	if parsed.Host == "" {
		return "", fmt.Errorf("missing host")
	}
	return parsed.String(), nil
}

func evaluateHeaders(headers http.Header) []Check {
	hsts := strings.ToLower(strings.TrimSpace(headers.Get("Strict-Transport-Security")))
	csp := strings.TrimSpace(headers.Get("Content-Security-Policy"))
	nosniff := strings.EqualFold(strings.TrimSpace(headers.Get("X-Content-Type-Options")), "nosniff")
	frame := strings.ToUpper(strings.TrimSpace(headers.Get("X-Frame-Options")))
	referrer := strings.ToLower(strings.TrimSpace(headers.Get("Referrer-Policy")))
	return []Check{
		{Name: "strict-transport-security", OK: strings.Contains(hsts, "max-age=") && !strings.Contains(hsts, "max-age=0"), Detail: hsts},
		{Name: "content-security-policy", OK: csp != "", Detail: csp},
		{Name: "x-content-type-options", OK: nosniff, Detail: headers.Get("X-Content-Type-Options")},
		{Name: "x-frame-options", OK: frame == "DENY" || frame == "SAMEORIGIN", Detail: frame},
		{Name: "referrer-policy", OK: referrer != "" && referrer != "unsafe-url", Detail: referrer},
	}
}
