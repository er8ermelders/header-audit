package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	args = reorderArgs(args)
	fs := flag.NewFlagSet("hadit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	minScore := fs.Int("min-score", 0, "minimum passing score from 0 to 5")
	timeout := fs.Duration("timeout", 5*time.Second, "per-request timeout")
	workers := fs.Int("workers", 4, "parallel request workers")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *minScore < 0 || *minScore > 5 {
		fmt.Fprintln(stderr, "min-score must be between 0 and 5")
		return 2
	}
	if *workers < 1 {
		fmt.Fprintln(stderr, "workers must be at least 1")
		return 2
	}
	urls, err := loadURLs(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read urls: %v\n", err)
		return 1
	}
	if len(urls) == 0 {
		fmt.Fprintln(stderr, "no URLs supplied")
		return 2
	}
	client := &http.Client{Timeout: *timeout}
	results := NewAuditor(client, *workers).Audit(context.Background(), urls)
	failed := 0
	for _, result := range results {
		if result.Score < *minScore {
			failed++
		}
		fmt.Fprintf(stdout, "%s\t%d/5\t%s\n", result.URL, result.Score, result.Summary())
	}
	if failed > 0 {
		return 1
	}
	return 0
}

func reorderArgs(args []string) []string {
	var flags, paths []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			paths = append(paths, arg)
			continue
		}
		flags = append(flags, arg)
		if strings.Contains(arg, "=") {
			continue
		}
		if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			flags = append(flags, args[i+1])
			i++
		}
	}
	return append(flags, paths...)
}

func loadURLs(paths []string, stdin io.Reader) ([]string, error) {
	if len(paths) == 0 {
		return scanURLs(stdin)
	}
	var urls []string
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		found, err := scanURLs(file)
		file.Close()
		if err != nil {
			return nil, err
		}
		urls = append(urls, found...)
	}
	return urls, nil
}

func scanURLs(r io.Reader) ([]string, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var urls []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		urls = append(urls, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return urls, nil
}
