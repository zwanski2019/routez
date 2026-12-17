package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunCLICancellationStopsInFlightRequestAndProducer(t *testing.T) {
	started := make(chan struct{})
	requestCanceled := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(requestCanceled)
	}))
	defer server.Close()

	wordlist := filepath.Join(t.TempDir(), "paths.txt")
	if err := os.WriteFile(wordlist, []byte(strings.Repeat("path\n", 1000)), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	cfg := &Config{
		BaseURL:         server.URL,
		Workers:         1,
		Timeout:         10 * time.Second,
		Methods:         []string{"GET"},
		FollowRedirects: true,
	}
	go func() {
		runCLI(ctx, cfg, wordlist, "", "", "", "", "", "", 0, 0, func(string, string) {})
		close(done)
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not start the HTTP request")
	}
	cancel()

	select {
	case <-requestCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("cancel did not reach the in-flight HTTP request")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("runCLI did not stop after cancellation")
	}
}
