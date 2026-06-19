package devildns

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

// decodeStrict mirrors the server's DisallowUnknownFields so a test fails if the
// provider ever sends an extra field (e.g. a TTL) outside the three-field contract.
func decodeStrict(t *testing.T, r *http.Request) apiRequest {
	t.Helper()
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var got apiRequest
	if err := dec.Decode(&got); err != nil {
		t.Fatalf("decoding request body: %v", err)
	}
	return got
}

func txt(name, value string) []libdns.Record {
	return []libdns.Record{libdns.TXT{Name: name, Text: value}}
}

func TestAppendRecordsPresentContract(t *testing.T) {
	var gotPath, gotAuth string
	var gotBody apiRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotBody = decodeStrict(t, r)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := &Provider{Endpoint: srv.URL, Token: "secret"}
	out, err := p.AppendRecords(context.Background(), "codenaut.pl.", txt("_acme-challenge.app", "val123"))
	if err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	if len(out) != 1 {
		t.Fatalf("expected 1 returned record, got %d", len(out))
	}
	if gotPath != "/present" {
		t.Errorf("path = %q, want /present", gotPath)
	}
	if gotAuth != "Bearer secret" {
		t.Errorf("auth = %q, want \"Bearer secret\"", gotAuth)
	}
	want := apiRequest{Zone: "codenaut.pl", Name: "_acme-challenge.app.codenaut.pl", Value: "val123"}
	if gotBody != want {
		t.Errorf("body = %+v, want %+v", gotBody, want)
	}
}

func TestDeleteRecordsCleanupContract(t *testing.T) {
	var gotPath string
	var gotBody apiRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotBody = decodeStrict(t, r)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := &Provider{Endpoint: srv.URL, Token: "secret"}
	if _, err := p.DeleteRecords(context.Background(), "codenaut.pl.", txt("_acme-challenge.app", "val123")); err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	if gotPath != "/cleanup" {
		t.Errorf("path = %q, want /cleanup", gotPath)
	}
	want := apiRequest{Zone: "codenaut.pl", Name: "_acme-challenge.app.codenaut.pl", Value: "val123"}
	if gotBody != want {
		t.Errorf("body = %+v, want %+v", gotBody, want)
	}
}

// Apex challenge (DOMAIN == the registered zone) yields _acme-challenge.<zone>.
func TestAppendRecordsApexName(t *testing.T) {
	var gotBody apiRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody = decodeStrict(t, r)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := &Provider{Endpoint: srv.URL, Token: "secret"}
	if _, err := p.AppendRecords(context.Background(), "codenaut.pl.", txt("_acme-challenge", "v")); err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	if gotBody.Name != "_acme-challenge.codenaut.pl" {
		t.Errorf("name = %q, want _acme-challenge.codenaut.pl", gotBody.Name)
	}
}

func TestZoneOverride(t *testing.T) {
	var gotBody apiRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody = decodeStrict(t, r)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := &Provider{Endpoint: srv.URL, Token: "secret", Zone: "override.example"}
	if _, err := p.AppendRecords(context.Background(), "codenaut.pl.", txt("_acme-challenge.app", "v")); err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	if gotBody.Zone != "override.example" {
		t.Errorf("zone = %q, want override.example", gotBody.Zone)
	}
}

func TestAuthFailureNotRetried(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer srv.Close()

	p := &Provider{Endpoint: srv.URL, Token: "wrong", retryBackoff: time.Millisecond}
	if _, err := p.AppendRecords(context.Background(), "codenaut.pl.", txt("_acme-challenge.app", "v")); err == nil {
		t.Fatal("expected error on 401, got nil")
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Errorf("server called %d times, want 1 (401 must not be retried)", n)
	}
}

func TestTransientRetriedThenSuccess(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) < 3 {
			http.Error(w, "devil failed", http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := &Provider{Endpoint: srv.URL, Token: "secret", maxRetries: 3, retryBackoff: time.Millisecond}
	if _, err := p.AppendRecords(context.Background(), "codenaut.pl.", txt("_acme-challenge.app", "v")); err != nil {
		t.Fatalf("expected success after retries, got %v", err)
	}
	if n := atomic.LoadInt32(&calls); n != 3 {
		t.Errorf("server called %d times, want 3 (two 502s then 200)", n)
	}
}

func TestMissingConfig(t *testing.T) {
	cases := map[string]*Provider{
		"no endpoint": {Token: "x"},
		"no token":    {Endpoint: "https://example"},
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := p.AppendRecords(context.Background(), "codenaut.pl.", txt("_acme-challenge.app", "v")); err == nil {
				t.Fatalf("expected error for %s, got nil", name)
			}
		})
	}
}
