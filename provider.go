// Package devildns implements a Caddy DNS provider (and a libdns provider) that
// solves ACME DNS-01 challenges through the devil-dns HTTP API. devil-dns fronts
// MyDevil's `devil dns` CLI and exposes exactly the two operations an ACME solver
// needs: POST /present (create the challenge TXT) and POST /cleanup (remove it).
//
// See the API contract at https://github.com/duffpl/mydevil-acme-api.
package devildns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/libdns/libdns"
)

// Provider talks to a devil-dns server. It implements libdns.RecordAppender and
// libdns.RecordDeleter — the only two operations certmagic needs for DNS-01.
type Provider struct {
	// Endpoint is the base URL of the devil-dns server, including scheme and
	// (non-default) port, e.g. "https://dns.codenaut.pl:2222". Required.
	Endpoint string `json:"endpoint,omitempty"`

	// Token is the bearer token (the server's DEVILDNS_TOKEN). Required.
	Token string `json:"token,omitempty"`

	// Zone optionally overrides the apex zone sent to devil-dns. Leave empty to
	// derive it from the zone libdns passes (its trailing dot stripped). Set it
	// only when automatic zone derivation isn't reliable for your setup.
	Zone string `json:"zone,omitempty"`

	// HTTPClient performs the requests; if nil, a client with a 30s timeout is
	// used. Exposed mainly for tests.
	HTTPClient *http.Client `json:"-"`

	// retry knobs (unexported; sane defaults applied in call). Per the devil-dns
	// contract, only 502 (transient devil hiccup) and network errors are retried.
	maxRetries   int
	retryBackoff time.Duration
}

// apiRequest is the exact, three-field body devil-dns expects. The server uses
// DisallowUnknownFields, so we must send these and nothing else (no TTL).
type apiRequest struct {
	Zone  string `json:"zone"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

// AppendRecords creates each record's challenge TXT via POST /present.
func (p *Provider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	for _, rec := range recs {
		if err := p.call(ctx, "/present", zone, rec); err != nil {
			return nil, err
		}
	}
	return recs, nil
}

// DeleteRecords removes each record's challenge TXT via POST /cleanup, which is
// idempotent server-side (zero matches is still success).
func (p *Provider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	for _, rec := range recs {
		if err := p.call(ctx, "/cleanup", zone, rec); err != nil {
			return nil, err
		}
	}
	return recs, nil
}

// call sends one record to the given devil-dns path, converting libdns's
// (zone, relative-name) into the apex zone + absolute FQDN the API requires.
func (p *Provider) call(ctx context.Context, path, zone string, rec libdns.Record) error {
	if p.Endpoint == "" {
		return errors.New("devildns: endpoint is required")
	}
	if p.Token == "" {
		return errors.New("devildns: token is required")
	}

	payload, err := json.Marshal(apiRequest{
		Zone:  p.apexZone(zone),
		Name:  strings.TrimSuffix(libdns.AbsoluteName(rec.RR().Name, zone), "."),
		Value: recordValue(rec),
	})
	if err != nil {
		return err
	}

	attempts := p.maxRetries
	if attempts < 1 {
		attempts = 3
	}
	backoff := p.retryBackoff
	if backoff == 0 {
		backoff = 500 * time.Millisecond
	}

	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		if attempt > 1 {
			timer := time.NewTimer(backoff * time.Duration(attempt-1))
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		retryable, err := p.post(ctx, path, payload)
		if err == nil {
			return nil
		}
		lastErr = err
		if !retryable {
			return err
		}
	}
	return fmt.Errorf("devil-dns %s: giving up after %d attempts: %w", path, attempts, lastErr)
}

// post performs a single request. It returns (retryable, err); err is nil only
// on HTTP 200. Network errors and 502 are retryable; 400/401/etc. are not.
func (p *Provider) post(ctx context.Context, path string, payload []byte) (bool, error) {
	url := strings.TrimSuffix(p.Endpoint, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+p.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient().Do(req)
	if err != nil {
		return true, err // network/transport errors are worth retrying
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		return false, nil
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	apiErr := fmt.Errorf("devil-dns %s: status %d: %s", path, resp.StatusCode, strings.TrimSpace(string(msg)))
	return resp.StatusCode == http.StatusBadGateway, apiErr
}

func (p *Provider) httpClient() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// apexZone returns the registered zone to send to devil-dns: the configured
// override if set, otherwise the libdns zone with its trailing dot removed.
func (p *Provider) apexZone(zone string) string {
	if p.Zone != "" {
		return strings.TrimSuffix(p.Zone, ".")
	}
	return strings.TrimSuffix(zone, ".")
}

// recordValue extracts the raw, unquoted TXT value. For a libdns.TXT we use its
// Text field directly (guaranteed unquoted); otherwise we fall back to the
// record's RDATA.
func recordValue(rec libdns.Record) string {
	if txt, ok := rec.(libdns.TXT); ok {
		return txt.Text
	}
	return rec.RR().Data
}

// Interface guards.
var (
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
)
