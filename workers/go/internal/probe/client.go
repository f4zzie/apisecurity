// Package probe performs bounded HTTP GET probing through the scope-enforcing transport.
package probe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"apisec/workers/internal/contracts"
	"apisec/workers/internal/scope"
)

const UserAgent = "APIsec-worker/0.1 (+authorized-security-testing)"

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.{0,200}?)</title>`)

// Client is a scope-checked, rate-limited, budgeted HTTP client shared by probe and crawl.
type Client struct {
	Policy  *scope.Policy
	Limits  contracts.Limits
	Emit    *contracts.Emitter
	http    *http.Client
	remote  sync.Map
	ticker  *time.Ticker
	sent    atomic.Int64
	blocked atomic.Int64
	errs    atomic.Int64
}

type Result struct {
	URL         string
	Status      int
	ContentType string
	Body        []byte
	Truncated   bool
	Server      string
	Location    string
	RemoteIP    string
	Elapsed     time.Duration
}

var ErrBudget = errors.New("request budget exhausted")

func NewClient(p *scope.Policy, l contracts.Limits, em *contracts.Emitter) *Client {
	if l.RPS <= 0 {
		l.RPS = 5
	}
	if l.Concurrency <= 0 {
		l.Concurrency = 4
	}
	if l.MaxResponseBytes <= 0 {
		l.MaxResponseBytes = 1 << 20
	}
	if l.ConnectTimeout <= 0 {
		l.ConnectTimeout = 5
	}
	if l.ReadTimeout <= 0 {
		l.ReadTimeout = 15
	}
	c := &Client{Policy: p, Limits: l, Emit: em}
	tr := p.Transport(secs(l.ConnectTimeout), secs(l.ReadTimeout), &c.remote)
	c.http = &http.Client{
		Transport: tr,
		Timeout:   secs(l.ConnectTimeout + l.ReadTimeout + 5),
		// Redirects are reported, never followed: the Python engine decides what happens next.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	c.ticker = time.NewTicker(time.Duration(float64(time.Second) / l.RPS))
	return c
}

func secs(f float64) time.Duration { return time.Duration(f * float64(time.Second)) }

func (c *Client) Close()            { c.ticker.Stop() }
func (c *Client) Sent() int         { return int(c.sent.Load()) }
func (c *Client) BlockedCount() int { return int(c.blocked.Load()) }
func (c *Client) ErrorCount() int   { return int(c.errs.Load()) }
func (c *Client) NoteBlocked(u, reason, detail string) {
	c.blocked.Add(1)
	c.Emit.Emit(contracts.Event{Type: "blocked", URL: clip(u, 500), Reason: reason, Detail: detail})
}

// Get checks scope, waits for a rate token, spends one unit of budget and performs the request.
func (c *Client) Get(ctx context.Context, raw string) (*Result, error) {
	u, err := scope.NormalizeURL(raw)
	if err != nil {
		c.NoteBlocked(raw, "invalid_url", err.Error())
		return nil, &scope.BlockedError{Decision: scope.Decision{Reason: "invalid_url"}}
	}
	if d := c.Policy.Evaluate(u); !d.Allowed {
		c.NoteBlocked(raw, d.Reason, d.Detail)
		return nil, &scope.BlockedError{Decision: d}
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.ticker.C:
	}
	if c.Limits.MaxRequests > 0 && c.sent.Add(1) > int64(c.Limits.MaxRequests) {
		c.sent.Add(-1)
		return nil, ErrBudget
	} else if c.Limits.MaxRequests <= 0 {
		return nil, ErrBudget
	}
	target := u.CanonicalWithQuery()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		c.errs.Add(1)
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "*/*")
	start := time.Now()
	resp, err := c.http.Do(req)
	if err != nil {
		var be *scope.BlockedError
		if errors.As(err, &be) {
			c.sent.Add(-1) // nothing left the machine
			c.NoteBlocked(target, be.Decision.Reason, be.Decision.Detail)
			return nil, be
		}
		c.errs.Add(1)
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, c.Limits.MaxResponseBytes+1))
	res := &Result{
		URL: target, Status: resp.StatusCode, Server: clip(resp.Header.Get("Server"), 100),
		ContentType: strings.ToLower(strings.TrimSpace(strings.SplitN(resp.Header.Get("Content-Type"), ";", 2)[0])),
		Location:    clip(resp.Header.Get("Location"), 2000), Elapsed: time.Since(start),
	}
	if int64(len(body)) > c.Limits.MaxResponseBytes {
		body, res.Truncated = body[:c.Limits.MaxResponseBytes], true
	}
	res.Body = body
	if ip, ok := c.remote.Load(u.Host); ok {
		res.RemoteIP = ip.(string)
	}
	return res, nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func Title(body []byte) string {
	m := titleRe.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.Join(strings.Fields(string(m[1])), " ")
}

// Run probes every target once and emits a probe_result (or blocked/error) per target.
func Run(ctx context.Context, c *Client, targets []string) {
	sem := make(chan struct{}, c.Limits.Concurrency)
	var wg sync.WaitGroup
	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(t string) {
			defer wg.Done()
			defer func() { <-sem }()
			res, err := c.Get(ctx, t)
			if err != nil {
				var be *scope.BlockedError
				if !errors.As(err, &be) {
					c.Emit.Emit(contracts.Event{Type: "error", URL: clip(t, 500), Error: clip(err.Error(), 300)})
				}
				return
			}
			sum := sha256.Sum256(res.Body)
			c.Emit.Emit(contracts.Event{
				Type: "probe_result", URL: res.URL, Method: "GET", Status: res.Status, ContentType: res.ContentType,
				ContentLength: int64(len(res.Body)), BodySHA256: hex.EncodeToString(sum[:]), Title: Title(res.Body),
				Server: res.Server, ElapsedMS: res.Elapsed.Milliseconds(), RemoteIP: res.RemoteIP, Location: res.Location,
				Fetched: true,
			})
		}(t)
	}
	wg.Wait()
}
