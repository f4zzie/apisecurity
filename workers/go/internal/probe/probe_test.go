package probe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"apisec/workers/internal/contracts"
	"apisec/workers/internal/scope"
)

func labPolicy(t *testing.T, srv *httptest.Server, lab bool) *scope.Policy {
	t.Helper()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	var p int
	fmt.Sscan(port, &p)
	s := contracts.Scope{Rules: []contracts.Rule{{ID: "lab", Action: "include", Kind: "cidr", Pattern: "127.0.0.1/32", Ports: []int{p}}}}
	if lab {
		s.AllowPrivateCIDRs = []string{"127.0.0.1/32"}
	}
	pol, err := scope.New(s)
	if err != nil {
		t.Fatal(err)
	}
	return pol
}

func events(buf *bytes.Buffer) []contracts.Event {
	var out []contracts.Event
	sc := bufio.NewScanner(buf)
	for sc.Scan() {
		var e contracts.Event
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			out = append(out, e)
		}
	}
	return out
}

func TestProbeScopeBudgetAndRedirects(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/redir":
			http.Redirect(w, r, "http://169.254.169.254/latest", http.StatusFound)
		case "/big":
			w.Write(bytes.Repeat([]byte("A"), 1<<20))
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<html><title> Lab  Page </title></html>")
		}
	}))
	defer srv.Close()
	var buf bytes.Buffer
	em := contracts.NewEmitter(&buf, "job1", "trace1")
	c := NewClient(labPolicy(t, srv, true), contracts.Limits{RPS: 500, Concurrency: 2, MaxRequests: 3, MaxResponseBytes: 1000}, em)
	defer c.Close()
	Run(context.Background(), c, []string{
		srv.URL + "/", srv.URL + "/redir", srv.URL + "/big",
		"http://169.254.169.254/", "http://localhost:1/", "http://example.com/", "file:///etc/passwd",
		srv.URL + "/over-budget",
	})
	evs := events(&buf)
	var results, blocked, errs int
	for _, e := range evs {
		if e.ContractVersion != contracts.Version || e.JobID != "job1" || e.TraceID != "trace1" {
			t.Fatalf("bad envelope %+v", e)
		}
		switch e.Type {
		case "probe_result":
			results++
			if strings.HasSuffix(e.URL, "/redir") && (e.Status != 302 || !strings.Contains(e.Location, "169.254")) {
				t.Errorf("redirect must be reported, not followed: %+v", e)
			}
			if strings.HasSuffix(e.URL, "/big") && e.ContentLength != 1000 {
				t.Errorf("body cap not applied: %d", e.ContentLength)
			}
			if strings.HasSuffix(e.URL, "/") && e.Status == 200 && e.Title != "Lab Page" && !strings.HasSuffix(e.URL, "/big") {
				t.Errorf("title: %q", e.Title)
			}
		case "blocked":
			blocked++
		case "error":
			errs++
		}
	}
	if results != 3 || blocked != 4 || errs != 1 || hits != 3 || c.Sent() != 3 {
		t.Fatalf("results=%d blocked=%d errs=%d hits=%d sent=%d\n%+v", results, blocked, errs, hits, c.Sent(), evs)
	}
}

func TestDialControlBlocksResolvedLoopbackWithoutLabAllowance(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	var p int
	fmt.Sscan(port, &p)
	// "localhost" is in scope by name, but it resolves to loopback and no lab range is allowed:
	// the name passes URL evaluation and must be stopped by the dialer itself.
	pol, _ := scope.New(contracts.Scope{Rules: []contracts.Rule{{Action: "include", Kind: "domain", Pattern: "localhost", Ports: []int{p}}}})
	var buf bytes.Buffer
	c := NewClient(pol, contracts.Limits{RPS: 500, MaxRequests: 5}, contracts.NewEmitter(&buf, "j", ""))
	defer c.Close()
	Run(context.Background(), c, []string{fmt.Sprintf("http://localhost:%d/", p)})
	evs := events(&buf)
	if hits != 0 || c.Sent() != 0 || len(evs) != 1 || evs[0].Type != "blocked" || evs[0].Reason != "blocked_address" {
		t.Fatalf("hits=%d sent=%d events=%+v", hits, c.Sent(), evs)
	}
}
