package crawler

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
	"apisec/workers/internal/probe"
	"apisec/workers/internal/scope"
)

func TestExtract(t *testing.T) {
	links := Extract([]byte(`<a href="/a?x=1">a</a><a href="javascript:void(0)">j</a><script src="app.js"></script>
	<form action="/search" method="post"><input name="q"><select name="sort"></select></form><a href="http://other.example/x">o</a>`), "http://h.example/dir/")
	got := map[string]Link{}
	for _, l := range links {
		got[l.URL] = l
	}
	if len(links) != 4 || got["http://h.example/dir/app.js"].Kind != "script" || got["http://h.example/search"].Method != "POST" ||
		strings.Join(got["http://h.example/search"].Params, ",") != "q,sort" {
		t.Fatalf("%+v", links)
	}
}

func TestCrawlStaysInScope(t *testing.T) {
	seen := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen[r.URL.Path]++
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/p1">1</a><a href="http://169.254.169.254/x">m</a><a href="http://out.invalid/">o</a><a href="/img.png">i</a>`)
		case "/p1":
			fmt.Fprint(w, `<a href="/p2">2</a><a href="/">home</a>`)
		case "/p2":
			fmt.Fprint(w, `<a href="/p3">3</a>`)
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	var p int
	fmt.Sscan(port, &p)
	pol, _ := scope.New(contracts.Scope{
		Rules:             []contracts.Rule{{Action: "include", Kind: "cidr", Pattern: "127.0.0.1/32", Ports: []int{p}}},
		AllowPrivateCIDRs: []string{"127.0.0.1/32"},
	})
	var buf bytes.Buffer
	c := probe.NewClient(pol, contracts.Limits{RPS: 500, MaxRequests: 50, CrawlDepth: 2}, contracts.NewEmitter(&buf, "j", ""))
	defer c.Close()
	Run(context.Background(), c, []string{srv.URL + "/"})
	var blocked, fetched int
	sc := bufio.NewScanner(&buf)
	for sc.Scan() {
		var e contracts.Event
		json.Unmarshal(sc.Bytes(), &e)
		if e.Type == "blocked" {
			blocked++
		}
		if e.Type == "crawl_url" && e.Fetched {
			fetched++
		}
	}
	if blocked != 2 || fetched != 3 || seen["/p3"] != 0 || seen["/img.png"] != 0 || seen["/"] != 1 {
		t.Fatalf("blocked=%d fetched=%d seen=%v", blocked, fetched, seen)
	}
}
