// Package crawler is a breadth-first, same-policy crawler. It only issues GET requests.
package crawler

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"strings"

	"golang.org/x/net/html"

	"apisec/workers/internal/contracts"
	"apisec/workers/internal/probe"
	"apisec/workers/internal/scope"
)

type item struct {
	url   string
	depth int
	from  string
}

var skipExt = []string{".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff", ".woff2", ".ttf", ".pdf", ".zip", ".mp4", ".webp", ".gz"}

type Link struct {
	URL    string
	Kind   string // link | script | form
	Method string
	Params []string
}

// Extract returns links, scripts and forms from an HTML document. Nothing is executed.
func Extract(body []byte, base string) []Link {
	baseURL, err := url.Parse(base)
	if err != nil {
		return nil
	}
	var out []Link
	var form *Link
	abs := func(v string) string {
		v = strings.TrimSpace(v)
		low := strings.ToLower(v)
		if v == "" || strings.HasPrefix(v, "#") {
			return ""
		}
		for _, p := range []string{"javascript:", "mailto:", "tel:", "data:", "blob:"} {
			if strings.HasPrefix(low, p) {
				return ""
			}
		}
		ref, err := url.Parse(v)
		if err != nil {
			return ""
		}
		return baseURL.ResolveReference(ref).String()
	}
	z := html.NewTokenizer(bytes.NewReader(body))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt == html.EndTagToken {
			if name, _ := z.TagName(); string(name) == "form" && form != nil {
				out = append(out, *form)
				form = nil
			}
			continue
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		name, hasAttr := z.TagName()
		tag := string(name)
		attrs := map[string]string{}
		for hasAttr {
			var k, v []byte
			k, v, hasAttr = z.TagAttr()
			attrs[string(k)] = string(v)
		}
		switch tag {
		case "a", "link", "area":
			if u := abs(attrs["href"]); u != "" {
				out = append(out, Link{URL: u, Kind: "link", Method: "GET"})
			}
		case "iframe", "frame":
			if u := abs(attrs["src"]); u != "" {
				out = append(out, Link{URL: u, Kind: "link", Method: "GET"})
			}
		case "script":
			if u := abs(attrs["src"]); u != "" {
				out = append(out, Link{URL: u, Kind: "script", Method: "GET"})
			}
		case "form":
			action := abs(attrs["action"])
			if action == "" {
				action = base
			}
			m := strings.ToUpper(attrs["method"])
			if m == "" {
				m = "GET"
			}
			form = &Link{URL: action, Kind: "form", Method: m}
		case "input", "select", "textarea":
			if form != nil && attrs["name"] != "" {
				form.Params = append(form.Params, attrs["name"])
			}
		}
	}
	if form != nil {
		out = append(out, *form)
	}
	return out
}

func Run(ctx context.Context, c *probe.Client, targets []string) {
	maxPages := c.Limits.MaxPages
	if maxPages <= 0 {
		maxPages = 200
	}
	queue := make([]item, 0, len(targets))
	for _, t := range targets {
		queue = append(queue, item{t, 0, ""})
	}
	seen := map[string]bool{}
	fetched := 0
	for len(queue) > 0 && fetched < maxPages && ctx.Err() == nil {
		it := queue[0]
		queue = queue[1:]
		u, err := scope.NormalizeURL(it.url)
		if err != nil {
			continue
		}
		key := u.CanonicalWithQuery()
		if seen[key] {
			continue
		}
		seen[key] = true
		if d := c.Policy.Evaluate(u); !d.Allowed {
			c.NoteBlocked(key, d.Reason, d.Detail)
			continue
		}
		lower := strings.ToLower(u.Path)
		static := false
		for _, e := range skipExt {
			if strings.HasSuffix(lower, e) {
				static = true
			}
		}
		if static {
			c.Emit.Emit(contracts.Event{Type: "crawl_url", URL: key, Method: "GET", FoundIn: it.from, LinkKind: "static", Depth: it.depth})
			continue
		}
		res, err := c.Get(ctx, key)
		if errors.Is(err, probe.ErrBudget) {
			break
		}
		if err != nil {
			var be *scope.BlockedError
			if !errors.As(err, &be) && ctx.Err() == nil {
				c.Emit.Emit(contracts.Event{Type: "error", URL: key, Error: err.Error()})
			}
			continue
		}
		fetched++
		kind := "page"
		if strings.Contains(res.ContentType, "javascript") {
			kind = "script"
		}
		c.Emit.Emit(contracts.Event{
			Type: "crawl_url", URL: key, Method: "GET", Status: res.Status, ContentType: res.ContentType,
			FoundIn: it.from, LinkKind: kind, Depth: it.depth, Fetched: true, Location: res.Location,
			ElapsedMS: res.Elapsed.Milliseconds(), RemoteIP: res.RemoteIP, Title: probe.Title(res.Body),
		})
		if res.Location != "" {
			if loc, err := url.Parse(res.Location); err == nil {
				if b, err := url.Parse(key); err == nil {
					queue = append(queue, item{b.ResolveReference(loc).String(), it.depth, key})
				}
			}
		}
		if it.depth >= c.Limits.CrawlDepth || !strings.Contains(res.ContentType, "html") {
			continue
		}
		for _, l := range Extract(res.Body, key) {
			if l.Kind == "form" {
				c.Emit.Emit(contracts.Event{Type: "crawl_url", URL: l.URL, Method: l.Method, FoundIn: key, LinkKind: "form", Depth: it.depth + 1, Params: l.Params})
				continue
			}
			queue = append(queue, item{l.URL, it.depth + 1, key})
		}
	}
}
