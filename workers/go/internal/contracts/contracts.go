// Package contracts defines the versioned JSONL messages exchanged with the Python engine.
// The JSON Schemas in workers/contracts are the source of truth; contract tests on both sides
// validate against them.
package contracts

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
)

const Version = "1.0"

type Rule struct {
	ID      string `json:"id"`
	Action  string `json:"action"`
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Ports   []int  `json:"ports"`
	AnyPort bool   `json:"any_port"`
}

type Scope struct {
	Rules             []Rule   `json:"rules"`
	AllowPrivateCIDRs []string `json:"allow_private_cidrs"`
	DefaultPorts      []int    `json:"default_ports"`
}

type Limits struct {
	RPS              float64 `json:"rps"`
	Concurrency      int     `json:"concurrency"`
	MaxRequests      int     `json:"max_requests"`
	MaxResponseBytes int64   `json:"max_response_bytes"`
	ConnectTimeout   float64 `json:"connect_timeout"`
	ReadTimeout      float64 `json:"read_timeout"`
	TotalTimeout     float64 `json:"total_timeout"`
	CrawlDepth       int     `json:"crawl_depth"`
	MaxPages         int     `json:"max_pages"`
}

type Request struct {
	ContractVersion string   `json:"contract_version"`
	JobID           string   `json:"job_id"`
	Kind            string   `json:"kind"`
	TraceID         string   `json:"trace_id,omitempty"`
	Scope           Scope    `json:"scope"`
	Limits          Limits   `json:"limits"`
	Targets         []string `json:"targets"`
}

// Event is one output line. Type selects which optional fields are meaningful.
type Event struct {
	ContractVersion string `json:"contract_version"`
	JobID           string `json:"job_id"`
	Type            string `json:"type"`
	TraceID         string `json:"trace_id,omitempty"`

	URL           string   `json:"url,omitempty"`
	Method        string   `json:"method,omitempty"`
	Status        int      `json:"status,omitempty"`
	ContentType   string   `json:"content_type,omitempty"`
	ContentLength int64    `json:"content_length,omitempty"`
	BodySHA256    string   `json:"body_sha256,omitempty"`
	Title         string   `json:"title,omitempty"`
	Server        string   `json:"server,omitempty"`
	ElapsedMS     int64    `json:"elapsed_ms,omitempty"`
	RemoteIP      string   `json:"remote_ip,omitempty"`
	Location      string   `json:"location,omitempty"`
	FoundIn       string   `json:"found_in,omitempty"`
	LinkKind      string   `json:"link_kind,omitempty"`
	Depth         int      `json:"depth,omitempty"`
	Fetched       bool     `json:"fetched,omitempty"`
	Params        []string `json:"params,omitempty"`

	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
	Error  string `json:"error,omitempty"`

	Input     string `json:"input,omitempty"`
	OK        *bool  `json:"ok,omitempty"`
	Canonical string `json:"canonical,omitempty"`

	RequestsSent int   `json:"requests_sent,omitempty"`
	Blocked      int   `json:"blocked,omitempty"`
	Errors       int   `json:"errors,omitempty"`
	DurationMS   int64 `json:"duration_ms,omitempty"`
	Cancelled    bool  `json:"cancelled,omitempty"`
}

func ReadRequest(r io.Reader) (*Request, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	dec := json.NewDecoder(io.LimitReader(br, 64<<20))
	dec.DisallowUnknownFields()
	var req Request
	if err := dec.Decode(&req); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}
	if major(req.ContractVersion) != major(Version) {
		return nil, fmt.Errorf("unsupported contract_version %q (worker speaks %s)", req.ContractVersion, Version)
	}
	if req.JobID == "" {
		return nil, fmt.Errorf("job_id is required")
	}
	return &req, nil
}

func major(v string) string { return strings.SplitN(v, ".", 2)[0] }

// Emitter writes events as JSON lines; safe for concurrent use.
type Emitter struct {
	mu    sync.Mutex
	w     *bufio.Writer
	job   string
	trace string
}

func NewEmitter(w io.Writer, jobID, traceID string) *Emitter {
	return &Emitter{w: bufio.NewWriter(w), job: jobID, trace: traceID}
}

func (e *Emitter) Emit(ev Event) {
	ev.ContractVersion = Version
	ev.JobID = e.job
	ev.TraceID = e.trace
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.w.Write(b)
	e.w.WriteByte('\n')
	e.w.Flush()
}
