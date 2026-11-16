// apisec-goworker is the Go side of APIsec.
//
//	apisec-goworker run            read one JSON request on stdin, write JSONL events on stdout
//	apisec-goworker exec [flags] -- argv...   supervise an external tool
//	apisec-goworker version
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"apisec/workers/internal/contracts"
	"apisec/workers/internal/crawler"
	"apisec/workers/internal/normalize"
	"apisec/workers/internal/probe"
	"apisec/workers/internal/procexec"
	"apisec/workers/internal/scope"
)

const workerVersion = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: apisec-goworker run|exec|version")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		fmt.Printf("apisec-goworker %s contract %s\n", workerVersion, contracts.Version)
	case "run":
		os.Exit(run())
	case "exec":
		execCmd(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		os.Exit(2)
	}
}

func run() int {
	req, err := contracts.ReadRequest(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	em := contracts.NewEmitter(os.Stdout, req.JobID, req.TraceID)
	start := time.Now()
	if req.Kind == "normalize" {
		normalize.Run(em, req.Targets)
		em.Emit(contracts.Event{Type: "summary", DurationMS: time.Since(start).Milliseconds()})
		return 0
	}
	policy, err := scope.New(req.Scope)
	if err != nil {
		em.Emit(contracts.Event{Type: "error", Error: "scope policy rejected: " + err.Error()})
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if req.Limits.TotalTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(req.Limits.TotalTimeout*float64(time.Second)))
		defer cancel()
	}
	client := probe.NewClient(policy, req.Limits, em)
	defer client.Close()
	switch req.Kind {
	case "probe":
		probe.Run(ctx, client, req.Targets)
	case "crawl":
		crawler.Run(ctx, client, req.Targets)
	default:
		em.Emit(contracts.Event{Type: "error", Error: "unknown job kind " + req.Kind})
		return 2
	}
	em.Emit(contracts.Event{
		Type: "summary", RequestsSent: client.Sent(), Blocked: client.BlockedCount(), Errors: client.ErrorCount(),
		DurationMS: time.Since(start).Milliseconds(), Cancelled: ctx.Err() != nil,
	})
	return 0
}

func execCmd(args []string) {
	fs := flag.NewFlagSet("exec", flag.ExitOnError)
	timeout := fs.Duration("timeout", 10*time.Minute, "wall-clock limit")
	maxOut := fs.Int64("max-output", 64<<20, "maximum stdout bytes")
	cpu := fs.Uint64("cpu-seconds", 900, "RLIMIT_CPU")
	fsize := fs.Uint64("file-size", 512<<20, "RLIMIT_FSIZE")
	nofile := fs.Uint64("open-files", 1024, "RLIMIT_NOFILE")
	relayListen := fs.String("relay-listen", "", "loopback address to expose inside the sandbox")
	relayUnix := fs.String("relay-unix", "", "Unix socket of the scope proxy to forward to")
	_ = fs.Parse(args)
	argv := fs.Args()
	if *relayListen != "" {
		ln, err := procexec.Relay(*relayListen, *relayUnix)
		if err != nil {
			fmt.Fprintln(os.Stderr, "relay:", err)
			os.Exit(126)
		}
		defer ln.Close()
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	st := procexec.Run(ctx, argv, procexec.Options{
		Timeout: *timeout, MaxOutputBytes: *maxOut, CPUSeconds: *cpu, FileSizeBytes: *fsize, OpenFiles: *nofile,
	}, os.Stdin, os.Stdout, os.Stderr)
	procexec.Exit(st)
}
