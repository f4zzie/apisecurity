// Package procexec supervises one external tool: resource limits, a wall-clock deadline, a
// bounded output stream, and a guaranteed kill of the whole process group.
package procexec

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Tools that APIsec refuses to run under any circumstances.
var forbidden = map[string]bool{"amass": true, "nuclei": true}
var forbiddenRe = regexp.MustCompile(`(?i)(^|[^a-z0-9])(amass|nuclei)([^a-z0-9]|$)`)

func Forbidden(name string) bool {
	base := strings.ToLower(filepath.Base(name))
	for _, ext := range []string{".exe", ".sh", ".py", ".bin"} {
		base = strings.TrimSuffix(base, ext)
	}
	return forbidden[base] || forbiddenRe.MatchString(base)
}

type Options struct {
	Timeout        time.Duration
	MaxOutputBytes int64
	CPUSeconds     uint64
	FileSizeBytes  uint64
	OpenFiles      uint64
}

type Status struct {
	ExitCode        int    `json:"exit_code"`
	TimedOut        bool   `json:"timed_out"`
	OutputTruncated bool   `json:"output_truncated"`
	DurationMS      int64  `json:"duration_ms"`
	Error           string `json:"error,omitempty"`
}

func setLimit(resource int, v uint64) {
	if v > 0 {
		_ = syscall.Setrlimit(resource, &syscall.Rlimit{Cur: v, Max: v})
	}
}

// Run executes argv (never through a shell), copying stdout to out. The supervisor applies
// rlimits to itself first; the child inherits them.
func Run(ctx context.Context, argv []string, opt Options, stdin io.Reader, out io.Writer, errw io.Writer) Status {
	st := Status{ExitCode: -1}
	if len(argv) == 0 {
		st.Error = "empty argv"
		return st
	}
	for i, a := range argv {
		if strings.ContainsRune(a, 0) {
			st.Error = "NUL byte in argument"
			return st
		}
		if (i == 0 || forbidden[strings.ToLower(filepath.Base(a))]) && Forbidden(a) {
			st.Error = fmt.Sprintf("%q is excluded from APIsec by policy", filepath.Base(a))
			return st
		}
	}
	setLimit(syscall.RLIMIT_CPU, opt.CPUSeconds)
	setLimit(syscall.RLIMIT_FSIZE, opt.FileSizeBytes)
	setLimit(syscall.RLIMIT_NOFILE, opt.OpenFiles)
	setLimit(syscall.RLIMIT_CORE, 0)
	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{})

	if opt.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opt.Timeout)
		defer cancel()
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin = stdin
	cmd.Stderr = errw
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		st.Error = err.Error()
		return st
	}
	start := time.Now()
	if err := cmd.Start(); err != nil {
		st.Error = err.Error()
		return st
	}
	kill := func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				kill()
			}
		case <-done:
		}
	}()
	w := bufio.NewWriter(out)
	var written int64
	buf := make([]byte, 32*1024)
	for {
		n, rerr := pipe.Read(buf)
		if n > 0 {
			if opt.MaxOutputBytes > 0 && written+int64(n) > opt.MaxOutputBytes {
				st.OutputTruncated = true
				kill()
				break
			}
			written += int64(n)
			w.Write(buf[:n])
			w.Flush()
		}
		if rerr != nil {
			break
		}
	}
	werr := cmd.Wait()
	close(done)
	st.DurationMS = time.Since(start).Milliseconds()
	st.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
	if cmd.ProcessState != nil {
		st.ExitCode = cmd.ProcessState.ExitCode()
	}
	if werr != nil && st.ExitCode == -1 && !st.TimedOut && !st.OutputTruncated {
		st.Error = werr.Error()
	}
	return st
}

func (s Status) JSON() string {
	b, _ := json.Marshal(map[string]Status{"apisec_exec": s})
	return string(b)
}

func Exit(s Status) {
	fmt.Fprintln(os.Stderr, s.JSON())
	switch {
	case s.TimedOut:
		os.Exit(124)
	case s.Error != "":
		os.Exit(126)
	case s.ExitCode >= 0:
		os.Exit(s.ExitCode)
	}
	os.Exit(1)
}
