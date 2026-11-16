package procexec

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestForbiddenToolsRefused(t *testing.T) {
	for _, name := range []string{"amass", "/usr/bin/nuclei", "Nuclei.exe", "amass-v4", "./tools/nuclei.sh"} {
		if !Forbidden(name) {
			t.Errorf("%s should be forbidden", name)
		}
		var out, errb bytes.Buffer
		st := Run(context.Background(), []string{name, "-version"}, Options{}, nil, &out, &errb)
		if !strings.Contains(st.Error, "excluded") {
			t.Errorf("%s was not refused: %+v", name, st)
		}
	}
	if Forbidden("katana") || Forbidden("ffuf") {
		t.Error("allowed tools flagged")
	}
	st := Run(context.Background(), []string{"env", "nuclei"}, Options{}, nil, &bytes.Buffer{}, &bytes.Buffer{})
	if !strings.Contains(st.Error, "excluded") {
		t.Errorf("delegation to a forbidden tool was not refused: %+v", st)
	}
}

func TestRunTimeoutOutputCapAndNoShell(t *testing.T) {
	var out, errb bytes.Buffer
	st := Run(context.Background(), []string{"echo", "$(id); `id` | cat /etc/passwd"}, Options{Timeout: 5 * time.Second}, nil, &out, &errb)
	if st.ExitCode != 0 || strings.TrimSpace(out.String()) != "$(id); `id` | cat /etc/passwd" {
		t.Fatalf("metacharacters must be inert: %q %+v", out.String(), st)
	}
	out.Reset()
	st = Run(context.Background(), []string{"sleep", "30"}, Options{Timeout: 300 * time.Millisecond}, nil, &out, &errb)
	if !st.TimedOut || st.DurationMS > 5000 {
		t.Fatalf("timeout not enforced: %+v", st)
	}
	out.Reset()
	st = Run(context.Background(), []string{"yes"}, Options{Timeout: 10 * time.Second, MaxOutputBytes: 4096}, nil, &out, &errb)
	if !st.OutputTruncated || out.Len() > 4096 {
		t.Fatalf("output cap not enforced: %d %+v", out.Len(), st)
	}
}

func TestRelayForwardsToUnixSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "p.sock")
	up, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		c, _ := up.Accept()
		line, _ := bufio.NewReader(c).ReadString('\n')
		c.Write([]byte("echo:" + line))
		c.Close()
	}()
	ln, err := Relay("127.0.0.1:0", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("hello\n"))
	got, _ := bufio.NewReader(c).ReadString('\n')
	if got != "echo:hello\n" {
		t.Fatalf("got %q", got)
	}
}
