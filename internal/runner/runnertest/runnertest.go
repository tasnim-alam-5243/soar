// Package runnertest starts the real Python runner (runner/python/.venv) for tests.
package runnertest

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/yourorg/soar/internal/runner"
)

// repo is the repository root, found from this file's location.
func repo() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
}

// Start launches the runner with the repository's integration packages and returns a
// client. The test is skipped when the virtualenv is missing (`make runner-venv`).
func Start(t *testing.T) *runner.Client {
	t.Helper()
	root := filepath.Join(repo(), "runner", "python")
	py := filepath.Join(root, ".venv", "bin", "python")
	if _, err := os.Stat(py); err != nil {
		t.Skip("runner virtualenv not found; run `make runner-venv` to enable this test")
	}
	cmd := exec.Command(py, "-m", "soar_runner.server", "--listen", "127.0.0.1:0",
		"--integrations", filepath.Join(repo(), "integrations"), "--scripts", t.TempDir(), "--workers", "2")
	cmd.Dir = root
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	ready := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if p, ok := strings.CutPrefix(sc.Text(), "READY "); ok {
				ready <- p
				return
			}
		}
	}()
	select {
	case port := <-ready:
		c, err := runner.Dial("127.0.0.1:"+port, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	case <-time.After(20 * time.Second):
		t.Fatal("runner did not start")
	}
	return nil
}
