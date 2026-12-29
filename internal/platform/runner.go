// Package platform is the seam to the host: running commands and reading
// files that another account may control. Triage reaches the OS only through
// it, so tests can script a host.
package platform

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// CommandRunner runs external commands and looks up binaries.
// Implementations must be safe for concurrent use.
type CommandRunner interface {
	// Run executes name with args and returns its stdout. A non-zero exit is
	// an error whose message includes stderr; stdout is returned with it.
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
	// RunCombined is Run with stderr in the returned output, in the order the
	// command wrote them.
	RunCombined(ctx context.Context, name string, args ...string) ([]byte, error)
	// RunStderr is Run that also returns what the command wrote to stderr,
	// whatever its exit status. cut reports that only the start was kept.
	RunStderr(ctx context.Context, name string, args ...string) (stdout, stderr []byte, cut bool, err error)
	// LookPath returns the path of a binary, or an error if there is none.
	LookPath(name string) (string, error)
}

// DefaultRunner is the CommandRunner backed by os/exec. Zero fields take the
// defaults below.
type DefaultRunner struct {
	Timeout   time.Duration // for a caller that set no deadline
	MaxOutput int           // stdout bytes one command may return
}

const (
	defaultTimeout   = 30 * time.Second
	defaultMaxOutput = 128 << 20
	maxStderrBytes   = 1 << 20
	maxStderr        = 200 // runes of stderr kept in an error

	// waitDelay bounds the wait for a pipe that a grandchild still holds open
	// after the command itself was killed.
	waitDelay = 2 * time.Second
)

// Run executes the command as argv, never through a shell.
//
// LC_ALL is pinned to C because the analysis matches English words in command
// output, and sudo keeps the operator's locale. DPKG_COLORS is pinned off,
// because a colour code splits the start of a dpkg warning.
func (r DefaultRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, _, _, err := r.run(ctx, false, name, args...)
	return out, err
}

// RunCombined executes the command as Run does.
func (r DefaultRunner) RunCombined(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, _, _, err := r.run(ctx, true, name, args...)
	return out, err
}

// RunStderr executes the command as Run does.
func (r DefaultRunner) RunStderr(ctx context.Context, name string, args ...string) ([]byte, []byte, bool, error) {
	return r.run(ctx, false, name, args...)
}

func (r DefaultRunner) run(ctx context.Context, combined bool, name string, args ...string) ([]byte, []byte, bool, error) {
	limit := r.Timeout
	if limit <= 0 {
		limit = defaultTimeout
	}
	if d, ok := ctx.Deadline(); ok {
		limit = time.Until(d)
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}
	prog := name
	if !strings.ContainsRune(name, os.PathSeparator) {
		if resolved, err := r.LookPath(name); err == nil {
			prog = resolved
		}
	}
	maxOut := r.MaxOutput
	if maxOut <= 0 {
		maxOut = defaultMaxOutput
	}
	stdout, stderr := &capped{limit: maxOut}, &capped{limit: maxStderrBytes}
	cmd := exec.CommandContext(ctx, prog, args...) //nolint:gosec // G204: the command seam; argv only
	cmd.WaitDelay = waitDelay
	cmd.Env = append(os.Environ(), "LC_ALL=C", "DPKG_COLORS=never")
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if combined {
		cmd.Stderr = stdout // the same writer, so os/exec uses one pipe
	}
	err := cmd.Run()
	// Partial output could parse as a smaller, wrong answer.
	if stdout.overflow {
		return nil, nil, false, fmt.Errorf("%s produced more than %d bytes of output and was not read", name, maxOut)
	}
	return stdout.buf, stderr.buf, stderr.overflow, describe(ctx, name, limit, withStderr(err, stderr.buf))
}

// capped keeps the first limit bytes and remembers whether more arrived. It
// reports full writes, because a short write would kill the command.
type capped struct {
	buf      []byte
	limit    int
	overflow bool
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.limit - len(c.buf); room < len(p) {
		c.overflow = true
		c.buf = append(c.buf, p[:max(room, 0)]...)
	} else {
		c.buf = append(c.buf, p...)
	}
	return len(p), nil
}

// describe replaces the "signal: killed" of a cancelled command.
func describe(ctx context.Context, name string, limit time.Duration, err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("%s did not respond within %s", name, limit.Round(time.Second))
	case errors.Is(ctx.Err(), context.Canceled):
		return fmt.Errorf("%s was interrupted: %w", name, ctx.Err())
	}
	return err
}

func withStderr(err error, captured []byte) error {
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return err
	}
	msg := cleanStderr(captured)
	if msg == "" {
		return err
	}
	return fmt.Errorf("%w: %s", err, msg)
}

// cleanStderr collapses stderr to one line of at most maxStderr runes.
func cleanStderr(b []byte) string {
	msg := strings.Join(strings.Fields(string(b)), " ")
	if r := []rune(msg); len(r) > maxStderr {
		msg = string(r[:maxStderr]) + "…"
	}
	return msg
}

// adminDirs are searched after PATH, because Debian leaves them off a
// non-root user's PATH.
var adminDirs = []string{"/usr/local/sbin", "/usr/sbin", "/sbin"}

// LookPath resolves a binary on PATH, then in the administrative directories.
func (DefaultRunner) LookPath(name string) (string, error) {
	path, err := exec.LookPath(name)
	if err == nil {
		return path, nil
	}
	if strings.ContainsRune(name, os.PathSeparator) {
		return "", err
	}
	for _, dir := range adminDirs {
		candidate := filepath.Join(dir, name)
		if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", err
}

// Has reports whether a binary is available through the runner.
func Has(r CommandRunner, name string) bool {
	_, err := r.LookPath(name)
	return err == nil
}

// DockerReachable reports whether the Docker daemon answers. The client being
// installed does not show that this user may use the socket.
func DockerReachable(ctx context.Context, r CommandRunner) bool {
	if !Has(r, "docker") {
		return false
	}
	_, err := r.Run(ctx, "docker", "version", "--format", "{{.Server.Version}}")
	return err == nil
}

// ExitCode returns the exit status a command's error carries, if any.
func ExitCode(err error) (int, bool) {
	var coded interface{ ExitCode() int }
	if errors.As(err, &coded) {
		return coded.ExitCode(), true
	}
	return 0, false
}

// ShowProperty reads one Key=value line of `systemctl show` style output.
func ShowProperty(out, key string) string {
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && k == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// IsNonLoginShell reports whether a passwd shell field means the account
// cannot start an interactive session. It matches the base name, because the
// directory differs between distributions. An empty field counts as no login.
func IsNonLoginShell(shell string) bool {
	switch filepath.Base(strings.TrimSpace(shell)) {
	case ".", "nologin", "false", "true":
		return true
	}
	return false
}
