package platform

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// os/exec leaves stderr on the ExitError, so the error text alone would say only
// "exit status 1".
func TestRunSurfacesStderr(t *testing.T) {
	_, err := DefaultRunner{}.Run(context.Background(), "sh", "-c", "echo 'permission denied' >&2; exit 1")
	if err == nil {
		t.Fatal("expected an error from a non-zero exit")
	}
	if !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("stderr not surfaced in error: %q", err)
	}
	if !strings.Contains(err.Error(), "exit status 1") {
		t.Errorf("original exit error not preserved: %q", err)
	}
}

// These errors are written to the bundle, so a command that prints a megabyte to
// stderr must not bring all of it.
func TestRunTruncatesStderr(t *testing.T) {
	_, err := DefaultRunner{}.Run(context.Background(), "sh", "-c", "head -c 5000 /dev/zero | tr '\\0' 'x' >&2; exit 1")
	if err == nil {
		t.Fatal("expected an error from a non-zero exit")
	}
	if n := utf8.RuneCountInString(err.Error()); n > maxStderr+80 {
		t.Errorf("error message not truncated: %d runes", n)
	}
}

// Truncation is by rune, so a non-ASCII message never ends in a broken sequence.
func TestCleanStderrTruncatesOnRuneBoundary(t *testing.T) {
	got := cleanStderr([]byte(strings.Repeat("가", maxStderr*2)))
	if !utf8.ValidString(got) {
		t.Errorf("truncation split a rune: %q", got)
	}
}

// The report prints an error on one line.
func TestCleanStderrCollapsesToOneLine(t *testing.T) {
	got := cleanStderr([]byte("first line\nsecond line\n\n  third  \n"))
	if want := "first line second line third"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// A command that succeeds, and one that fails silently, must be unchanged.
func TestRunLeavesOtherErrorsAlone(t *testing.T) {
	out, err := DefaultRunner{}.Run(context.Background(), "sh", "-c", "echo hello")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.TrimSpace(string(out)) != "hello" {
		t.Errorf("got %q, want %q", out, "hello")
	}

	if _, err := (DefaultRunner{}).Run(context.Background(), "sh", "-c", "exit 3"); err == nil {
		t.Fatal("expected an error from a non-zero exit")
	} else if err.Error() != "exit status 3" {
		t.Errorf("empty stderr should leave the error untouched, got %q", err)
	}
}

// A command whose caller set no deadline, such as one asking a hung Docker daemon,
// must still end.
func TestRunBoundsACommandThatNeverReturns(t *testing.T) {
	r := DefaultRunner{Timeout: 200 * time.Millisecond}
	start := time.Now()
	_, err := r.Run(context.Background(), "sleep", "30")
	if err == nil {
		t.Fatal("a command past the timeout must be an error")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("Run took %v; the timeout did not bound it", elapsed)
	}
	if !strings.Contains(err.Error(), "did not respond within") {
		t.Errorf("the error must say the command timed out, got %q", err)
	}
	if !strings.Contains(err.Error(), "sleep") {
		t.Errorf("the error must name the command, got %q", err)
	}
}

// The caller's own deadline wins: verifying packages takes minutes.
func TestCallerDeadlineOverridesTheDefault(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	// A default far longer than the caller's: the caller's must be the one
	// that fires.
	r := DefaultRunner{Timeout: time.Hour}
	start := time.Now()
	if _, err := r.Run(ctx, "sleep", "30"); err == nil {
		t.Fatal("expected the caller's deadline to fire")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("Run took %v; the caller's deadline was ignored", elapsed)
	}
}

// A grandchild can hold the stdout pipe open after the command is killed, as
// `docker compose` does. WaitDelay keeps Wait from blocking on it.
func TestRunDoesNotWaitOnALingeringGrandchild(t *testing.T) {
	r := DefaultRunner{Timeout: 200 * time.Millisecond}
	done := make(chan struct{})
	go func() {
		// The child exits immediately; the grandchild keeps the inherited
		// stdout open for far longer than the test may run.
		_, _ = r.Run(context.Background(), "sh", "-c", "sleep 30 & exit 0")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("Run blocked on a grandchild holding the output pipe")
	}
}

// Cancellation comes from the user and a timeout from the host, so the messages
// differ.
func TestCancelledCommandSaysSo(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	_, err := DefaultRunner{}.Run(ctx, "sleep", "30")
	if err == nil {
		t.Fatal("expected an error from a cancelled command")
	}
	if !strings.Contains(err.Error(), "interrupted") {
		t.Errorf("a cancelled command must not read as a timeout, got %q", err)
	}
}

// sudo keeps LANG and LC_*, and the analysis matches English words in command
// output. gettext reads LANGUAGE before LANG but ignores it when the locale is C,
// so LC_ALL=C is enough.
func TestRunPinsTheLocaleSoParsersReadEnglish(t *testing.T) {
	out, err := DefaultRunner{}.Run(context.Background(), "sh", "-c", "echo \"[$LC_ALL]\"")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(out)); got != "[C]" {
		t.Errorf("LC_ALL in the command's environment = %s, want [C]", got)
	}
}

// Commands need PATH, and DOCKER_HOST to reach a remote daemon.
func TestRunKeepsTheRestOfTheEnvironment(t *testing.T) {
	t.Setenv("HOSTVEIL_ENV_PROBE", "kept")
	out, err := DefaultRunner{}.Run(context.Background(), "sh", "-c", "echo \"$HOSTVEIL_ENV_PROBE:${PATH:+has-path}\"")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(out)); got != "kept:has-path" {
		t.Errorf("environment = %q, want the caller's variables intact", got)
	}
}

func TestRunCombinedKeepsStderrInOrder(t *testing.T) {
	out, err := DefaultRunner{}.RunCombined(context.Background(), "sh", "-c", "echo a; echo b >&2; echo c; exit 1")
	if code, ok := ExitCode(err); !ok || code != 1 {
		t.Errorf("exit status lost: %v", err)
	}
	if got, want := string(out), "a\nb\nc\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// A package check exits 0 while saying on stderr what it skipped.
func TestRunStderrKeepsStderrOfASuccessfulCommand(t *testing.T) {
	out, errs, cut, err := DefaultRunner{}.RunStderr(context.Background(), "sh", "-c", "echo a; echo b >&2")
	if string(out) != "a\n" || string(errs) != "b\n" || cut || err != nil {
		t.Errorf("out = %q, errs = %q, cut = %v, err = %v", out, errs, cut, err)
	}
	_, errs, cut, err = DefaultRunner{}.RunStderr(context.Background(), "head", "-c", "2000000", "/dev/zero")
	if len(errs) != 0 || cut || err != nil {
		t.Errorf("errs = %d bytes, cut = %v, err = %v", len(errs), cut, err)
	}
	_, errs, cut, err = DefaultRunner{}.RunStderr(context.Background(), "sh", "-c", "head -c 2000000 /dev/zero >&2")
	if len(errs) != maxStderrBytes || !cut || err != nil {
		t.Errorf("errs = %d bytes, cut = %v, err = %v", len(errs), cut, err)
	}
}

// A coloured warning from dpkg would not be recognised.
func TestRunPinsDpkgColoursOff(t *testing.T) {
	t.Setenv("DPKG_COLORS", "always")
	out, err := DefaultRunner{}.Run(context.Background(), "sh", "-c", `echo "$DPKG_COLORS"`)
	if string(out) != "never\n" || err != nil {
		t.Errorf("out = %q, err = %v", out, err)
	}
}
