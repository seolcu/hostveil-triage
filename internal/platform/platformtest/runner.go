// Package platformtest scripts the host triage is tested against.
package platformtest

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// Runner is a platform.CommandRunner that answers from a script. Every binary
// exists, and a command that was not scripted fails.
type Runner struct {
	outputs map[string]string
	errs    map[string]error
}

// New returns a runner with nothing scripted.
func New() *Runner {
	return &Runner{outputs: map[string]string{}, errs: map[string]error{}}
}

// Script makes argv print out.
func (r *Runner) Script(out string, argv ...string) *Runner {
	r.outputs[strings.Join(argv, " ")] = out
	return r
}

// Fail makes argv return err, along with any output scripted for it.
func (r *Runner) Fail(err error, argv ...string) *Runner {
	r.errs[strings.Join(argv, " ")] = err
	return r
}

// LookPath finds every binary.
func (r *Runner) LookPath(name string) (string, error) { return "/usr/bin/" + name, nil }

// Run answers from the script.
func (r *Runner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	k := strings.Join(append([]string{name}, args...), " ")
	out, scripted := r.outputs[k]
	if err := r.errs[k]; err != nil {
		return []byte(out), err
	}
	if !scripted {
		return nil, errors.New("platformtest: no output scripted for: " + k)
	}
	return []byte(out), nil
}

// RunCombined answers from the same script as Run.
func (r *Runner) RunCombined(ctx context.Context, name string, args ...string) ([]byte, error) {
	return r.Run(ctx, name, args...)
}

// RunStderr answers from the same script as Run. What a scripted error says after
// its exit status is what the command wrote to stderr.
func (r *Runner) RunStderr(ctx context.Context, name string, args ...string) ([]byte, []byte, bool, error) {
	out, err := r.Run(ctx, name, args...)
	var stderr []byte
	var status ExitStatus
	if errors.As(err, &status) {
		if _, text, ok := strings.Cut(err.Error(), status.Error()+": "); ok {
			stderr = []byte(text + "\n")
		}
	}
	return out, stderr, false, err
}

// ExitStatus is an error carrying an exit status, as a failed command's does.
type ExitStatus int

func (e ExitStatus) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// ExitCode is what platform.ExitCode reads.
func (e ExitStatus) ExitCode() int { return int(e) }
