package triage

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/seolcu/hostveil-triage/internal/platform/platformtest"
)

func TestReportListsCommandsThatGaveNoAnswer(t *testing.T) {
	m := &Manifest{Artifacts: []Artifact{
		{Path: "artifacts/ps.txt", Kind: "command", Error: "ps did not respond within 10m0s", Size: 40},
		{Path: "artifacts/ss.txt", Kind: "command", Error: "ss is not installed"},
		{Path: "artifacts/auditctl.txt", Kind: "command", Error: "exit status 1: Operation not permitted"},
		{Path: "artifacts/verify.txt", Kind: "command", Error: "exit status 1", Size: 40},
	}}
	got := Report(&Result{}, m)
	for _, want := range []string{"ps.txt: ps did not respond", "ss.txt: ss is not installed", "auditctl.txt: exit status 1"} {
		if !strings.Contains(got, want) {
			t.Errorf("report does not say %q", want)
		}
	}
	if strings.Contains(got, "verify.txt") {
		t.Error("a verification that found differences is listed as a failure")
	}
}

func containerCollector(t *testing.T, r *platformtest.Runner) *collector {
	return &collector{out: t.TempDir(), opts: Options{Runner: r, Now: func() time.Time { return testNow }}}
}

func artifactError(c *collector, name string) string {
	for _, a := range c.artifacts {
		if a.Name == name {
			return a.Error
		}
	}
	return "no artifact"
}

const dockerPs = "docker ps --no-trunc --format {{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"

func TestContainersThatWereNotExaminedAreErrors(t *testing.T) {
	c := containerCollector(t, platformtest.New())
	c.collectContainersVolatile(context.Background(), "")
	if got := artifactError(c, "container-ps"); !strings.Contains(got, "did not answer") {
		t.Errorf("unreachable runtime: %q", got)
	}

	r := platformtest.New().Script("1\tweb\tnginx\tUp\t\n", dockerPs)
	c = containerCollector(t, r)
	c.collectContainersVolatile(context.Background(), "docker")
	for _, name := range []string{"container-diff", "container-top"} {
		if got := artifactError(c, name); !strings.Contains(got, "web: ") {
			t.Errorf("%s: %q", name, got)
		}
	}

	var ps strings.Builder
	for i := range maxContainers + 1 {
		fmt.Fprintf(&ps, "%d\tc%d\tnginx\tUp\t\n", i, i)
	}
	c = containerCollector(t, platformtest.New().Script(ps.String(), dockerPs))
	c.collectContainersVolatile(context.Background(), "docker")
	if got := artifactError(c, "container-ps"); !strings.Contains(got, "first 30 of 31") {
		t.Errorf("container limit: %q", got)
	}
}
