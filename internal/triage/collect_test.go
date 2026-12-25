package triage

import (
	"strings"
	"testing"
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
