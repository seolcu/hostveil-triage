package triage

import (
	"encoding/json"
	"strings"
	"testing"
)

type diffArt struct {
	a    Artifact
	text string
}

// completeEvidence is what every collection records, with nothing failed.
func completeEvidence() map[string]diffArt {
	return map[string]diffArt{
		"passwd":     {Artifact{Kind: "file", Source: "/etc/passwd"}, "root:x:0:0:root:/root:/bin/bash\n"},
		"suid":       {Artifact{Kind: "walk"}, walkHeader + "/usr/bin/sudo\t-rwsr-xr-x\t0\t1\tx\tx\n"},
		"ss":         {Artifact{Kind: "command"}, "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"},
		"lsmod":      {Artifact{Kind: "command"}, "Module Size Used by\next4 1 1\n"},
		"pkg-verify": {Artifact{Kind: "command", Error: "exit status 1"}, "??5??????   /usr/bin/ls\n"},
		"sudoers":    {Artifact{Kind: "file", Source: "/etc/sudoers"}, "root ALL=(ALL) ALL\n"},
	}
}

func diffBundle(t *testing.T, change map[string]diffArt, drop ...string) string {
	t.Helper()
	arts := completeEvidence()
	for name, d := range change {
		arts[name] = d
	}
	for _, name := range drop {
		delete(arts, name)
	}
	dir, m := t.TempDir(), &Manifest{Host: "h"}
	for _, name := range sortedKeys(arts) {
		d := arts[name]
		d.a.Name, d.a.Path = name, "artifacts/"+name
		writeBundleArtifact(t, dir, m, d.a, d.text)
	}
	saveBundleManifest(t, dir, m)
	return dir
}

func mustDiff(t *testing.T, base, curr string) *DiffResult {
	t.Helper()
	d, err := Diff(base, curr)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDiffSaysWhatItCouldNotCompare(t *testing.T) {
	for name, tc := range map[string]struct {
		change   map[string]diffArt
		drop     string
		category string
		reason   string
	}{
		"command missing":   {map[string]diffArt{"ss": {Artifact{Kind: "command", Error: "ss is not installed"}, ""}}, "", "socket", "ss is not installed"},
		"walk cut short":    {map[string]diffArt{"suid": {Artifact{Kind: "walk", Error: "/root: permission denied"}, completeEvidence()["suid"].text}}, "", "suid", "permission denied"},
		"walk without rows": {map[string]diffArt{"suid": {Artifact{Kind: "walk", Error: "interrupted"}, walkHeader}}, "", "suid", "interrupted"},
		"unreadable file":   {map[string]diffArt{"sudoers": {Artifact{Kind: "file", Source: "/etc/sudoers", Error: "permission denied"}, ""}}, "", "persistence", "permission denied"},
		"no package tool":   {map[string]diffArt{"pkg-verify": {Artifact{Kind: "command", Error: "exit status 2"}, ""}}, "", "package", "exit status 2"},
		"not in the bundle": {nil, "lsmod", "kernel-module", "does not have this evidence"},
	} {
		whole, partial := diffBundle(t, nil), diffBundle(t, tc.change, tc.drop)
		for side, d := range map[string]*DiffResult{"baseline": mustDiff(t, partial, whole), "current": mustDiff(t, whole, partial)} {
			if len(d.Changes) != 0 {
				t.Errorf("%s, %s: missing evidence was read as a change: %+v", name, side, d.Changes)
			}
			if len(d.Gaps) != 1 || d.Gaps[0].Bundle != side || d.Gaps[0].Category != tc.category || !strings.Contains(d.Gaps[0].Reason, tc.reason) {
				t.Errorf("%s, %s: gaps = %+v", name, side, d.Gaps)
			}
			if r := DiffReport(d); strings.Contains(r, "No changes since the baseline.") || !strings.Contains(r, tc.reason) {
				t.Errorf("%s, %s: the report hides the gap:\n%s", name, side, r)
			}
		}
	}
}

func TestDiffOfCompleteBundlesHasNoGaps(t *testing.T) {
	capped := map[string]diffArt{"container-ps": {Artifact{Kind: "command", Error: "only the first 30 of 31 running containers were examined"}, "id\tweb\tnginx\tUp\t\n"}}
	d := mustDiff(t, diffBundle(t, capped), diffBundle(t, capped))
	if len(d.Changes) != 0 || len(d.Gaps) != 0 || !strings.Contains(DiffReport(d), "No changes since the baseline.") {
		t.Errorf("changes = %+v, gaps = %+v", d.Changes, d.Gaps)
	}
	if out, err := json.Marshal(d); err != nil || !strings.Contains(string(out), `"gaps":[]`) {
		t.Errorf("JSON = %s, %v", out, err)
	}
}

func TestDiffKeepsChangesBesideAGap(t *testing.T) {
	curr := diffBundle(t, map[string]diffArt{
		"ss":     {Artifact{Kind: "command", Error: "ss is not installed"}, ""},
		"suid":   {Artifact{Kind: "walk", Error: "/root: permission denied"}, completeEvidence()["suid"].text + "/tmp/sh\t-rwsr-xr-x\t0\t1\tx\tx\n"},
		"passwd": {Artifact{Kind: "file", Source: "/etc/passwd"}, "root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/root:/bin/bash\n"},
	})
	d := mustDiff(t, diffBundle(t, nil), curr)
	if d.Counts()[Compromise] != 2 || len(d.Gaps) != 2 {
		t.Errorf("changes = %+v, gaps = %+v", d.Changes, d.Gaps)
	}
}

// A key file the current bundle could not read has not been removed.
func TestDiffDoesNotReportUnreadKeysAsRemoved(t *testing.T) {
	keys := func(a Artifact, text string) map[string]diffArt {
		a.Kind = "file"
		return map[string]diffArt{"authorized_keys": {a, text}}
	}
	base := diffBundle(t, keys(Artifact{Source: "/home/a/.ssh/authorized_keys"}, "ssh-ed25519 AAAA a\n"))
	curr := diffBundle(t, keys(Artifact{Source: "/home/a/.ssh/authorized_keys /root/.ssh/authorized_keys", Error: "/home/a/.ssh: permission denied"}, ""))
	d := mustDiff(t, base, curr)
	if len(d.Changes) != 0 || len(d.Gaps) != 1 || d.Gaps[0].Category != "ssh-key" {
		t.Errorf("changes = %+v, gaps = %+v", d.Changes, d.Gaps)
	}
}
