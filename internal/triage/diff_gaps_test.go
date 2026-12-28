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
		"pkg-verify": {Artifact{Kind: "command", Error: "exit status 1"}, "??5?????? c /etc/ssh/sshd_config\n"},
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

func changeOf(d *DiffResult, subject string) *DiffChange {
	for i := range d.Changes {
		if d.Changes[i].Subject == subject {
			return &d.Changes[i]
		}
	}
	return nil
}

// A walk records an error for every mount it does not enter, so an empty listing
// with an error can still be the whole answer.
func TestDiffReportsANewSetuidProgramWhenTheBaselineListingHadNone(t *testing.T) {
	base := diffBundle(t, map[string]diffArt{"suid": {Artifact{Kind: "walk", Error: "/srv/data: another filesystem, not walked"}, walkHeader}})
	curr := diffBundle(t, map[string]diffArt{"suid": {Artifact{Kind: "walk", Error: "/srv/data: another filesystem, not walked"}, walkHeader + "/usr/bin/rsh\t-rwsr-xr-x\t0\t1\tx\tx\n"}})
	d := mustDiff(t, base, curr)
	ch := changeOf(d, "/usr/bin/rsh")
	if ch == nil || ch.Verdict != Compromise || !strings.Contains(ch.Detail, "The baseline is incomplete") {
		t.Errorf("changes = %+v", d.Changes)
	}
	if len(d.Gaps) != 2 {
		t.Errorf("gaps = %+v", d.Gaps)
	}
}

func TestDiffReportsWhatIsACompromiseWithoutABaseline(t *testing.T) {
	failed := func(kind string) diffArt { return diffArt{Artifact{Kind: kind, Error: "timed out"}, ""} }
	base := diffBundle(t, map[string]diffArt{
		"passwd": failed("file"), "preload": failed("file"), "suid": failed("walk"),
		"ss": failed("command"), "pkg-verify": failed("command"),
	})
	curr := diffBundle(t, map[string]diffArt{
		"passwd":     {Artifact{Kind: "file"}, "root:x:0:0::/root:/bin/sh\nbob:x:1000:1000::/home/bob:/bin/sh\ntoor:x:0:0::/root:/bin/sh\n"},
		"preload":    {Artifact{Kind: "file"}, "/tmp/x.so\n"},
		"pkg-verify": {Artifact{Kind: "command", Error: "exit status 1"}, "??5??????   /usr/sbin/sshd\n"},
		"suid":       {Artifact{Kind: "walk"}, walkHeader + "/usr/bin/sudo\tx\n/usr/bin/rsh\tx\n/usr/bin/unknown\tx\n/tmp/sh\tx\n"},
		"pkg-owner":  {Artifact{Kind: "command"}, "/usr/bin/sudo\tsudo\n/usr/bin/rsh\t-\n"},
	})
	d := mustDiff(t, base, curr)
	want := []string{"toor", "/etc/ld.so.preload", "/usr/sbin/sshd", "/usr/bin/rsh", "/tmp/sh"}
	for _, s := range want {
		if ch := changeOf(d, s); ch == nil || ch.Verdict != Compromise {
			t.Errorf("%s is not reported as a compromise: %+v", s, d.Changes)
		}
	}
	if len(d.Changes) != len(want) {
		t.Errorf("changes = %+v, want only %v", d.Changes, want)
	}
	r := DiffReport(d)
	for _, s := range []string{"root", "bob", "/usr/bin/sudo", "/usr/bin/unknown", "tcp 0.0.0.0:22"} {
		if !strings.Contains(r, "in the current bundle: `"+s+"`") {
			t.Errorf("the report does not list %s as uncompared:\n%s", s, r)
		}
	}
}

func TestDiffSaysWhenTheContainerListingIsGone(t *testing.T) {
	with := diffBundle(t, map[string]diffArt{"container-ps": {Artifact{Kind: "command"}, "id\tweb\tnginx\tUp\t\n"}})
	without := diffBundle(t, nil)
	if d := mustDiff(t, with, without); len(d.Gaps) != 1 || d.Gaps[0].Category != "container" || d.Gaps[0].Bundle != "current" {
		t.Errorf("gaps = %+v", d.Gaps)
	}
	if d := mustDiff(t, without, without); len(d.Gaps) != 0 {
		t.Errorf("a host without containers has gaps: %+v", d.Gaps)
	}
	if d := mustDiff(t, without, with); len(d.Gaps) != 0 || changeOf(d, "web") == nil {
		t.Errorf("changes = %+v, gaps = %+v", d.Changes, d.Gaps)
	}
}

// Keys the baseline could not read are shown, and a file under a directory it
// could not read is marked as uncertain.
func TestDiffMarksKeysAnIncompleteBaselineCannotSettle(t *testing.T) {
	const src = "/home/a/.ssh/authorized_keys"
	curr := diffBundle(t, map[string]diffArt{"authorized_keys": {Artifact{Kind: "file", Source: src}, "ssh-ed25519 AAAA a\n"}})
	d := mustDiff(t, diffBundle(t, map[string]diffArt{"authorized_keys": {Artifact{Kind: "file", Source: src, Error: "input/output error"}, ""}}), curr)
	if len(d.Changes) != 0 || !strings.Contains(DiffReport(d), "in the current bundle: `ssh-ed25519 AAAA a`") {
		t.Errorf("changes = %+v, gaps = %+v", d.Changes, d.Gaps)
	}
	d = mustDiff(t, diffBundle(t, map[string]diffArt{"authorized_keys": {Artifact{Kind: "file", Source: src + " /root/.ssh/authorized_keys", Error: "/home/a/.ssh: permission denied"}, ""}}), curr)
	if ch := changeOf(d, src); ch == nil || !strings.Contains(ch.Detail, "The baseline is incomplete") {
		t.Errorf("changes = %+v", d.Changes)
	}
}
