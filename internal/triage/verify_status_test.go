package triage

import (
	"strings"
	"testing"
)

// These are the exit statuses and messages of dpkg on Debian 11 to 13 and of rpm
// on Fedora, Rocky Linux 9 and AlmaLinux 8.
func TestAPackageCheckThatGaveUpIsAGap(t *testing.T) {
	const partial = "??5?????? c /etc/bash.bashrc\n"
	dpkg, rpm := []string{"dpkg", "--verify"}, []string{"rpm", "-Va"}
	const script = "error: %verify(a-1-1.noarch) scriptlet failed, exit status 1"
	for name, tc := range map[string]struct {
		argv     []string
		err      string
		complete bool
	}{
		"dpkg checked everything":      {dpkg, "", true},
		"dpkg found a change":          {dpkg, "exit status 1", true},
		"dpkg gave up on a package":    {dpkg, "exit status 2: dpkg: error: control file 'md5sums' for package 'util-linux' is missing value", false},
		"dpkg gave up without a word":  {dpkg, "exit status 2", false},
		"dpkg timed out":               {dpkg, "dpkg did not respond within 5m0s", false},
		"rpm found a change":           {rpm, "exit status 1", true},
		"rpm counted the changes":      {rpm, "exit status 2", true},
		"a package's own check failed": {rpm, "exit status 1: " + script, true},
		"rpm could not read":           {rpm, "exit status 1: error: SELECT hnum, blob FROM 'Packages': 11: database disk image is malformed", false},
		"both":                         {rpm, "exit status 1: " + script + " error: rpmdb: BDB0061 PANIC: Invalid argument", false},
	} {
		verify := diffArt{Artifact{Kind: "command", Argv: tc.argv, Error: tc.err}, partial}
		full, tested := diffBundle(t, nil), diffBundle(t, map[string]diffArt{"pkg-verify": verify})
		for side, d := range map[string]*DiffResult{"baseline": mustDiff(t, tested, full), "current": mustDiff(t, full, tested)} {
			if got := len(d.Gaps) == 0; got != tc.complete || len(d.Changes) != 0 {
				t.Errorf("%s, %s: gaps = %+v, changes = %+v", name, side, d.Gaps, d.Changes)
			}
			if !tc.complete && (len(d.Gaps) != 1 || d.Gaps[0].Bundle != side || d.Gaps[0].Reason != tc.err) {
				t.Errorf("%s, %s: gaps = %+v", name, side, d.Gaps)
			}
		}
		res, m, err := Analyze(tested)
		if err != nil {
			t.Fatal(err)
		}
		if got := gapReason(res, collectionGaps["pkg-verify"]) == ""; got != tc.complete {
			t.Errorf("%s: gaps = %+v", name, res.Gaps)
		}
		if got := !strings.Contains(Report(res, m), "Could not collect"); got != tc.complete {
			t.Errorf("%s: the report lists a failed artifact: %v", name, !got)
		}
	}
}

// A replaced program is still reported when the check stopped after it.
func TestAChangeFoundBeforeThePackageCheckGaveUpIsReported(t *testing.T) {
	verify := diffArt{Artifact{Kind: "command", Argv: []string{"dpkg", "--verify"}, Error: "exit status 2: dpkg: error: x"}, "??5??????   /usr/bin/find\n"}
	d := mustDiff(t, diffBundle(t, nil), diffBundle(t, map[string]diffArt{"pkg-verify": verify}))
	if ch := changeOf(d, "/usr/bin/find"); ch == nil || ch.Verdict != Compromise || len(d.Gaps) != 1 {
		t.Errorf("changes = %+v, gaps = %+v", d.Changes, d.Gaps)
	}
}

// Debian 12 ships su as /bin/su, which is /usr/bin/su where /bin is a link.
func TestDiffMatchesAPackagePathInsideAMergedUsr(t *testing.T) {
	const bin = "/usr/bin: permission denied"
	for name, tc := range map[string]struct {
		program, verify, rows string
		older                 bool
	}{
		"content changed":        {program: "/usr/bin/su", verify: "??5??????   /bin/su\n"},
		"the same under /sbin":   {program: "/usr/sbin/x", verify: "??5??????   /sbin/x\n"},
		"another program":        {program: "/usr/bin/su", verify: "??5??????   /bin/sum\n", older: true},
		"outside those":          {program: "/usr/libexec/su", verify: "??5??????   /libexec/su\n", older: true},
		"/bin is a directory":    {program: "/usr/bin/su", verify: "??5??????   /bin/su\n", rows: suidRow("/bin/su", afterBaseline), older: true},
		"only /sbin has setuid":  {program: "/usr/bin/su", verify: "??5??????   /bin/su\n", rows: suidRow("/sbin/y", afterBaseline), older: true},
		"changed, not merged":    {program: "/usr/bin/su", verify: "??5??????   /usr/bin/su\n", rows: suidRow("/bin/su", afterBaseline)},
		"a name in another root": {program: "/usr/bin/su", verify: "??5??????   /bin/su\n", rows: suidRow("/opt/bin/su", afterBaseline)},
	} {
		verify := diffArt{Artifact{Kind: "command", Error: "exit status 1"}, tc.verify}
		reason := bin + "; /usr/sbin: permission denied; /usr/libexec: permission denied"
		d := partialSetuidRows(t, reason, "", tc.program, tc.rows, &verify)
		if older := changeOf(d, tc.program) == nil; older != tc.older {
			t.Errorf("%s: changes = %+v, gaps = %+v", name, d.Changes, d.Gaps)
		}
	}
}
