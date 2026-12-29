package triage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func suidRow(p, ctime string) string {
	return p + "\t-rwsr-xr-x\t0\t1\t2026-01-01T00:00:00Z\t" + ctime + "\n"
}

const beforeBaseline, afterBaseline = "2026-01-01T09:00:00+09:00", "2026-12-20T00:00:00Z"

func suidListing(reason string, rows ...string) diffArt {
	return diffArt{Artifact{Kind: "walk", Error: reason}, walkHeader + strings.Join(rows, "")}
}

// startedAt sets when a bundle was collected.
func startedAt(t *testing.T, dir string, at time.Time) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	m.StartedUTC = at
	saveBundleManifest(t, dir, &m)
	return dir
}

// A tab or carriage return is escaped now, and v1.0.1 wrote it as it was.
func TestDiffKeepsWhitespaceInSetuidPaths(t *testing.T) {
	sudo := suidRow("/usr/bin/sudo", beforeBaseline)
	base := diffBundle(t, map[string]diffArt{"suid": suidListing("", sudo)})
	for listed, want := range map[string]string{
		"/usr/bin/sudo ":      "/usr/bin/sudo ",
		"/usr/bin/sudo\u00a0": "/usr/bin/sudo\u00a0",
		"/usr/bin/sudo\v":     "/usr/bin/sudo\v",
		`/usr/bin/sudo\t`:     `/usr/bin/sudo\t`,
		"/usr/bin/sudo\t":     `/usr/bin/sudo\t`,
		"/usr/bin/sudo\tx":    `/usr/bin/sudo\tx`,
		"/usr/bin/sudo\r":     `/usr/bin/sudo\r`,
	} {
		curr := diffBundle(t, map[string]diffArt{"suid": suidListing("", sudo, suidRow(listed, afterBaseline))})
		d := mustDiff(t, base, curr)
		if ch := changeOf(d, want); ch == nil || ch.Verdict != Compromise || len(d.Changes) != 1 {
			t.Errorf("%q: changes = %+v", listed, d.Changes)
		}
		if d := mustDiff(t, curr, curr); len(d.Changes) != 0 {
			t.Errorf("%q: a bundle differs from itself: %+v", listed, d.Changes)
		}
	}
}

func TestDiffReadsSetuidListingsWithCRLFAndBlankLines(t *testing.T) {
	sudo := suidRow("/usr/bin/sudo", beforeBaseline)
	base := diffBundle(t, map[string]diffArt{"suid": suidListing("", sudo)})
	text := strings.ReplaceAll(walkHeader+sudo+"\n \n", "\n", "\r\n")
	curr := diffBundle(t, map[string]diffArt{"suid": {Artifact{Kind: "walk"}, text}})
	if d := mustDiff(t, base, curr); len(d.Changes) != 0 {
		t.Errorf("changes = %+v", d.Changes)
	}
}

func TestDiffKeepsSpacesInVerifiedPaths(t *testing.T) {
	const older, newer = "/usr/lib/app/a one.so", "/usr/lib/app/a two.so"
	verify := func(paths ...string) string {
		return diffBundle(t, map[string]diffArt{"pkg-verify": {Artifact{Kind: "command", Error: "exit status 1"}, "??5??????   " + strings.Join(paths, "\n??5??????   ") + "\n"}})
	}
	d := mustDiff(t, verify(older), verify(older, newer))
	if ch := changeOf(d, newer); ch == nil || ch.Verdict != Compromise || len(d.Changes) != 1 {
		t.Errorf("changes = %+v", d.Changes)
	}
	if d := mustDiff(t, verify(older), verify(older+"\r")); len(d.Changes) != 0 {
		t.Errorf("a line ending was read as part of the path: %+v", d.Changes)
	}
}

// The loader separates names by spaces, tabs, newlines and colons only.
func TestDiffKeepsOtherWhitespaceInPreloadPaths(t *testing.T) {
	preload := func(text string) string {
		return diffBundle(t, map[string]diffArt{"preload": {Artifact{Kind: "file", Source: "/etc/ld.so.preload"}, text}})
	}
	base := preload("/usr/lib/a.so\n")
	for _, text := range []string{"/usr/lib/a.so\u00a0\n", "/usr/lib/a.so\v\n"} {
		if d := mustDiff(t, base, preload(text)); d.Counts()[Compromise] != 1 {
			t.Errorf("%q: changes = %+v", text, d.Changes)
		}
	}
	if d := mustDiff(t, base, preload("\n /usr/lib/a.so \t\n\n")); len(d.Changes) != 0 {
		t.Errorf("changes = %+v", d.Changes)
	}
}

// Only a program that was setuid before a baseline that did not reach it is
// left out of the changes.
func TestDiffDoesNotReportOlderPackagedSetuidThatThePartialBaselineMissed(t *testing.T) {
	const su, mount = "/usr/bin/su", "/srv/data: another filesystem, not walked"
	baseline := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		reason, ctime, owner, verify string
		older                        bool
	}{
		"interrupted":                  {reason: "interrupted; the listing is incomplete", older: true},
		"entry limit":                  {reason: "stopped after 400000 entries; the listing is incomplete", older: true},
		"directory not read":           {reason: mount + "; /usr/bin: permission denied; /var/spool/x: permission denied", older: true},
		"root not read":                {reason: "/usr: input/output error", older: true},
		"changed after the baseline":   {reason: "/usr/bin: permission denied", ctime: afterBaseline},
		"changed as the baseline ran":  {reason: "/usr/bin: permission denied", ctime: "2026-12-01T00:00:00Z"},
		"unreadable time":              {reason: "/usr/bin: permission denied", ctime: "x"},
		"no package owns it":           {reason: "/usr/bin: permission denied", owner: su + "\t-\n"},
		"owner unknown":                {reason: "/usr/bin: permission denied", owner: "/usr/bin/sudo\tsudo\n"},
		"owner of a longer name":       {reason: "/usr/bin: permission denied", owner: su + "\tx\t-\n"},
		"mode is not the package's":    {reason: "/usr/bin: permission denied", verify: ".M.......    " + su + "\n"},
		"content is not the package's": {reason: "/usr/bin: permission denied", verify: "??5??????   " + su + "\n"},
		"only another directory":       {reason: mount},
		"a directory with that prefix": {reason: "/usr/bin/s: permission denied; /x/usr/bin: permission denied"},
		"complete baseline":            {},
	} {
		if tc.ctime == "" {
			tc.ctime = beforeBaseline
		}
		if tc.owner == "" {
			tc.owner = su + "\tutil-linux\n"
		}
		if tc.verify == "" {
			tc.verify = "??5?????? c /etc/ssh/sshd_config\n"
		}
		sudo := suidRow("/usr/bin/chsh", beforeBaseline)
		base := startedAt(t, diffBundle(t, map[string]diffArt{
			"suid":       suidListing(tc.reason, sudo),
			"pkg-verify": {Artifact{Kind: "command", Error: "exit status 1"}, tc.verify},
		}), baseline)
		curr := startedAt(t, diffBundle(t, map[string]diffArt{
			"suid":       suidListing("", sudo, suidRow(su, tc.ctime)),
			"pkg-owner":  {Artifact{Kind: "command"}, tc.owner},
			"pkg-verify": {Artifact{Kind: "command", Error: "exit status 1"}, tc.verify},
		}), baseline.AddDate(0, 0, 27))
		d := mustDiff(t, base, curr)
		uncompared := strings.Contains(DiffReport(d), "in the current bundle: `"+su+"`")
		if ch := changeOf(d, su); (ch == nil) != tc.older || uncompared != tc.older {
			t.Errorf("%s: changes = %+v, gaps = %+v", name, d.Changes, d.Gaps)
		}
	}
}

// partialSetuid compares a baseline whose setuid walk failed as reason says
// with a bundle that lists one more packaged program, older than the baseline.
func partialSetuid(t *testing.T, reason, roots, program string, verify *diffArt) *DiffResult {
	t.Helper()
	return partialSetuidRows(t, reason, roots, program, "", verify)
}

// partialSetuidRows adds more rows to the listing of the current bundle.
func partialSetuidRows(t *testing.T, reason, roots, program, rows string, verify *diffArt) *DiffResult {
	t.Helper()
	baseline := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	chsh := suidRow("/usr/bin/chsh", beforeBaseline)
	listing := suidListing(reason, chsh)
	listing.a.Source = roots
	change := map[string]diffArt{
		"suid":      suidListing("", chsh, suidRow(program, beforeBaseline), rows),
		"pkg-owner": {Artifact{Kind: "command"}, program + "\tutil-linux\n"},
	}
	var drop []string
	if verify == nil {
		drop = []string{"pkg-verify"}
	} else {
		change["pkg-verify"] = *verify
	}
	return mustDiff(t, startedAt(t, diffBundle(t, map[string]diffArt{"suid": listing}), baseline),
		startedAt(t, diffBundle(t, change, drop...), baseline.AddDate(0, 0, 27)))
}

// A program is not left out of the changes as unmodified when nothing checked it.
func TestDiffKeepsSetuidProgramsThatNoVerificationCleared(t *testing.T) {
	const su, other = "/usr/bin/su", "??5?????? c /etc/ssh/sshd_config\n"
	dpkg := []string{"dpkg", "--verify"}
	for name, tc := range map[string]struct {
		verify *diffArt
		older  bool
	}{
		"nothing changed":         {&diffArt{Artifact{Kind: "command", Argv: dpkg}, ""}, true},
		"another file changed":    {&diffArt{Artifact{Kind: "command", Argv: dpkg}, other}, true},
		"non-zero with an answer": {&diffArt{Artifact{Kind: "command", Error: "exit status 1"}, other}, true},
		"rpm counts its failures": {&diffArt{Artifact{Kind: "command", Argv: []string{"rpm", "-Va"}, Error: "exit status 2"}, other}, true},
		"not in the bundle":       {nil, false},
		"timed out":               {&diffArt{Artifact{Kind: "command", Error: "dpkg did not respond within 5m0s"}, ""}, false},
		"timed out part way":      {&diffArt{Artifact{Kind: "command", Error: "dpkg did not respond within 5m0s"}, other}, false},
		"no package tool":         {&diffArt{Artifact{Kind: "command", Error: "no dpkg or rpm, so installed files were not checked against their packages"}, ""}, false},
		"dpkg gave up part way":   {&diffArt{Artifact{Kind: "command", Argv: dpkg, Error: "exit status 2: dpkg: unrecoverable fatal error"}, other}, false},
		"content not readable":    {&diffArt{Artifact{Kind: "command", Error: "exit status 1"}, "..?......    " + su + "\n"}, false},
	} {
		d := partialSetuid(t, "/usr/bin: permission denied", "", su, tc.verify)
		if ch := changeOf(d, su); (ch == nil) != tc.older || (ch != nil && ch.Verdict != Compromise) {
			t.Errorf("%s: changes = %+v, gaps = %+v", name, d.Changes, d.Gaps)
		}
	}
}

// A package check whose output cannot be read clears nothing, though the manifest
// says it succeeded.
func TestDiffKeepsSetuidProgramsWhoseVerificationCannotBeRead(t *testing.T) {
	const su = "/usr/bin/su"
	baseline := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	chsh := suidRow("/usr/bin/chsh", beforeBaseline)
	base := startedAt(t, diffBundle(t, map[string]diffArt{"suid": suidListing("/usr/bin: permission denied", chsh)}), baseline)
	for _, readable := range []bool{true, false} {
		curr := startedAt(t, diffBundle(t, map[string]diffArt{
			"suid":       suidListing("", chsh, suidRow(su, beforeBaseline)),
			"pkg-owner":  {Artifact{Kind: "command"}, su + "\tutil-linux\n"},
			"pkg-verify": {Artifact{Kind: "command", Argv: []string{"dpkg", "--verify"}}, "??5?????? c /etc/ssh/sshd_config\n"},
		}), baseline.AddDate(0, 0, 27))
		if !readable {
			if err := os.Remove(filepath.Join(curr, "artifacts", "pkg-verify")); err != nil {
				t.Fatal(err)
			}
		}
		d := mustDiff(t, base, curr)
		if ch := changeOf(d, su); (ch == nil) != readable {
			t.Errorf("readable %v: changes = %+v, gaps = %+v", readable, d.Changes, d.Gaps)
		}
	}
}

// Another account can name a directory so that the walk's error reads like one
// about /usr/bin.
func TestDiffDoesNotTakeAPathFromInsideANameInAWalkError(t *testing.T) {
	const su, denied = "/usr/bin/su", ": permission denied"
	roots := strings.Join(suidRoots, " ")
	verified := &diffArt{Artifact{Kind: "command"}, ""}
	for _, tc := range []struct {
		reason, roots string
		older         bool
	}{
		{"/tmp/x; /usr/bin: y" + denied, roots, false},
		{"/tmp/x; /usr/bin: y" + denied, "", false},
		{"/tmp/x: another filesystem, not walked; /usr/bin: y" + denied, roots, false},
		{"/tmp/x" + denied + "; /usr/bin" + denied + "; /tmp/z" + denied, roots, false},
		{"/usr/bin" + denied + "; /tmp/x; /usr/sbin: y" + denied, roots, true},
		{"/usr/lib/x" + denied + "; /usr" + denied, roots, true},
		{"/usr/a; /opt/b" + denied + "; /usr/bin" + denied, roots, true},
		{"/usr/bin" + denied + "; and 3 more", roots, true},
	} {
		d := partialSetuid(t, tc.reason, tc.roots, su, verified)
		if ch := changeOf(d, su); (ch == nil) != tc.older {
			t.Errorf("%q with roots %q: changes = %+v, gaps = %+v", tc.reason, tc.roots, d.Changes, d.Gaps)
		}
	}
}
