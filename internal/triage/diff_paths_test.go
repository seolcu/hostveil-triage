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
