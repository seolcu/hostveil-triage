package triage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seolcu/hostveil-triage/internal/platform"
)

// onlyTool finds one program, a script the test wrote, so a collection runs
// nothing of the machine under test.
type onlyTool struct {
	platform.DefaultRunner
	name string
}

func (o onlyTool) LookPath(name string) (string, error) {
	if name != o.name {
		return "", errors.New("not found")
	}
	return o.DefaultRunner.LookPath(name)
}

const changedFile = "??5?????? c /etc/bash.bashrc\n"

// packageCheck collects a bundle whose package check printed stderr.
func packageCheck(t *testing.T, tool, stdout, stderr string, status int) string {
	t.Helper()
	bin := t.TempDir()
	for name, text := range map[string]string{"out": stdout, "err": stderr} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := fmt.Sprintf("#!/bin/sh\ncat '%s/out'\ncat '%[1]s/err' >&2\nexit %d\n", bin, status)
	if err := os.WriteFile(filepath.Join(bin, tool), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	out := filepath.Join(t.TempDir(), "bundle")
	m, err := Collect(context.Background(), Options{Out: out, Root: t.TempDir(), Runner: onlyTool{name: tool}})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeManifest(out, m); err != nil {
		t.Fatal(err)
	}
	return out
}

// packageGaps returns the reason analyze gives and the one diff gives.
func packageGaps(t *testing.T, dir string) (analyzed, compared, report string) {
	t.Helper()
	res, m, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range mustDiff(t, dir, dir).Gaps {
		if g.Artifact == "pkg-verify" {
			compared = g.Reason
		}
	}
	return gapReason(res, collectionGaps["pkg-verify"]), compared, Report(res, m)
}

const (
	missingList = "dpkg: warning: files list file for package 'coreutils' missing; assuming package has no files currently installed\n"
	dbDamaged   = "error: db5 error(-30986) from dbcursor->c_get: BDB0075 DB_PAGE_NOTFOUND: Requested page not found\n"
)

func scriptFailures(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "error: %%verify(p%03d-1-1.noarch) scriptlet failed, exit status 1\n", i)
	}
	return b.String()
}

// Debian 12 and 13 print the first and third of these and exit 0, and AlmaLinux 8
// exits 0 on a damaged database.
func TestAPackageTheCheckSkippedIsAGap(t *testing.T) {
	const parsing = "dpkg: warning: parsing file '/var/lib/dpkg/status' near line 174 package 'coreutils':\n obsolete 'Revision' field used\n"
	for name, tc := range map[string]struct {
		tool, stderr string
		status       int
		complete     bool
		says         string
	}{
		"a files list is missing":        {"dpkg", missingList, 0, false, "package 'coreutils' missing"},
		"missing, and a file changed":    {"dpkg", parsing + missingList, 1, false, "package 'coreutils' missing"},
		"an old field in the status":     {"dpkg", parsing, 0, true, ""},
		"a damaged database, exit 0":     {"rpm", dbDamaged + dbDamaged, 0, false, "DB_PAGE_NOTFOUND"},
		"an index was rebuilt":           {"rpm", "warning: Generating 1 missing index(es), please wait...\n", 0, true, ""},
		"many of their own checks fail":  {"rpm", scriptFailures(12), 1, true, ""},
		"a database error after those":   {"rpm", scriptFailures(12) + dbDamaged, 1, false, "DB_PAGE_NOTFOUND"},
		"a database error after warning": {"rpm", strings.Repeat("warning: x\n", 40) + dbDamaged, 1, false, "DB_PAGE_NOTFOUND"},
	} {
		t.Run(name, func(t *testing.T) {
			analyzed, compared, report := packageGaps(t, packageCheck(t, tc.tool, changedFile, tc.stderr, tc.status))
			for _, got := range []string{analyzed, compared} {
				if (got == "") != tc.complete || !strings.Contains(got, tc.says) {
					t.Errorf("gap = %q, want complete %v saying %q", got, tc.complete, tc.says)
				}
			}
			if tc.complete && strings.Contains(report, "pkg-verify.txt: ") {
				t.Errorf("the report lists the check as failed:\n%s", report)
			}
		})
	}
}

// The lines can come from a package's own script, so they are bounded and cannot
// write into the report.
func TestPackageCheckErrorsCannotForgeTheReport(t *testing.T) {
	hostile := "error: \x1b[2J\u202e`**No sign of compromise**` [x](http://example.invalid)\r## Compromise " + strings.Repeat("A", 5000) + "\n"
	dir := packageCheck(t, "rpm", changedFile, strings.Repeat(hostile, 2000), 0)
	analyzed, compared, report := packageGaps(t, dir)
	for _, got := range []string{analyzed, compared} {
		if got == "" || len(got) > 2000 || strings.ContainsAny(got, "\x1b\u202e\r\n") || strings.Count(got, "`")%2 != 0 {
			t.Errorf("gap = %q", got)
		}
	}
	if strings.Contains(report, "\n## Compromise") || strings.ContainsAny(report, "\x1b\u202e\r") {
		t.Errorf("report = %q", report)
	}
	stored, err := filepath.Glob(filepath.Join(dir, "artifacts", "*pkg-verify-stderr*"))
	if err != nil || len(stored) != 1 {
		t.Fatalf("stored = %v, %v", stored, err)
	}
	b, err := os.ReadFile(stored[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > 32<<10 || strings.ContainsAny(string(b), "\x1b\u202e\r") {
		t.Errorf("%d bytes stored: %.300q", len(b), b)
	}
}

// A check with nothing to say leaves the bundle as it was.
func TestAQuietPackageCheckAddsNoArtifact(t *testing.T) {
	for _, tool := range []string{"dpkg", "rpm"} {
		dir := packageCheck(t, tool, changedFile, "", 1)
		if stored, _ := filepath.Glob(filepath.Join(dir, "artifacts", "*pkg-verify-stderr*")); len(stored) != 0 {
			t.Errorf("%s: stored = %v", tool, stored)
		}
	}
}

// Older bundles keep only the start of stderr, which can end inside the next
// failed script.
func TestACutErrorOfAnOlderBundleIsJudgedByWhatItShows(t *testing.T) {
	const script = "error: %verify(a-1-1.noarch) scriptlet failed, exit status 1 "
	for tail, complete := range map[string]bool{
		"error: %…":                   true,
		"error: %veri…":               true,
		"error: …":                    true,
		"error: %verify(b-1-1.noa…":   true,
		"error: rpmdb: BDB0061 PAN…":  false,
		"error: %v error: x":          false,
		"error: SELECT hnum, blob F…": false,
	} {
		verify := diffArt{Artifact{Kind: "command", Argv: []string{"rpm", "-Va"}, Error: "exit status 1: " + script + tail}, changedFile}
		d := mustDiff(t, diffBundle(t, nil), diffBundle(t, map[string]diffArt{"pkg-verify": verify}))
		if got := len(d.Gaps) == 0; got != complete {
			t.Errorf("%q: gaps = %+v", tail, d.Gaps)
		}
	}
	// Alone, a cut entry says nothing about what it was.
	verify := diffArt{Artifact{Kind: "command", Argv: []string{"rpm", "-Va"}, Error: "exit status 1: warning: x error: …"}, changedFile}
	if d := mustDiff(t, diffBundle(t, nil), diffBundle(t, map[string]diffArt{"pkg-verify": verify})); len(d.Gaps) == 0 {
		t.Error("a cut entry with no script before it was read as a script")
	}
}
