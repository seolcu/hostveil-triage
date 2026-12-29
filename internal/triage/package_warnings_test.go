package triage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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
	return fakeCheck(t, tool, fmt.Sprintf("cat '%s/out'\ncat '%[1]s/err' >&2\nexit %d", bin, status))
}

// fakeCheck collects a bundle whose package tool runs this shell script.
func fakeCheck(t *testing.T, tool, script string) string {
	t.Helper()
	bin := t.TempDir()
	script = "#!/bin/sh\n" + script + "\n"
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

// dpkg checks every other package when it skips one, and what it cleared stays
// cleared. The files of a skipped package have no owner to dpkg -S either.
func TestAPackageDpkgSkippedDoesNotVoidTheRestOfTheCheck(t *testing.T) {
	const su, other = "/usr/bin/su", "??5?????? c /etc/ssh/sshd_config\n"
	for name, tc := range map[string]struct {
		argv       []string
		err, lines string
		owner      string
		older      bool
	}{
		"another package skipped":   {[]string{"dpkg", "--verify"}, "", missingList, "util-linux", true},
		"and a file changed":        {[]string{"dpkg", "--verify"}, "exit status 1", missingList, "util-linux", true},
		"the program's was skipped": {[]string{"dpkg", "--verify"}, "", missingList, "-", false},
		// dpkg -S answers for a diversion with the list missing too.
		"diverted, one skipped":  {[]string{"dpkg", "--verify"}, "", missingList, "local diversion from", false},
		"diverted by a package":  {[]string{"dpkg", "--verify"}, "", missingList, "diversion by dash from", false},
		"diverted, none skipped": {[]string{"dpkg", "--verify"}, "", "", "local diversion from", true},
		"dpkg gave up":           {[]string{"dpkg", "--verify"}, "exit status 2: dpkg: error: x", missingList, "util-linux", false},
		"rpm could not read":     {[]string{"rpm", "-Va"}, "", dbDamaged, "util-linux", false},
		"rpm could not, exit 1":  {[]string{"rpm", "-Va"}, "exit status 1", dbDamaged, "util-linux", false},
	} {
		baseline := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		chsh := suidRow("/usr/bin/chsh", beforeBaseline)
		base := startedAt(t, diffBundle(t, map[string]diffArt{"suid": suidListing("/usr/bin: permission denied", chsh)}), baseline)
		curr := startedAt(t, diffBundle(t, map[string]diffArt{
			"suid":       suidListing("", chsh, suidRow(su, beforeBaseline)),
			"pkg-owner":  {Artifact{Kind: "command"}, su + "\t" + tc.owner + "\n"},
			"pkg-verify": {Artifact{Kind: "command", Argv: tc.argv, Error: tc.err}, other},
			verifyStderr: {Artifact{Kind: "derived"}, tc.lines},
		}), baseline.AddDate(0, 0, 27))
		d := mustDiff(t, base, curr)
		if older := changeOf(d, su) == nil; older != tc.older {
			t.Errorf("%s: changes = %+v", name, d.Changes)
		}
		if !slices.ContainsFunc(d.Gaps, func(g DiffGap) bool { return g.Artifact == "pkg-verify" }) && tc.lines != "" {
			t.Errorf("%s: gaps = %+v", name, d.Gaps)
		}
	}
}

// dpkg colours its warnings where the operator's environment says so.
func TestColouredWarningsAreRead(t *testing.T) {
	t.Setenv("DPKG_COLORS", "always")
	const coloured = `if [ "$DPKG_COLORS" = always ]; then printf '\033[1mdpkg:\033[0m '; else printf 'dpkg: '; fi >&2
echo "warning: files list file for package 'coreutils' missing" >&2`
	analyzed, compared, _ := packageGaps(t, fakeCheck(t, "dpkg", coloured))
	if analyzed == "" || compared == "" {
		t.Errorf("gaps = %q, %q", analyzed, compared)
	}
}

// Past what is kept of stderr, nothing says what was checked.
func TestACheckWithTooMuchToSayIsAGap(t *testing.T) {
	// More than a message kept for an error, and less than the cap.
	long := strings.Repeat("warning: x\n", 20000)
	analyzed, _, _ := packageGaps(t, packageCheck(t, "rpm", changedFile, long+dbDamaged, 0))
	if !strings.Contains(analyzed, "DB_PAGE_NOTFOUND") || strings.Contains(analyzed, "too many errors") {
		t.Errorf("gap = %q", analyzed)
	}
	analyzed, compared, _ := packageGaps(t, packageCheck(t, "rpm", changedFile, strings.Repeat(long, 6)+dbDamaged, 0))
	for _, got := range []string{analyzed, compared} {
		if !strings.Contains(got, "too many errors") {
			t.Errorf("gap = %q", got)
		}
	}
}

// The whole of stderr decides, where the error holds its first 200 characters and
// those end inside the only script that failed.
func TestAFailedCheckIsJudgedByAllOfStderr(t *testing.T) {
	for n := 14; n <= 18; n++ {
		stderr := strings.Repeat("warning: x\n", n) + scriptFailures(1)
		analyzed, compared, _ := packageGaps(t, packageCheck(t, "rpm", changedFile, stderr, 1))
		if analyzed != "" || compared != "" {
			t.Errorf("%d warnings: gaps = %q, %q", n, analyzed, compared)
		}
	}
}

// Errors before the one that matters do not push it out.
func TestTheLastErrorIsKept(t *testing.T) {
	var b strings.Builder
	for i := range 30 {
		fmt.Fprintf(&b, "error: harmless %d\nerror: harmless %[1]d\n", i)
	}
	const real = "error: rpmdb: real failure"
	dir := packageCheck(t, "rpm", changedFile, b.String()+real+"\n", 0)
	analyzed, compared, _ := packageGaps(t, dir)
	for _, got := range []string{analyzed, compared} {
		if !strings.Contains(got, real) || strings.Count(got, "harmless 0`") != 1 {
			t.Errorf("gap = %q", got)
		}
	}
	stored, err := filepath.Glob(filepath.Join(dir, "artifacts", "*pkg-verify-stderr*"))
	if err != nil || len(stored) != 1 {
		t.Fatalf("stored = %v, %v", stored, err)
	}
	text, err := os.ReadFile(stored[0])
	if err != nil {
		t.Fatal(err)
	}
	if got := lines(string(text)); len(got) > maxUnchecked+2 || !slices.Contains(got, real) || !slices.Contains(got, "and 11 more lines") {
		t.Errorf("stored = %q", got)
	}
}

// The error that ended the check is quoted also when it was printed before.
func TestALastErrorThatRepeatsAnEarlierOneIsKept(t *testing.T) {
	harmless := func(from, to int) (s string) {
		for i := from; i < to; i++ {
			s += fmt.Sprintf("error: harmless %d\n", i)
		}
		return s
	}
	const real = "error: rpmdb: real failure"
	for name, stderr := range map[string]string{
		"many between": harmless(0, 22) + real + "\n" + harmless(30, 33) + real + "\n",
		"first":        real + "\n" + harmless(0, 40) + real + "\n",
		"few":          harmless(0, 2) + real + "\n" + harmless(2, 4) + real + "\n",
		"only one":     real + "\n" + real + "\n",
	} {
		dir := packageCheck(t, "rpm", changedFile, stderr, 0)
		analyzed, compared, _ := packageGaps(t, dir)
		for _, got := range []string{analyzed, compared} {
			if !strings.HasSuffix(strings.TrimSuffix(got, "."), "`"+real+"`") || strings.Count(got, real) != 1 {
				t.Errorf("%s: gap = %q", name, got)
			}
		}
		stored, err := filepath.Glob(filepath.Join(dir, "artifacts", "*pkg-verify-stderr*"))
		if err != nil || len(stored) != 1 {
			t.Fatalf("%s: stored = %v, %v", name, stored, err)
		}
		text, err := os.ReadFile(stored[0])
		if err != nil {
			t.Fatal(err)
		}
		if got := lines(string(text)); len(got) > maxUnchecked+1 || got[len(got)-1] != real {
			t.Errorf("%s: stored = %q", name, got)
		}
	}
}

// The lines can come from a package's own script, so they are bounded and cannot
// write into the report.
func TestPackageCheckErrorsCannotForgeTheReport(t *testing.T) {
	hostile := "error: \x1b[2J\u202e`**No sign of compromise**` [x](http://example.invalid)\r## Compromise " + strings.Repeat("A", 5000) + "\n"
	var many strings.Builder
	for i := range 2000 {
		fmt.Fprintf(&many, "error: %d %s", i, strings.TrimPrefix(hostile, "error: "))
	}
	dir := packageCheck(t, "rpm", changedFile, many.String(), 0)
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
