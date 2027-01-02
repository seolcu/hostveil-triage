package triage

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/seolcu/hostveil-triage/internal/platform/platformtest"
)

// packageOwnersOf collects a bundle from a host with these setuid programs, whose
// package tool runs this shell script when it is asked for an owner ($2), and
// dpkg-query when it is asked for the checksums of a package ($2).
func packageOwnersOf(t *testing.T, tool, script string, programs ...string) (dir string, owners map[string]string, failed string) {
	t.Helper()
	bin, root := t.TempDir(), t.TempDir()
	script = "#!/bin/sh\ncase $1 in -S|-qf|--control-show) ;; *) exit 0 ;; esac\n" + script + "\n"
	for _, name := range []string{tool, "dpkg-query"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range programs {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(full, os.ModeSetuid|0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	t.Setenv("HOSTROOT", root) // for a script that changes the host meanwhile
	dir = filepath.Join(t.TempDir(), "bundle")
	m, err := Collect(context.Background(), Options{Out: dir, Root: root, Runner: onlyTool{name: tool}})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeManifest(dir, m); err != nil {
		t.Fatal(err)
	}
	b, err := openBundle(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range m.Artifacts {
		if a.Name == "pkg-owner" {
			failed = a.Error
		}
	}
	return dir, packageOwnerMap(b), failed
}

// As dpkg -S answers on Debian 12 and 13, after one warning for each package
// whose file list is missing.
const (
	dpkgWarns = `awk 'BEGIN { for (i = 0; i < %d; i++) print "dpkg-query: warning: files list file for package '\''p" i "'\'' missing; assuming package has no files currently installed" }' >&2` + "\n"
	dpkgOwns  = `case $2 in /usr/bin/mount) echo "mount: /usr/bin/mount"; exit 0 ;; esac` + "\n"
	dpkgNone  = `printf 'dpkg-query: no path found matching pattern %s\n' "$2" >&2; exit 1`
)

// An intruder can remove file lists, and the warnings about them come before the
// answer. 12000 of them are more than is kept of stderr.
func TestMissingFileListsDoNotHideAnUnpackagedSetuidProgram(t *testing.T) {
	const mount, backdoor = "/usr/bin/mount", "/usr/bin/zz"
	for _, missing := range []int{0, 1, 2, 90, 12000} {
		script := fmt.Sprintf(dpkgWarns, missing) + dpkgOwns + dpkgNone
		dir, owners, failed := packageOwnersOf(t, "dpkg", script, mount, backdoor)
		if want := map[string]string{mount: "mount", backdoor: "-"}; !maps.Equal(owners, want) || failed != "" {
			t.Errorf("%d lists missing: owners = %v, error = %q", missing, owners, failed)
		}
		res, _, err := Analyze(dir)
		if err != nil {
			t.Fatal(err)
		}
		if verdicts(res)["integrity.setuid-unpackaged"] != Compromise {
			t.Errorf("%d lists missing: indicators = %+v", missing, res.Indicators)
		}

		dir, owners, failed = packageOwnersOf(t, "dpkg", script, mount)
		if owners[mount] != "mount" || failed != "" {
			t.Errorf("%d lists missing: owners = %v, error = %q", missing, owners, failed)
		}
		if res, _, err = Analyze(dir); err != nil || verdicts(res)["integrity.setuid-unpackaged"] != "" {
			t.Errorf("%d lists missing: a packaged program is reported: %+v, %v", missing, res, err)
		}
	}
}

// A query that failed says nothing about the owner, whatever the file is called.
func TestAFailedOwnerQueryIsNotAnAnswer(t *testing.T) {
	const (
		dpkgName = "/usr/bin/no path found matching pattern x"
		rpmName  = "/usr/bin/x is not owned by any package"
	)
	for name, tc := range map[string]struct{ tool, script, program string }{
		"dpkg exits with 2":            {"dpkg", `echo "dpkg-query: error: $2" >&2; exit 2`, dpkgName},
		"dpkg exits with 2, cut":       {"dpkg", fmt.Sprintf(dpkgWarns, 12000) + "exit 2", dpkgName},
		"dpkg exits with 1":            {"dpkg", `echo "dpkg-query: error: $2: failed" >&2; exit 1`, dpkgName},
		"another failure, cut":         {"dpkg", `awk 'BEGIN { for (i = 0; i < 90000; i++) print "sh: not dpkg" }' >&2; exit 1`, dpkgName},
		"dpkg is killed":               {"dpkg", `echo "dpkg-query: no path found matching pattern $2" >&2; kill -9 $$`, dpkgName},
		"rpm cannot read its database": {"rpm", `echo "error: cannot open Packages database in /var/lib/rpm: $2" >&2; exit 1`, rpmName},
		"rpm answers, then fails":      {"rpm", `echo "error: file $2: No such file or directory" >&2; echo "error: x" >&2; exit 1`, rpmName},
		"rpm finds nothing, exit 2":    {"rpm", `echo "error: file $2: No such file or directory" >&2; exit 2`, rpmName},
		"rpm's answer as an error":     {"rpm", `echo "file $2 is not owned by any package" >&2; exit 1`, rpmName},
		"rpm fails after an ownership": {"rpm", `echo "error: file $2 is not owned by any package: x" >&2; exit 1`, rpmName},
	} {
		_, owners, failed := packageOwnersOf(t, tc.tool, tc.script, tc.program)
		if len(owners) != 0 || !strings.Contains(failed, "stopped at "+tc.program+": ") {
			t.Errorf("%s: owners = %v, error = %q", name, owners, failed)
		}
	}
}

// A name that quotes an answer, or holds a line of its own, changes neither the
// answer for that file nor the ones after it.
func TestAFileNameCannotAnswerForItsOwner(t *testing.T) {
	const packaged, last = "/opt/no path found matching pattern x is not owned by any package", "/srv/zz"
	hostile := []string{
		"/opt/a\ndpkg-query: no path found matching pattern b",
		"/opt/a\nfile b is not owned by any package",
		"/opt/a\n",
		`/opt/a[*?\`,
	}
	for tool, script := range map[string]string{
		"dpkg": fmt.Sprintf(dpkgWarns, 2) + `case $2 in "` + packaged + `") echo "pkg: $2"; exit 0 ;; esac` + "\n" + dpkgNone,
		"rpm":  `case $2 in "` + packaged + `") echo pkg; exit 0 ;; esac` + "\n" + `printf 'file %s is not owned by any package\n' "$2"; exit 1`,
	} {
		_, owners, failed := packageOwnersOf(t, tool, script, append(hostile, packaged, last)...)
		if failed != "" || owners[packaged] != "pkg" || owners[last] != "-" || len(owners) != len(hostile)+2 {
			t.Errorf("%s: owners = %q, error = %q", tool, owners, failed)
		}
		for _, p := range hostile {
			if owners[field(p)] != "-" {
				t.Errorf("%s: %q: owners = %q", tool, p, owners)
			}
		}
	}
}

// noExit runs a package tool that answers and then ends without an exit status,
// as one that is killed at its timeout does.
type noExit struct{ onlyTool }

func (r noExit) RunStderr(_ context.Context, name string, args ...string) (stdout, stderr []byte, cut bool, err error) {
	p := args[len(args)-1]
	return []byte("file " + p + " is not owned by any package\n"), []byte("dpkg-query: no path found matching pattern " + p + "\n"),
		false, errors.New(name + " did not respond within 1m0s")
}

func TestAnAnswerWithoutAnExitStatusIsNotOne(t *testing.T) {
	for _, tool := range []string{"dpkg", "rpm"} {
		t.Setenv("PATH", t.TempDir())
		if err := os.WriteFile(filepath.Join(os.Getenv("PATH"), tool), []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		c := containerCollector(t, nil)
		c.opts.Runner = noExit{onlyTool{name: tool}}
		c.packageOwners(context.Background(), 2, []string{"/srv/zz"})
		if a := c.artifacts[len(c.artifacts)-1]; a.Size != 0 || !strings.Contains(a.Error, "stopped at /srv/zz: "+tool+" did not respond") {
			t.Errorf("%s: artifact = %+v", tool, a)
		}
	}
}

// The answers of dpkg -S and dpkg-query on Debian 12 and 13. The collected
// programs are empty files, so emptySum is the checksum of an unchanged one.
const (
	emptySum  = "d41d8cd98f00b204e9800998ecf8427e"
	otherSum  = "0de72a83ed679d7655a683107d102f79"
	diversion = "echo '%[1]s from: %[2]s'; echo '%[1]s to: %[3]s'\n"
)

func diverted(by, from, to, packages string) string {
	lines := fmt.Sprintf(diversion, by, from, to)
	owned := ""
	if packages != "" {
		owned = "echo '" + packages + ": " + from + "'\n"
	}
	return "case $2 in '" + from + "') " + lines + owned + "exit 0 ;; '" + to + "') " + lines + "exit 0 ;; esac\n"
}

func checksums(pkg, sums string) string {
	return "case $1$2 in --control-show" + pkg + ") printf '" + sums + "'; exit 0 ;; esac\n"
}

const noChecksums = "case $1 in --control-show) echo \"dpkg-query: error: control file 'md5sums' does not exist\" >&2; exit 2 ;; esac\n"

// Anyone who can write a setuid program where a package would can also add a
// diversion for it, and dpkg -S then answers with that diversion.
func TestADiversionDoesNotHideAnUnpackagedSetuidProgram(t *testing.T) {
	const zz, su = "/usr/bin/zz", "/usr/bin/su"
	for name, script := range map[string]string{
		"local":                       diverted("local diversion", zz, zz+".distrib", ""),
		"by a package":                diverted("diversion by dash", zz, zz+".distrib", ""),
		"by a name like an answer":    diverted("diversion by x: /usr/bin/y, bash", zz, zz+".distrib", ""),
		"by a name like another line": diverted("diversion by x to", zz, zz+".distrib", ""),
		"recorded under /bin":         diverted("local diversion", "/bin/zz", "/bin/zz.distrib", ""),
		"as the original of nothing":  diverted("local diversion", "/usr/bin/none", zz, ""),
		"as an original it is not":    diverted("local diversion", su, zz, "util-linux") + checksums("util-linux", otherSum+"  usr/bin/su\\n"),
		"as the original of a link": diverted("local diversion", "/usr/bin/link", zz, "util-linux") +
			checksums("util-linux", emptySum+"  usr/bin/linked\\n"+emptySum+"  opt/usr/bin/link\\n"),
		"as one without a checksum": diverted("local diversion", su, zz, "util-linux") + noChecksums,
	} {
		dir, owners, failed := packageOwnersOf(t, "dpkg", script+dpkgOwns+dpkgNone, "/usr/bin/mount", zz)
		if want := map[string]string{"/usr/bin/mount": "mount", zz: "-"}; !maps.Equal(owners, want) || failed != "" {
			t.Errorf("%s: owners = %q, error = %q", name, owners, failed)
		}
		res, _, err := Analyze(dir)
		if err != nil {
			t.Fatal(err)
		}
		if verdicts(res)["integrity.setuid-unpackaged"] != Compromise {
			t.Errorf("%s: indicators = %+v", name, res.Indicators)
		}
	}
}

// An administrator diverts a packaged program to put another in its place, and
// dpkg-divert --rename keeps the original beside it.
func TestADivertedPackagedProgramIsNotReported(t *testing.T) {
	const su, moved = "/usr/bin/su", "/usr/bin/su.distrib"
	merged := "case $2 in /bin/su) echo 'util-linux: /bin/su'; exit 0 ;; esac\n"
	split := "case $2 in /usr/bin/su) echo 'util-linux: /usr/bin/su'; exit 0 ;; esac\n"
	for name, tc := range map[string]struct{ by, script string }{
		"local":      {"local diversion", diverted("local diversion", su, moved, "util-linux") + checksums("util-linux", emptySum+"  usr/bin/su\\n")},
		"by package": {"diversion by dash", diverted("diversion by dash", su, moved, "util-linux") + checksums("util-linux", emptySum+"  usr/bin/su\\n")},
		"two owners": {"diversion by b", diverted("diversion by b", su, moved, "b, util-linux:arm64") +
			checksums("b", otherSum+"  usr/bin/su\\n") + checksums("util-linux:arm64", emptySum+"  usr/bin/su\\n")},
		"checksum of ./":    {"local diversion", diverted("local diversion", su, moved, "util-linux") + checksums("util-linux", emptySum+"  ./usr/bin/su\\n")},
		"checksum of /":     {"local diversion", diverted("local diversion", su, moved, "util-linux") + checksums("util-linux", emptySum+"  /usr/bin/su\\n")},
		"checksum of .//./": {"local diversion", diverted("local diversion", su, moved, "util-linux") + checksums("util-linux", emptySum+"  .//./usr/bin/su\\n")},
		"shipped at /bin":   {"local diversion", diverted("local diversion", su, moved, "") + merged + checksums("util-linux", emptySum+"  bin/su\\n")},
		"diverted at /bin":  {"local diversion", diverted("local diversion", "/bin/su", "/bin/su.distrib", "") + split + checksums("util-linux", emptySum+"  usr/bin/su\\n")},
	} {
		dir, owners, failed := packageOwnersOf(t, "dpkg", fmt.Sprintf(dpkgWarns, 2)+tc.script+dpkgNone, su, moved)
		want := map[string]string{su: tc.by + " from", moved: tc.by + " from"}
		if name == "diverted at /bin" { // dpkg names the owner of this path itself
			want[su] = "util-linux"
		}
		if !maps.Equal(owners, want) || failed != "" {
			t.Errorf("%s: owners = %q, error = %q", name, owners, failed)
		}
		if res, _, err := Analyze(dir); err != nil || verdicts(res)["integrity.setuid-unpackaged"] != "" {
			t.Errorf("%s: a packaged program is reported: %+v, %v", name, res, err)
		}
	}
}

// A diverted file that cannot be compared is a gap: it is neither the package's
// nor an intruder's. The files after it are still judged.
func TestADivertedFileThatCannotBeComparedHidesNoOther(t *testing.T) {
	const moved, backdoor = "/usr/bin/su.distrib", "/usr/bin/zz"
	sums := checksums("util-linux", emptySum+"  usr/bin/su\\n")
	owned := diverted("local diversion", "/usr/bin/su", moved, "util-linux")
	during := func(change string) string {
		return `case $1$2 in -S/usr/bin/su) f=$HOSTROOT` + moved + "; " + change + " ;; esac\n"
	}
	for name, tc := range map[string]struct{ script, why string }{
		"its checksums fail":    {owned + "case $1 in --control-show) echo 'dpkg-query: error: x' >&2; exit 2 ;; esac\n", "dpkg-query: error: x"},
		"its checksums are cut": {owned + "case $1 in --control-show) echo '" + otherSum + "  usr/bin/su'; kill -9 $$ ;; esac\n", "signal: killed"},
		"it is too large":       {during("truncate -s 300M $f") + owned + sums, "larger than"},
		"it becomes a pipe":     {during("rm $f; mkfifo $f") + owned + sums, "not a regular file"},
		"it becomes a link":     {during("rm $f; ln -s /dev/zero $f") + owned + sums, "symbolic links"},
		"it is gone":            {during("rm $f") + owned + sums, "no such file"},
		"it cannot be read":     {during("chmod 4111 $f") + owned + sums, "permission denied"},
		"dpkg says neither":     {"case $2 in " + moved + ") echo 'something else'; exit 0 ;; esac\n", "neither a package nor a diversion"},
	} {
		if name == "it cannot be read" && os.Geteuid() == 0 {
			continue // root reads it
		}
		dir, owners, failed := packageOwnersOf(t, "dpkg", tc.script+dpkgNone, moved, backdoor)
		if want := map[string]string{backdoor: "-"}; !maps.Equal(owners, want) {
			t.Errorf("%s: owners = %q", name, owners)
		}
		if !strings.HasPrefix(failed, moved+": ") || !strings.Contains(failed, tc.why) {
			t.Errorf("%s: error = %q", name, failed)
		}
		res, _, err := Analyze(dir)
		if err != nil {
			t.Fatal(err)
		}
		if verdicts(res)["integrity.setuid-unpackaged"] != Compromise {
			t.Errorf("%s: indicators = %+v", name, res.Indicators)
		}
	}
}

// Another package that has the path can still show whose file it is.
func TestOneUnreadableChecksumListDoesNotHideAMatch(t *testing.T) {
	const moved = "/usr/bin/su.distrib"
	script := diverted("local diversion", "/usr/bin/su", moved, "broken, util-linux") + checksums("util-linux", emptySum+"  usr/bin/su\\n") +
		"case $1 in --control-show) exit 2 ;; esac\n"
	_, owners, failed := packageOwnersOf(t, "dpkg", script+dpkgNone, moved)
	if owners[moved] != "local diversion from" || failed != "" {
		t.Errorf("owners = %q, error = %q", owners, failed)
	}
}

// divertedHost answers for files that diversions moved, all from /usr/bin/su,
// and calls asked for each request for checksums.
type divertedHost struct {
	onlyTool
	asked func()
}

func (r divertedHost) RunStderr(_ context.Context, name string, args ...string) (stdout, stderr []byte, cut bool, err error) {
	p := args[len(args)-1]
	switch {
	case name == "dpkg-query":
		r.asked()
		return []byte(emptySum + "  usr/bin/su\n"), nil, false, nil
	case p == "/usr/bin/su":
		return []byte("util-linux: /usr/bin/su\n"), nil, false, nil
	case strings.HasPrefix(p, "/srv/moved"):
		return []byte("local diversion from: /usr/bin/su\nlocal diversion to: " + p + "\n"), nil, false, nil
	}
	return nil, []byte("dpkg-query: no path found matching pattern " + p + "\n"), false, platformtest.ExitStatus(1)
}

// divertedCollector is a collector on such a host, with these setuid programs.
func divertedCollector(t *testing.T, asked func(), programs ...string) *collector {
	t.Helper()
	t.Setenv("PATH", t.TempDir())
	if err := os.WriteFile(filepath.Join(os.Getenv("PATH"), "dpkg"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	h := newFakeHost(t)
	for _, p := range programs {
		h.write(p, "")
		if err := os.Chmod(filepath.Join(h.root, p), os.ModeSetuid|0o755); err != nil {
			t.Fatal(err)
		}
	}
	c := containerCollector(t, nil)
	c.opts.Root, c.opts.Runner = h.root, divertedHost{onlyTool{name: "dpkg"}, asked}
	return c
}

func TestCancellingEndsTheComparisonOfDivertedFiles(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	c := divertedCollector(t, cancel, "/srv/moved1", "/srv/zz")
	c.packageOwners(ctx, 2, []string{"/srv/moved1", "/srv/zz"})
	if a := c.artifacts[len(c.artifacts)-1]; a.Size != 0 || a.Error != "stopped at /srv/moved1: context canceled" {
		t.Errorf("artifact = %+v", a)
	}
}

// Many diverted files share one allowance of time, and one request for the
// checksums of their package.
func TestDivertedFilesShareTheirTime(t *testing.T) {
	asked := 0
	paths := []string{"/srv/moved1", "/srv/moved2", "/srv/zz"}
	c := divertedCollector(t, func() { asked++ }, paths...)
	c.packageOwners(context.Background(), 2, paths)
	if a := c.artifacts[len(c.artifacts)-1]; a.Error != "" || asked != 1 {
		t.Errorf("asked %d times, artifact = %+v", asked, a)
	}

	// The first file takes all of it on this clock, and is still answered for.
	now := testNow
	c = divertedCollector(t, func() { now = now.Add(maxDivertedTime) }, paths...)
	c.opts.Now = func() time.Time { return now }
	c.packageOwners(context.Background(), 2, paths)
	a := c.artifacts[len(c.artifacts)-1]
	data, err := os.ReadFile(filepath.Join(c.out, a.Path))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "/srv/moved1\tlocal diversion from\n/srv/zz\t-\n" || !strings.HasPrefix(a.Error, "/srv/moved2: ") || !strings.HasSuffix(a.Error, " took too long") {
		t.Errorf("owners = %q, error = %q", data, a.Error)
	}
}

// rpm cannot look at a file that is gone by then. Its owner is a gap, and those
// of the files after it are still asked for.
func TestAFileGoneBeforeItsOwnerIsAskedHidesNoOther(t *testing.T) {
	const packaged, backdoor = "/usr/bin/mount", "/usr/bin/zz"
	for _, gone := range []string{"/usr/bin/aa", "/usr/bin/a is not owned by any package", "/usr/bin/a\nb\x1b"} {
		script := `case $2 in ` + packaged + `) echo util-linux; exit 0 ;; ` + backdoor + `) echo "file $2 is not owned by any package"; exit 1 ;; esac
printf 'error: file %s: No such file or directory\n' "$2" >&2; exit 1`
		dir, owners, failed := packageOwnersOf(t, "rpm", script, gone, packaged, backdoor)
		// The script finds no /bin/zz either, as where /bin is not a link.
		if want := map[string]string{packaged: "util-linux", backdoor: "-"}; !maps.Equal(owners, want) {
			t.Errorf("%q: owners = %q", gone, owners)
		}
		if !strings.HasPrefix(failed, Printable(gone)+": ") || !strings.HasSuffix(failed, ": No such file or directory") {
			t.Errorf("%q: error = %q", gone, failed)
		}
		res, _, err := Analyze(dir)
		if err != nil {
			t.Fatal(err)
		}
		if verdicts(res)["integrity.setuid-unpackaged"] != Compromise {
			t.Errorf("%q: indicators = %+v", gone, res.Indicators)
		}
		if !slices.ContainsFunc(res.Gaps, func(g Gap) bool { return strings.Contains(g.Reason, Printable(gone)) }) {
			t.Errorf("%q: gaps = %+v", gone, res.Gaps)
		}
	}
}
