package triage

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// packageOwnersOf collects a bundle from a host with these setuid programs, whose
// package tool runs this shell script when it is asked for an owner ($2).
func packageOwnersOf(t *testing.T, tool, script string, programs ...string) (dir string, owners map[string]string, failed string) {
	t.Helper()
	bin, root := t.TempDir(), t.TempDir()
	script = "#!/bin/sh\ncase $1 in -S|-qf) ;; *) exit 0 ;; esac\n" + script + "\n"
	if err := os.WriteFile(filepath.Join(bin, tool), []byte(script), 0o700); err != nil {
		t.Fatal(err)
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
		"rpm finds no such file":       {"rpm", `echo "error: file $2: No such file or directory" >&2; exit 1`, rpmName},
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
