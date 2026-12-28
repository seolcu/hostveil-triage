package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seolcu/hostveil-triage/internal/triage"
)

func capture(t *testing.T, args ...string) (code int, stdout string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = old }()
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	code = run(context.Background(), args)
	_ = w.Close()
	return code, <-done
}

func TestHelpGoesToStdoutAndExitsZero(t *testing.T) {
	for _, sub := range []string{"", "verify", "analyze", "diff", "seal", "keygen", "export"} {
		for _, h := range []string{"-h", "--help"} {
			args := []string{h}
			if sub != "" {
				args = []string{sub, h}
			}
			code, out := capture(t, args...)
			if code != 0 || !strings.Contains(out, "hostveil triage") {
				t.Errorf("%v: exit %d, output %q", args, code, out)
			}
		}
	}
}

func TestUsageErrorsExitTwo(t *testing.T) {
	for _, args := range [][]string{
		{"nonsense"}, {"--nonsense"}, {"verify"}, {"analyze", "a", "b"}, {"diff", "a"},
		{"seal", "dir"}, {"export", "--format", "x", "dir"}, {"--since", "0d"}, {"stray-argument"},
	} {
		if code, _ := capture(t, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

func TestKeygenWritesAPrivateKeyOnlyTheOwnerCanRead(t *testing.T) {
	prefix := filepath.Join(t.TempDir(), "k")
	if code, _ := capture(t, "keygen", "--out", prefix); code != 0 {
		t.Fatalf("exit %d", code)
	}
	fi, err := os.Stat(prefix + ".key")
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("private key: %v %v", fi, err)
	}
}

func TestHostveilPathIgnoresARelativePath(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "hostveil")
	if err := os.WriteFile(bin, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOSTVEIL_BIN", bin)
	if got := hostveilPath(); got != bin {
		t.Errorf("got %q, want %q", got, bin)
	}
	t.Chdir(filepath.Dir(bin))
	t.Setenv("HOSTVEIL_BIN", "hostveil")
	if got := hostveilPath(); got == "hostveil" {
		t.Error("a relative HOSTVEIL_BIN was accepted")
	}
}

func TestParseSince(t *testing.T) {
	for in, want := range map[string]time.Duration{"30d": 720 * time.Hour, "2w": 336 * time.Hour, "48h": 48 * time.Hour} {
		if got, err := parseSince(in); err != nil || got != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	for _, in := range []string{"", "0d", "-1d", "soon", "200000d", "30501w"} {
		if _, err := parseSince(in); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
}

func TestSameFilesystemUsesTheNearestExistingParent(t *testing.T) {
	if !sameFilesystem("/definitely-nonexistent-hostveil-triage-path", "/") {
		t.Error("a missing path directly under / shares its filesystem")
	}
}

func TestAnalyzeExitsWith3OnACompromise(t *testing.T) {
	for passwd, want := range map[string]int{
		"root:x:0:0::/root:/bin/sh\n":                               0,
		"root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/root:/bin/false\n": 3,
	} {
		dir := t.TempDir()
		for name, text := range map[string]string{"manifest.json": `{"artifacts":[{"name":"passwd","path":"passwd"}]}`, "passwd": passwd} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, args := range [][]string{{"analyze", dir}, {"analyze", "--json", dir}} {
			if code, _ := capture(t, args...); code != want {
				t.Errorf("%v: exit %d, want %d", args, code, want)
			}
		}
	}
}

func TestDiffExitCodeTellsMissingEvidenceFromNoChanges(t *testing.T) {
	const root, toor = "root:x:0:0::/root:/bin/sh\n", "toor:x:0:0::/root:/bin/sh\n"
	bundle := func(passwd, ssError string) string {
		dir := t.TempDir()
		manifest := `{"artifacts":[{"name":"passwd","path":"passwd"},{"name":"ss","path":"ss","error":"` + ssError + `"},` +
			`{"name":"suid","path":"suid"},{"name":"lsmod","path":"lsmod"},{"name":"pkg-verify","path":"verify"}]}`
		for name, text := range map[string]string{"manifest.json": manifest, "passwd": passwd, "ss": "", "suid": "path\n", "lsmod": "Module\n", "verify": ""} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	base := bundle(root, "")
	for _, tc := range []struct {
		name, curr string
		code       int
		want, not  string
	}{
		{"no changes", bundle(root, ""), 0, "No changes since the baseline.", "ss is not installed"},
		{"missing evidence", bundle(root, "ss is not installed"), 4, "ss is not installed", "No changes since the baseline."},
		{"compromise and missing evidence", bundle(root+toor, "ss is not installed"), 3, "ss is not installed", "No changes since the baseline."},
	} {
		code, out := capture(t, "diff", base, tc.curr)
		if code != tc.code || !strings.Contains(out, tc.want) || strings.Contains(out, tc.not) {
			t.Errorf("%s: exit %d, want %d; output %q", tc.name, code, tc.code, out)
		}
		code, out = capture(t, "diff", "--json", base, tc.curr)
		if code != tc.code || strings.Contains(out, `"gaps": []`) != (tc.want != "ss is not installed") {
			t.Errorf("%s, JSON: exit %d, want %d; output %s", tc.name, code, tc.code, out)
		}
	}
}

func TestVerifySaysWhenASignatureWasNotChecked(t *testing.T) {
	dir := t.TempDir()
	for name, data := range map[string]string{"manifest.json": "{}", triage.SignatureFile: "{}"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, out := capture(t, "verify", dir)
	if code != 0 || !strings.Contains(out, "which was not checked") {
		t.Errorf("exit %d, output %q", code, out)
	}
}
