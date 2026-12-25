package triage

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// parsedArtifacts is every artifact name an analyser parses, with a line it
// understands.
var parsedArtifacts = []struct{ name, seed string }{
	{"passwd", "eve:x:0:0::/home/eve:/bin/bash\n"},
	{"shadow-summary", "eve\tempty\n"},
	{"auth-log", "2026-10-20T10:00:00+09:00 h sshd[9]: Failed password for root from 203.0.113.9 port 1 ssh2\n"},
	{"auth-log", "Feb 29 10:00:00 h sshd[9]: Accepted password for root from 203.0.113.9 port 1 ssh2\n"},
	{"authorized_keys", "command=\"/tmp/x\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl a\n"},
	{"fail2ban-log", "2026-10-20 10:00:00,000 fail2ban.actions [1]: NOTICE [sshd] Ban 10.0.0.1\n"},
	{"web-log", "198.51.100.7 - - [20/Oct/2026:10:00:00 +0900] \"POST /uploads/x.php HTTP/1.1\" 200 196 \"-\" \"m\" 70000\n"},
	{"container-log", `{"ts":1792500000.5,"status":200,"request":{"client_ip":"1.2.3.4","method":"GET","uri":"/.env"}}` + "\n"},
	{"container-log", `{"StartUTC":"2026-10-20T10:00:00Z","ClientHost":"1.2.3.4","RequestMethod":"GET","RequestPath":"/.env","DownstreamStatus":200}` + "\n"},
	{"proc-exe", "12\t/tmp/x (deleted)\n"},
	{"proc-pids", "12\t100\t/tmp/x\n"},
	{"proc-ld-preload", "12\t/tmp/x.so\n"},
	{"ps", "12 1 www-data 10 /bin/sh -c id\n"},
	{"ss", "tcp ESTAB 0 0 10.0.0.1:1 203.0.113.9:443 users:((\"bash\",pid=12,fd=0))\n"},
	{"kernel-taint", "12288\n"},
	{"lsmod", "Module Size Used by\next4 1 0\n"},
	{"sys-modules", "evil\tlive\n"},
	{"bpftool-prog", `[{"id":1,"type":"kprobe","uid":0}]`},
	{"audit-log", "type=SYSCALL msg=audit(1792500000.1:2): arch=c syscall=59 success=yes euid=33 comm=\"sh\" exe=\"/bin/sh\" key=x\ntype=EXECVE msg=audit(1792500000.1:2): argc=1 a0=6964\n"},
	{"cron", "* * * * * root curl x | sh\n"},
	{"unit", "ExecStart=/tmp/x\n"},
	{"user-unit", "ExecStart=/tmp/x\n"},
	{"profile", "export LD_PRELOAD=/x\n"},
	{"sshd-dropin", "AuthorizedKeysCommand /tmp/x\n"},
	{"preload", "/lib/x.so\n"},
	{"recent-files", "path\tmode\tuid\tsize\tmtime\tctime\n/etc/cron.d/x\t-rw\t0\t1\t2020-01-01T00:00:00Z\t2026-10-20T00:00:00Z\n"},
	{"suid", "path\n/x\t-\n"},
	{"pkg-owner", "/x\t-\n"},
	{"pkg-verify", "??5??????   /usr/bin/ls\n"},
	{"history-links", "/root/.bash_history\tL\t/dev/null\n"},
	{"log-sizes", "path\ta\tb\tsize\n/var/log/wtmp\ta\tb\t0\n"},
	{"journal-boots", " 0 0123456789abcdef0123456789abcdef Tue 2026-10-20 10:00:00 KST—Tue 2026-10-20 11:00:00 KST\n"},
	{"container-ps", "id\tweb\timg\tUp\t\n"},
	{"container-diff", "web\tA\t/var/www/x.php\n"},
	{"container-top", "web\t1\twww-data\tsh\n"},
	{"container-inspect", `[{"name":"web","privileged":true,"mounts":["/:/host:rw"]}]`},
	{"readiness", `[{"ID":"forensic.auditd-missing","Title":"t"}]`},
}

// oneArtifactBundle writes a bundle holding content as artifact name, beside
// a passwd that gives the web server's account a UID.
func oneArtifactBundle(t testing.TB, name, file string, content []byte) string {
	t.Helper()
	dir := t.TempDir()
	m := Manifest{StartedUTC: testNow, FinishedUTC: testNow, Since: testNow.Add(-30 * 24 * time.Hour)}
	put := func(name, file string, content []byte) {
		if err := os.WriteFile(filepath.Join(dir, file), content, 0o600); err != nil {
			t.Fatal(err)
		}
		sum, _ := hashFile(filepath.Join(dir, file))
		m.Artifacts = append(m.Artifacts, Artifact{Name: name, Path: file, Source: "/" + file, SHA256: sum, Size: int64(len(content))})
	}
	put(name, file, content)
	if name != "passwd" {
		put("passwd", "passwd.txt", []byte("www-data:x:33:33::/var/www:/usr/sbin/nologin\n"))
	}
	if err := writeManifest(dir, &m); err != nil {
		t.Fatal(err)
	}
	return dir
}

// checkAnalysis runs everything that reads a bundle and requires the result
// to be writable, since a result that cannot be written loses the whole run.
func checkAnalysis(t *testing.T, dir string) *Result {
	t.Helper()
	res, m, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writeAnalysis(dir, res, m); err != nil {
		t.Fatalf("the analysis cannot be written: %v", err)
	}
	if _, err := Diff(dir, dir); err != nil {
		t.Fatal(err)
	}
	return res
}

func TestEveryParserSurvivesDamagedInput(t *testing.T) {
	for _, p := range parsedArtifacts {
		for what, content := range map[string][]byte{
			"whole": []byte(p.seed), "empty": nil, "newlines": []byte("\n\n\n"), "tabs": []byte("\t\t\t\t\t\t\t\n"),
			"half": []byte(p.seed[:len(p.seed)/2]), "nul": bytes.Repeat([]byte{0}, 64), "invalid utf-8": []byte("\xff\xfe" + p.seed),
		} {
			t.Run(p.name+"/"+what, func(t *testing.T) {
				checkAnalysis(t, oneArtifactBundle(t, p.name, "a.txt", content))
			})
		}
	}
}

func FuzzAnalyze(f *testing.F) {
	for i, p := range parsedArtifacts {
		f.Add(uint8(i), []byte(p.seed))
	}
	f.Fuzz(func(t *testing.T, i uint8, content []byte) {
		p := parsedArtifacts[int(i)%len(parsedArtifacts)]
		checkAnalysis(t, oneArtifactBundle(t, p.name, "a.txt", content))
	})
}

func FuzzManifest(f *testing.F) {
	f.Add([]byte(`{"started_utc":"2026-10-25T03:00:00Z","artifacts":[{"name":"passwd","path":"a.txt","size":1}]}`))
	f.Add([]byte(`{"artifacts":[{"name":"web-log","path":"a.txt/b","source":"x.99999999999999999999.gz"}]}`))
	f.Fuzz(func(t *testing.T, manifest []byte) {
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600)
		_ = os.WriteFile(filepath.Join(dir, "a.txt"), []byte("x"), 0o600)
		if _, err := openBundle(dir); err != nil {
			return
		}
		_, _ = Verify(dir)
		_, _ = ExportCASEUCO(dir)
		_, _ = Diff(dir, dir)
		_, _, _ = Analyze(dir)
	})
}

func TestATimeNoCalendarHoldsDoesNotLoseTheRun(t *testing.T) {
	audit := "type=SYSCALL msg=audit(999999999999999.1:2): arch=c syscall=59 success=yes euid=33 comm=\"sh\" exe=\"/bin/sh\" key=x\n"
	res := checkAnalysis(t, oneArtifactBundle(t, "audit-log", "a.txt", []byte(audit)))
	if verdicts(res)["audit.webuser-exec"] != Compromise {
		t.Error("the program start was dropped with its time")
	}
	caddy := `{"ts":1792500000500,"status":200,"request":{"client_ip":"1.2.3.4","method":"GET","uri":"/uploads/x.php"}}`
	res = checkAnalysis(t, oneArtifactBundle(t, "container-log", "a.txt", []byte(caddy)))
	if verdicts(res)["web.script-in-upload-dir"] != Compromise {
		t.Error("the webshell request was dropped with its time")
	}
	if len(res.Timeline) != 1 || res.Timeline[0].Time.Unix() != 1792500000 {
		t.Errorf("a time in milliseconds was misread: %v", res.Timeline)
	}
}

func gzipped(t *testing.T, content []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write(content)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestAnArtifactThatCannotBeReadIsAGap(t *testing.T) {
	log := []byte("2026-10-20T10:00:00+09:00 h sshd[9]: Accepted password for root from 203.0.113.9 port 1 ssh2\n")
	whole := gzipped(t, log)
	for what, c := range map[string]struct {
		name, file string
		content    []byte
		want       bool
	}{
		"whole gzip":     {"auth-log", "a.log.1.gz", whole, false},
		"empty log":      {"auth-log", "a.log", nil, false},
		"not gzip":       {"auth-log", "a.log.1.gz", log, true},
		"cut gzip":       {"auth-log", "a.log.1.gz", whole[:len(whole)-9], true},
		"oversized gzip": {"auth-log", "a.log.1.gz", gzipped(t, make([]byte, maxGzipDecompress+1)), true},
		"cut eBPF list":  {"bpftool-prog", "a.json", []byte(`[{"id":1,"type":"kpr`), true},
		"cut containers": {"container-inspect", "a.json", []byte(`[{"name":"web"`), true},
		"cut readiness":  {"readiness", "a.json", []byte(`[{"ID":"forensic.au`), true},
	} {
		t.Run(what, func(t *testing.T) {
			res := checkAnalysis(t, oneArtifactBundle(t, c.name, c.file, c.content))
			n := 0
			for _, g := range res.Gaps {
				if strings.Contains(g.Reason, c.file) || strings.Contains(g.Reason, "The "+c.name+" evidence is missing or incomplete") {
					n++
				}
			}
			if (n == 1) != c.want || n > 1 {
				t.Errorf("%d gaps report %s, want one: %v; gaps: %v", n, c.file, c.want, res.Gaps)
			}
		})
	}
	dir := oneArtifactBundle(t, "auth-log", "a.log", log)
	if err := os.Remove(filepath.Join(dir, "a.log")); err != nil {
		t.Fatal(err)
	}
	if res := checkAnalysis(t, dir); !hasGap(res, "What do the files that could not be read contain?") {
		t.Errorf("a missing log is not a gap: %v", res.Gaps)
	}
}

func TestVerifyDoesNotHangOnAPipe(t *testing.T) {
	dir := oneArtifactBundle(t, "auth-log", "a.log", []byte("x\n"))
	p := filepath.Join(dir, "a.log")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan VerifyResult, 1)
	go func() { v, _ := Verify(dir); done <- v }()
	select {
	case v := <-done:
		if v.OK() {
			t.Errorf("a pipe in place of a log was accepted: %+v", v)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Verify blocks on a pipe")
	}
}

func TestVerifyDoesNotPassADirectoryItCannotList(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lists every directory")
	}
	dir := oneArtifactBundle(t, "auth-log", "a.log", []byte("x\n"))
	closed := filepath.Join(dir, "closed")
	if err := os.Mkdir(closed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(closed, "planted"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) }) //nolint:gosec // a directory needs its execute bit
	if v, err := Verify(dir); err == nil && v.OK() {
		t.Error("a bundle holding a directory that could not be listed was verified")
	}
}
