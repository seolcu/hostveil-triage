package triage

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // G501: the checksum dpkg records
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/seolcu/hostveil-triage/internal/platform"
)

// Options configures one collection.
type Options struct {
	Out     string        // bundle directory; must not exist or be empty
	Since   time.Duration // how far back logs and file changes are read
	Root    string        // filesystem root, "/" outside tests
	Runner  platform.CommandRunner
	Version string
	Now     func() time.Time
	// Hostveil is the path of the hostveil binary whose forensic-readiness
	// check is recorded in the bundle. Empty means it is not installed.
	Hostveil string
	// Exe is this binary's path, hashed into the manifest so the bundle
	// names exactly which collector produced it.
	Exe string
	// SignKey is an optional Ed25519 PKCS#8 private key PEM path. When set,
	// Run signs manifest.json and writes manifest.sig beside it.
	SignKey string
	// TSAURL is an optional RFC 3161 Time Stamping Authority endpoint URL.
	// When set, Run requests a trusted timestamp over manifest.json and
	// writes manifest.tsr beside it.
	TSAURL string
}

// maxFileCopy bounds one copied file. A log larger than this is recorded
// with an error, because a cut log would look complete.
const maxFileCopy = 512 << 20

// maxWalk bounds how many entries one filesystem walk visits, so a media
// library under /home does not hold up the collection.
const maxWalk = 400000

// commandTimeout bounds one command. Package verification reads every
// installed file and is the slow one.
const commandTimeout = 10 * time.Minute

type collector struct {
	opts      Options
	out       string
	since     time.Time
	seq       int
	artifacts []Artifact
	psAt      time.Time // when ps was started; see procExe

	divertedTime time.Duration       // spent in movedByDiversion
	checksums    map[string]dpkgSums // by package; see dpkgChecksums
}

// Collect gathers the evidence bundle. It returns the manifest it wrote.
func Collect(ctx context.Context, opts Options) (*Manifest, error) {
	if opts.Root == "" {
		opts.Root = "/"
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Since <= 0 {
		opts.Since = 30 * 24 * time.Hour
	}
	out, err := filepath.Abs(opts.Out)
	if err != nil {
		return nil, err
	}
	if entries, err := os.ReadDir(out); err == nil && len(entries) > 0 {
		return nil, fmt.Errorf("%s already exists and is not empty; choose another directory", out)
	}
	if err := os.MkdirAll(filepath.Join(out, "artifacts"), 0o700); err != nil {
		return nil, err
	}

	start := opts.Now().UTC()
	c := &collector{opts: opts, out: out, since: start.Add(-opts.Since)}

	// Phase 1: running processes, connections and logged-in users.
	c.command(ctx, 1, "uname", "uname", "-a")
	c.psAt = opts.Now()
	c.command(ctx, 1, "ps", "ps", "-eo", "pid=,ppid=,user:32=,etimes=,args=")
	c.procExe(1)
	c.procLDPreload(1)
	c.command(ctx, 1, "ss", "ss", "-tunapH")
	c.command(ctx, 1, "ip-addr", "ip", "-br", "addr")
	c.command(ctx, 1, "ip-route", "ip", "route")
	c.command(ctx, 1, "who", "who", "-a")
	c.command(ctx, 1, "last", "last", "-F", "-w")
	c.command(ctx, 1, "lsmod", "lsmod")
	c.sysModules(1)
	c.command(ctx, 1, "bpftool-prog", "bpftool", "-j", "prog", "show")
	c.files(1, "kernel-taint", "/proc/sys/kernel/tainted")
	runtime := c.containerRuntime(ctx)
	containers := c.collectContainersVolatile(ctx, runtime)

	// Phase 2: files that start programs at boot or login, and whether
	// installed files still match their packages.
	c.files(2, "passwd", "/etc/passwd")
	c.files(2, "group", "/etc/group")
	c.shadowSummary(2)
	c.files(2, "sudoers", "/etc/sudoers", "/etc/sudoers.d/*")
	c.files(2, "sshd-dropin", "/etc/ssh/sshd_config.d/*.conf")
	c.files(2, "preload", "/etc/ld.so.preload")
	c.files(2, "cron", "/etc/crontab", "/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*",
		"/etc/cron.weekly/*", "/etc/cron.monthly/*", "/var/spool/cron/*", "/var/spool/cron/crontabs/*")
	c.files(2, "unit", "/etc/systemd/system/*.service", "/etc/systemd/system/*.timer",
		"/etc/systemd/system/*/*.service", "/etc/systemd/system/*/*.timer", "/etc/rc.local")
	c.files(2, "user-unit", c.homeGlobs(".config/systemd/user/*.service", ".config/systemd/user/*.timer")...)
	c.files(2, "profile", append([]string{"/etc/profile.d/*"}, c.homeGlobs(".bashrc", ".profile", ".bash_profile")...)...)
	c.files(2, "authorized_keys", c.homeGlobs(".ssh/authorized_keys", ".ssh/authorized_keys2")...)
	c.homeLinks(2)
	c.command(ctx, 2, "auditctl", "auditctl", "-l")
	recent := c.walk(ctx, 2, "recent-files", recentRoots, func(st fileStat, _ fs.FileMode) bool {
		return !st.mtime.Before(c.since) || !st.ctime.Before(c.since)
	})
	suid := c.walk(ctx, 2, "suid", suidRoots, func(_ fileStat, m fs.FileMode) bool {
		return m&fs.ModeSetuid != 0 && m.IsRegular()
	})
	// A package installing a file leaves its archive's old mtime under a new
	// ctime, which looks like backdating. The owner tells the two apart.
	var owned []string
	for _, p := range recent {
		if persistencePath(p) {
			owned = append(owned, p)
		}
	}
	c.packageOwners(ctx, 2, append(suid, owned...))
	c.packageVerify(ctx, 2)

	// Phase 3: logs, copied byte for byte, rotated and compressed ones included.
	c.files(3, "auth-log", "/var/log/auth.log*", "/var/log/secure*")
	c.files(3, "web-log", "/var/log/apache2/*access*.log*", "/var/log/apache2/access.log*",
		"/var/log/nginx/*access*.log*", "/var/log/httpd/*access*",
		"/var/log/caddy/*access*", "/var/log/traefik/*access*")
	c.files(3, "audit-log", "/var/log/audit/audit.log*")
	c.files(3, "fail2ban-log", "/var/log/fail2ban.log*")
	c.collectContainerLogs(ctx, runtime, containers)
	c.command(ctx, 3, "journal-sshd", "journalctl", "-q", "--no-pager", "-o", "short-iso",
		"--since", c.since.Format("2006-01-02 15:04:05"), "-t", "sshd", "-t", "sshd-session")
	c.command(ctx, 3, "journal-boots", "journalctl", "-q", "--no-pager", "--list-boots")
	c.command(ctx, 3, "timedatectl", "timedatectl", "show")
	c.stat(3, "log-sizes", "/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog", "/var/log/auth.log", "/var/log/syslog")

	m := &Manifest{
		Tool:       "hostveil triage",
		Version:    opts.Version,
		Host:       hostname(),
		Operator:   operator(),
		StartedUTC: start,
		Since:      c.since,
		Artifacts:  c.artifacts,
		Note: "Every artifact was written once and hashed as written. Re-hash with " +
			"`hostveil triage verify <dir>`; record the manifest hash printed at the end of collection somewhere this host cannot reach.",
	}
	if opts.Exe != "" {
		m.BinarySHA256, _ = hashFile(opts.Exe)
	}
	if b, err := os.ReadFile(filepath.Join(out, c.pathOf("uname"))); err == nil { //nolint:gosec // an artifact this run just wrote
		m.Kernel = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(filepath.Join(out, c.pathOf("timedatectl"))); err == nil { //nolint:gosec // an artifact this run just wrote
		m.ClockSynced = platform.ShowProperty(string(b), "NTPSynchronized")
	}
	return m, nil
}

// recentRoots are the directories whose recent changes go into the timeline.
var recentRoots = []string{"/etc", "/usr/bin", "/usr/sbin", "/usr/local", "/opt", "/var/www", "/srv",
	"/root", "/home", "/tmp", "/var/tmp", "/dev/shm", "/var/spool/cron"}

// suidRoots are walked for setuid files. Container and snap image stores
// are left out, because their setuid files belong to the images.
var suidRoots = []string{"/usr", "/bin", "/sbin", "/opt", "/srv", "/home", "/root", "/tmp", "/var/tmp", "/dev/shm", "/var/www", "/var/spool"}

var walkSkip = []string{"/proc", "/sys", "/var/lib/docker", "/var/lib/containerd", "/var/lib/containers", "/var/lib/snapd", "/snap"}

func (c *collector) next(name, ext string) string {
	c.seq++
	return fmt.Sprintf("artifacts/%02d_%s.%s", c.seq, name, ext)
}

func (c *collector) pathOf(name string) string {
	for _, a := range c.artifacts {
		if a.Name == name {
			return a.Path
		}
	}
	return ""
}

func (c *collector) host(p string) string { return filepath.Join(c.opts.Root, p) }

// record writes data as a new artifact and appends it to the manifest.
func (c *collector) record(a Artifact, data []byte) {
	full := filepath.Join(c.out, a.Path)
	_ = os.MkdirAll(filepath.Dir(full), 0o700)
	if err := os.WriteFile(full, data, 0o400); err != nil && a.Error == "" {
		a.Error = "writing the artifact: " + err.Error()
	}
	sum := sha256.Sum256(data)
	a.SHA256 = hex.EncodeToString(sum[:])
	a.Size = int64(len(data))
	a.CollectedAt = c.opts.Now().UTC()
	c.artifacts = append(c.artifacts, a)
}

func (c *collector) command(ctx context.Context, phase int, name string, argv ...string) {
	a := Artifact{Name: name, Path: c.next(name, "txt"), Phase: phase, Kind: "command", Argv: argv}
	if !platform.Has(c.opts.Runner, argv[0]) {
		a.Error = argv[0] + " is not installed"
		c.record(a, nil)
		return
	}
	cctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	out, err := c.opts.Runner.Run(cctx, argv[0], argv[1:]...)
	if err != nil {
		// Kept with the output: rpm -Va and last exit non-zero on
		// ordinary answers, and grep-shaped tools exit 1 for "none".
		a.Error = err.Error()
	}
	c.record(a, out)
}

// procExe lists each process's executable as the kernel resolves it. A
// binary deleted after it started reads "(deleted)", which ps cannot show.
// A deleted or memfd executable is also hashed through /proc/<pid>/exe, because
// it is gone once the process exits.
func (c *collector) procExe(phase int) {
	a := Artifact{Name: "proc-exe", Path: c.next("proc-exe", "tsv"), Phase: phase, Kind: "procfs", Source: "/proc/*/exe"}
	entries, err := os.ReadDir(c.host("/proc"))
	if err != nil {
		a.Error = err.Error()
	}
	var b strings.Builder
	var deleted strings.Builder
	var pidAges strings.Builder
	var denied int
	var unhashed []string
	// ps must have listed any process that was already running when it
	// started and still is. The extra second covers the rounding of both
	// clocks. The age comes from the kernel's start time: the mtime of
	// /proc/<pid> is when somebody first looked at it.
	minAge := c.opts.Now().Sub(c.psAt) + time.Second
	uptime := c.uptime()
	selfPID := strconv.Itoa(os.Getpid())
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		exePath := c.host("/proc/" + e.Name() + "/exe")
		target, err := os.Readlink(exePath)
		if err != nil {
			// Kernel threads have no exe, and a process may have exited.
			if errors.Is(err, fs.ErrPermission) {
				denied++
			}
			continue
		}
		fmt.Fprintf(&b, "%s\t%s\n", e.Name(), field(target))
		if e.Name() != selfPID {
			if age, ok := c.processAge(e.Name(), uptime); ok && age >= minAge {
				fmt.Fprintf(&pidAges, "%s\t%d\t%s\n", e.Name(), int64(age.Seconds()), field(target))
			}
		}
		if strings.HasSuffix(target, " (deleted)") || strings.HasPrefix(target, "memfd:") || strings.HasPrefix(target, "/memfd:") {
			if sum, sz, err := hashFileLimited(exePath, maxFileCopy); err == nil {
				fmt.Fprintf(&deleted, "%s\t%s\t%d\t%s\n", e.Name(), field(target), sz, sum)
			} else {
				unhashed = append(unhashed, "process "+e.Name()+": "+reason(err))
			}
		}
	}
	if denied > 0 {
		a.Error = fmt.Sprintf("permission denied for %d processes", denied)
	}
	c.record(a, []byte(b.String()))
	// Against a listing that ps did not finish, every missing process would
	// look hidden. A ps that answered and then exited non-zero still counts,
	// or a replaced ps could switch the comparison off.
	psFailed := false
	for _, done := range c.artifacts {
		psFailed = psFailed || done.Name == "ps" && done.Error != "" && !ordinaryExit(done, nil)
	}
	if pidAges.Len() > 0 && !psFailed {
		pa := Artifact{Name: "proc-pids", Path: c.next("proc-pids", "tsv"), Phase: phase, Kind: "procfs", Source: "/proc/* (running before ps)"}
		c.record(pa, []byte(pidAges.String()))
	}
	if deleted.Len() > 0 || len(unhashed) > 0 {
		da := Artifact{Error: summarize(unhashed), Name: "proc-deleted-exe", Path: c.next("proc-deleted-exe", "tsv"), Phase: phase, Kind: "procfs", Source: "/proc/*/exe (deleted|memfd sha256)"}
		c.record(da, []byte(deleted.String()))
	}
}

// uptime reads the seconds since boot, or 0 when they cannot be read.
func (c *collector) uptime() time.Duration {
	b, err := os.ReadFile(c.host("/proc/uptime"))
	if err != nil {
		return 0
	}
	first, _, _ := strings.Cut(string(b), " ")
	sec, err := strconv.ParseFloat(first, 64)
	if err != nil {
		return 0
	}
	return time.Duration(sec * float64(time.Second))
}

// processAge is how long a process has run, from the start time in
// /proc/<pid>/stat. That field counts clock ticks, which Linux fixes at 100
// a second for user space on every architecture Hostveil ships for.
func (c *collector) processAge(pid string, uptime time.Duration) (time.Duration, bool) {
	b, err := os.ReadFile(c.host("/proc/" + pid + "/stat"))
	if err != nil || uptime == 0 {
		return 0, false
	}
	// The command name may hold spaces and parentheses; the fields after the
	// last ")" start with the third, and the start time is the 22nd.
	i := strings.LastIndexByte(string(b), ')')
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(string(b)[i+1:])
	if len(f) < 20 {
		return 0, false
	}
	ticks, err := strconv.ParseInt(f[19], 10, 64)
	if err != nil {
		return 0, false
	}
	return uptime - time.Duration(ticks)*10*time.Millisecond, true
}

// procLDPreload copies only LD_PRELOAD from each process's environment. Other
// variables may hold secrets.
func (c *collector) procLDPreload(phase int) {
	entries, err := os.ReadDir(c.host("/proc"))
	var b strings.Builder
	var missed []string
	if err != nil {
		missed = append(missed, reason(err))
	}
	denied := 0
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		data, err := readFileLimited(c.host("/proc/"+e.Name()+"/environ"), maxEnviron)
		switch {
		case errors.Is(err, fs.ErrPermission):
			denied++
			continue
		case errors.Is(err, errTooLarge):
			missed = append(missed, "process "+e.Name()+": "+err.Error())
			continue
		case err != nil:
			continue // the process exited
		}
		for _, kv := range strings.Split(string(data), "\x00") {
			if val, ok := strings.CutPrefix(kv, "LD_PRELOAD="); ok && strings.TrimSpace(val) != "" {
				fmt.Fprintf(&b, "%s\t%s\n", e.Name(), field(strings.TrimSpace(val)))
			}
		}
	}
	if denied > 0 {
		missed = append(missed, fmt.Sprintf("permission denied for %d processes", denied))
	}
	if b.Len() > 0 || len(missed) > 0 {
		a := Artifact{Error: summarize(missed), Name: "proc-ld-preload", Path: c.next("proc-ld-preload", "tsv"), Phase: phase, Kind: "procfs", Source: "/proc/*/environ (LD_PRELOAD only)"}
		c.record(a, []byte(b.String()))
	}
}

// maxEnviron is above the 6 MiB Linux allows for arguments and environment.
const maxEnviron = 8 << 20

var errTooLarge = errors.New("larger than the collection limit")

// readFileLimited fails on a file over limit, because a cut one looks complete.
func readFileLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // procfs path under configured root
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		return nil, errTooLarge
	}
	return b, err
}

// hashFileLimited fails on a file over limit: the hash of a part matches nothing.
func hashFileLimited(path string, limit int64) (string, int64, error) {
	f, err := os.Open(path) //nolint:gosec // procfs exe path under configured root
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, limit+1))
	if err != nil {
		return "", 0, err
	}
	if n > limit {
		return "", 0, errTooLarge
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// sysModules records loadable kernel modules visible under /sys/module/*/initstate.
// A rootkit that removes itself from /proc/modules, which lsmod reads, can still
// be listed there.
func (c *collector) sysModules(phase int) {
	a := Artifact{Name: "sys-modules", Path: c.next("sys-modules", "tsv"), Phase: phase, Kind: "sysfs", Source: "/sys/module/*/initstate"}
	entries, err := os.ReadDir(c.host("/sys/module"))
	if err != nil {
		a.Error = err.Error()
		c.record(a, nil)
		return
	}
	var b strings.Builder
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		data, err := os.ReadFile(c.host("/sys/module/" + e.Name() + "/initstate"))
		if err != nil {
			continue // built-in module, not an LKM
		}
		fmt.Fprintf(&b, "%s\t%s\n", e.Name(), strings.TrimSpace(string(data)))
	}
	c.record(a, []byte(b.String()))
}

func (c *collector) glob(patterns ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range patterns {
		m, _ := filepath.Glob(c.host(p))
		for _, f := range m {
			rel := "/" + strings.TrimPrefix(strings.TrimPrefix(f, filepath.Clean(c.opts.Root)), "/")
			if seen[rel] {
				continue
			}
			if st, err := os.Lstat(f); err != nil || !st.Mode().IsRegular() {
				continue
			}
			seen[rel] = true
			out = append(out, rel)
		}
	}
	sort.Strings(out)
	return out
}

// files copies every regular file the patterns match, byte for byte.
func (c *collector) files(phase int, name string, patterns ...string) {
	for _, p := range c.glob(patterns...) {
		a := Artifact{Name: name, Path: c.fileArtifactPath(name, p), Phase: phase, Kind: "file", Source: p}
		data, err := platform.ReadFileNoFollow(c.host(p), maxFileCopy)
		if err != nil {
			a.Error = err.Error()
			data = nil
		}
		c.record(a, data)
	}
	if missed := c.missed(patterns...); len(missed) > 0 {
		c.record(Artifact{Name: name, Path: c.next(name+"-missed", "txt"), Phase: phase, Kind: "file",
			Source: strings.Join(patterns, " "), Error: summarize(missed)}, nil)
	}
}

// fileArtifactPath picks the bundle path for a copied host file. Linux names
// can hold backslashes (including systemd \x2d escapes) or non-UTF-8 bytes,
// which manifest paths cannot carry safely, so those get a generated name.
func (c *collector) fileArtifactPath(name, p string) string {
	if !strings.Contains(p, `\`) && utf8.ValidString(p) {
		return "artifacts/files" + p
	}
	ext := "txt"
	switch e := strings.TrimPrefix(path.Ext(p), "."); e {
	case "gz", "xz", "bz2", "zst":
		ext = e
	}
	return c.next(name, ext)
}

// missed says which places the patterns cover but glob cannot read:
// directories without permission, and symlinks, which are never followed.
func (c *collector) missed(patterns ...string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p, why string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p+": "+why)
		}
	}
	for _, pattern := range patterns {
		dirs, _ := filepath.Glob(c.host(filepath.Dir(pattern)))
		if len(dirs) == 0 {
			dirs = []string{c.host(filepath.Dir(pattern))}
		}
		base := filepath.Base(pattern)
		for _, dir := range dirs {
			if _, err := os.Lstat(dir); errors.Is(err, fs.ErrPermission) {
				add(c.rel(dir), "permission denied")
				continue
			}
			var matches []string
			if !strings.ContainsAny(base, "*?[") {
				full := filepath.Join(dir, base)
				_, err := os.Lstat(full)
				if errors.Is(err, fs.ErrPermission) {
					add(c.rel(full), "permission denied")
					continue
				}
				if err == nil {
					matches = []string{full}
				}
			} else {
				entries, err := os.ReadDir(dir)
				if errors.Is(err, fs.ErrPermission) {
					add(c.rel(dir), "permission denied")
					continue
				}
				if err != nil {
					continue
				}
				for _, e := range entries {
					if ok, _ := filepath.Match(base, e.Name()); ok {
						matches = append(matches, filepath.Join(dir, e.Name()))
					}
				}
			}
			for _, m := range matches {
				st, err := os.Lstat(m)
				if err != nil || st.Mode()&fs.ModeSymlink == 0 {
					continue
				}
				// The patterns reach a linked directory's files by name.
				if to, err := os.Stat(m); err == nil && to.IsDir() {
					continue
				}
				if target, err := os.Readlink(m); err == nil && !ordinaryLink(target) {
					add(c.rel(m), "a symlink to "+target+", not followed")
				}
			}
		}
	}
	return out
}

// ordinaryLink reports whether a symlink is one systemctl makes: to an
// installed unit, or to /dev/null for a masked one. Container images also link
// their logs to the standard streams.
func ordinaryLink(target string) bool {
	for _, dir := range []string{"/usr/lib/systemd/", "/lib/systemd/", "/etc/systemd/", "/dev/std"} {
		if strings.HasPrefix(target, dir) && filepath.Clean(target) == target {
			return true
		}
	}
	return target == "/dev/null"
}

// summarize joins the first few reasons and counts the rest.
func summarize(reasons []string) string {
	const shown = 10
	if len(reasons) <= shown {
		return strings.Join(reasons, "; ")
	}
	return fmt.Sprintf("%s; and %d more", strings.Join(reasons[:shown], "; "), len(reasons)-shown)
}

// rel is the host path of a file under the collection root.
func (c *collector) rel(full string) string {
	return "/" + strings.TrimPrefix(strings.TrimPrefix(full, filepath.Clean(c.opts.Root)), "/")
}

// homes lists home directories from /etc/passwd, root's included.
func (c *collector) homes() []string {
	b, err := os.ReadFile(c.host("/etc/passwd"))
	if err != nil {
		return []string{"/root"}
	}
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 || f[5] == "" || f[5] == "/" || f[5] == "/nonexistent" || seen[f[5]] {
			continue
		}
		seen[f[5]] = true
		out = append(out, f[5])
	}
	return out
}

func (c *collector) homeGlobs(rels ...string) []string {
	var out []string
	for _, h := range c.homes() {
		for _, r := range rels {
			out = append(out, filepath.Join(h, r))
		}
	}
	return out
}

// homeLinks records where each account's shell history points. A link to
// /dev/null means no history is written.
func (c *collector) homeLinks(phase int) {
	a := Artifact{Name: "history-links", Path: c.next("history-links", "tsv"), Phase: phase, Kind: "walk"}
	var b strings.Builder
	var missed []string
	for _, h := range c.homes() {
		for _, f := range []string{".bash_history", ".zsh_history", ".ash_history", ".mysql_history"} {
			p := filepath.Join(h, f)
			st, err := os.Lstat(c.host(p))
			if err != nil {
				if !absent(err) {
					missed = append(missed, p+": "+reason(err))
				}
				continue
			}
			target := ""
			if st.Mode()&fs.ModeSymlink != 0 {
				target, _ = os.Readlink(c.host(p))
			}
			fmt.Fprintf(&b, "%s\t%d\t%s\n", field(p), st.Size(), field(target))
		}
	}
	a.Error = summarize(missed)
	c.record(a, []byte(b.String()))
}

// shadowSummary records which accounts have a password, none, or a locked
// one. The hashes are left out, because a bundle may be handed to someone else.
func (c *collector) shadowSummary(phase int) {
	a := Artifact{Name: "shadow-summary", Path: c.next("shadow-summary", "tsv"), Phase: phase, Kind: "derived", Source: "/etc/shadow"}
	b, err := os.ReadFile(c.host("/etc/shadow"))
	if err != nil {
		a.Error = err.Error()
		c.record(a, nil)
		return
	}
	var out strings.Builder
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 3 {
			continue
		}
		state := "password"
		switch {
		case f[1] == "":
			state = "empty"
		case strings.HasPrefix(f[1], "!") || strings.HasPrefix(f[1], "*"):
			state = "locked"
		}
		fmt.Fprintf(&out, "%s\t%s\t%s\n", f[0], state, f[2])
	}
	c.record(a, []byte(out.String()))
}

// fileStat is the part of stat(2) the walks record. Filled per platform in
// stat_*.go: the field names differ between Linux and the BSDs.
type fileStat struct {
	dev          uint64
	uid          uint32
	size         int64
	mtime, ctime time.Time
}

// These start the error of a walk that was cancelled or reached maxWalk. diff
// matches both. v1.0.0 and v1.0.1 write only walkStopped, because cancelling a
// collection did not end their walks.
const (
	walkInterrupted = "interrupted"
	walkStopped     = "stopped after "
)

const walkHeader = "path\tmode\tuid\tsize\tmtime\tctime\n"

// field keeps a name chosen by another account from ending its row early, which
// would hide the file or forge a second row.
func field(s string) string { return fieldEscaper.Replace(s) }

var fieldEscaper = strings.NewReplacer("\t", `\t`, "\n", `\n`, "\r", `\r`)

func walkRow(p string, st fileStat, m fs.FileMode) string {
	return fmt.Sprintf("%s\t%s\t%d\t%d\t%s\t%s\n", field(p), m, st.uid, st.size,
		st.mtime.Format(time.RFC3339), st.ctime.Format(time.RFC3339))
}

// walk lists files under roots that keep matches, without crossing into
// another filesystem from each root. It returns the matching host paths.
func (c *collector) walk(ctx context.Context, phase int, name string, roots []string, keep func(fileStat, fs.FileMode) bool) []string {
	a := Artifact{Name: name, Path: c.next(name, "tsv"), Phase: phase, Kind: "walk", Source: strings.Join(roots, " ")}
	var (
		b       strings.Builder
		matched []string
		visited int
		missed  []string
	)
	b.WriteString(walkHeader)
	errTrunc := errors.New("truncated")
	for _, root := range roots {
		rst, err := os.Lstat(c.host(root))
		if err != nil && !absent(err) {
			missed = append(missed, root+": "+reason(err))
		}
		if err != nil || !rst.IsDir() {
			continue
		}
		rs, ok := statOf(rst)
		if !ok {
			continue
		}
		dev := rs.dev
		err = filepath.WalkDir(c.host(root), func(full string, d fs.DirEntry, err error) error {
			p := c.rel(full)
			if err != nil {
				if !absent(err) {
					missed = append(missed, p+": "+reason(err))
				}
				return nil
			}
			if d.IsDir() {
				if full == c.out || strings.HasPrefix(full+"/", c.out+"/") {
					return filepath.SkipDir
				}
				for _, s := range walkSkip {
					if p == s {
						return filepath.SkipDir
					}
				}
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			visited++
			if visited > maxWalk {
				return errTrunc
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			st, ok := statOf(info)
			if !ok {
				return nil
			}
			if d.IsDir() && st.dev != dev {
				missed = append(missed, p+": another filesystem, not walked")
				return filepath.SkipDir
			}
			if !d.IsDir() && keep(st, info.Mode()) {
				b.WriteString(walkRow(p, st, info.Mode()))
				matched = append(matched, p)
			}
			return nil
		})
		if errors.Is(err, errTrunc) {
			missed = append([]string{fmt.Sprintf(walkStopped+"%d entries; the listing is incomplete", maxWalk)}, missed...)
			break
		}
	}
	if ctx.Err() != nil {
		missed = append([]string{walkInterrupted + "; the listing is incomplete"}, missed...)
	}
	a.Error = summarize(missed)
	c.record(a, []byte(b.String()))
	return matched
}

// absent reports whether a path does not exist, also because a parent, such as
// a home of /dev/null, is not a directory.
func absent(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// reason is an error without the path, which holds the collection root.
func reason(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

func (c *collector) stat(phase int, name string, paths ...string) {
	a := Artifact{Name: name, Path: c.next(name, "tsv"), Phase: phase, Kind: "walk", Source: strings.Join(paths, " ")}
	var b strings.Builder
	var missed []string
	b.WriteString(walkHeader)
	for _, p := range paths {
		info, err := os.Lstat(c.host(p))
		if err != nil {
			if !absent(err) {
				missed = append(missed, p+": "+reason(err))
			}
			continue
		}
		if st, ok := statOf(info); ok {
			b.WriteString(walkRow(p, st, info.Mode()))
		}
	}
	a.Error = summarize(missed)
	c.record(a, []byte(b.String()))
}

// packageOwners asks the package manager which package owns each setuid file.
func (c *collector) packageOwners(ctx context.Context, phase int, paths []string) {
	tool := []string{"dpkg", "-S"}
	if !platform.Has(c.opts.Runner, "dpkg") && platform.Has(c.opts.Runner, "rpm") {
		tool = []string{"rpm", "-qf"}
	}
	a := Artifact{Name: "pkg-owner", Path: c.next("pkg-owner", "txt"), Phase: phase, Kind: "command", Argv: append(tool, "<setuid and recently changed start-up files>")}
	if !platform.Has(c.opts.Runner, tool[0]) {
		a.Error = "no package manager to ask"
		c.record(a, nil)
		return
	}
	owner := c.rpmOwner
	if tool[0] == "dpkg" {
		owner = c.dpkgOwner
	}
	var b strings.Builder
	var missed []string
	seen := map[string]bool{}
	for _, p := range paths {
		if seen[p] {
			continue
		}
		seen[p] = true
		name, err := owner(ctx, p)
		// One file without an answer must not hide the ones after it.
		var none noAnswer
		if errors.As(err, &none) {
			missed = append(missed, oneLine(p)+": "+oneLine(err.Error()))
			continue
		}
		if err != nil {
			missed = append([]string{"stopped at " + oneLine(p) + ": " + Printable(err.Error())}, missed...)
			break
		}
		if name == "" {
			name = "-"
		}
		fmt.Fprintf(&b, "%s\t%s\n", field(p), name)
	}
	a.Error = summarize(missed)
	c.record(a, []byte(b.String()))
}

// noAnswer is why the owner of one file is unknown, where the package manager
// still answers for others.
type noAnswer string

func (e noAnswer) Error() string { return string(e) }

func (c *collector) askPackages(ctx context.Context, argv ...string) (out, stderr []byte, cut bool, err error) {
	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	return c.opts.Runner.RunStderr(cctx, argv[0], argv[1:]...)
}

// rpmOwner returns the package that owns p, or "" for none.
func (c *collector) rpmOwner(ctx context.Context, p string) (string, error) {
	ask := func(p string) (string, error) {
		out, stderr, _, err := c.askPackages(ctx, "rpm", "-qf", p)
		if isNotOwned("rpm", p, out, stderr, false, err) {
			return "", nil
		}
		if err == nil {
			return strings.TrimSpace(string(out)), nil
		}
		if why := rpmCannotFind(p, stderr, err); why != "" {
			return "", noAnswer("rpm could not find it when asked for its owner: " + why)
		}
		return "", err
	}
	owner, err := ask(p)
	if alias := unmergedPath(p); owner == "" && err == nil && alias != "" {
		owner, err = ask(alias)
		// p itself was there and has no owner.
		var none noAnswer
		if errors.As(err, &none) {
			return "", nil
		}
	}
	return owner, err
}

// rpmCannotFind returns the reason in rpm's answer that it could not look at p,
// which is the last thing it writes, or "" for any other failure.
func rpmCannotFind(p string, stderr []byte, err error) string {
	if code, exited := platform.ExitCode(err); !exited || code != 1 {
		return ""
	}
	answer := "error: file " + p + ": "
	i := strings.LastIndex(string(stderr), answer)
	if i < 0 {
		return ""
	}
	why, ended := strings.CutSuffix(string(stderr[i+len(answer):]), "\n")
	if !ended || strings.Contains(why, "\n") {
		return ""
	}
	return why
}

// dpkgOwner returns what dpkg -S names as the owner of p, or "" when no package
// has it. A diversion is not an owner: anyone can add one for any path. It is
// returned only for a path a package has, or for the file it moved away.
func (c *collector) dpkgOwner(ctx context.Context, p string) (string, error) {
	found, err := c.dpkgSearch(ctx, p)
	if err != nil {
		return "", err
	}
	// On a merged-/usr system dpkg still records many files under the
	// path the package shipped them at, such as /bin.
	if alias := unmergedPath(p); found.packages == "" && alias != "" {
		other, err := c.dpkgSearch(ctx, alias)
		if err != nil {
			return "", err
		}
		found.packages = other.packages
		if found.diversion == "" {
			found.diversion, found.from = other.diversion, other.from
		}
	}
	if found.packages == "" && found.from != "" {
		if moved, err := c.movedByDiversion(ctx, p, found.from); err != nil || !moved {
			return "", err
		}
		return found.diversion, nil
	}
	if found.packages != "" && found.diversion != "" {
		return found.diversion, nil
	}
	owner, _, _ := strings.Cut(found.packages, ":")
	return owner, nil
}

// dpkgFound is an answer of dpkg -S about one path.
type dpkgFound struct {
	packages  string // "libc6:arm64, libc6:armhf", "" for none
	diversion string // "local diversion from" or "diversion by dash from"
	from      string // the path whose file a diversion moves to this one
}

// dpkgPackages matches the packages in front of a path. A diversion's line has
// a space without a comma there, whatever package name it was added under.
var dpkgPackages = regexp.MustCompile(`^[^\s:,]+(:[^\s:,]+)?(, [^\s:,]+(:[^\s:,]+)?)*$`)

func (c *collector) dpkgSearch(ctx context.Context, p string) (dpkgFound, error) {
	var f dpkgFound
	pattern := dpkgLiteral.Replace(p)
	out, stderr, cut, err := c.askPackages(ctx, "dpkg", "-S", pattern)
	if isNotOwned("dpkg", pattern, out, stderr, cut, err) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	last := ""
	for _, l := range strings.Split(string(out), "\n") {
		if names, ok := strings.CutSuffix(l, ": "+p); ok && dpkgPackages.MatchString(names) {
			f.packages = names
		} else if strings.HasPrefix(l, "local diversion ") || strings.HasPrefix(l, "diversion by ") {
			if f.diversion == "" {
				label, _, _ := strings.Cut(l, ":")
				f.diversion = Printable(label)
			}
			// The line before has the same start and names the other path.
			if start, ok := strings.CutSuffix(l, " to: "+p); ok {
				f.from, _ = strings.CutPrefix(last, start+" from: ")
				if f.from == last {
					f.from = ""
				}
			}
		}
		last = l
	}
	if f == (dpkgFound{}) && len(bytes.TrimSpace(out)) > 0 {
		return f, noAnswer("dpkg gave an answer that names neither a package nor a diversion")
	}
	return f, nil
}

// Bounds on comparing the setuid files that diversions name: the size of one, far
// above any packaged setuid program, and the time for all of them together.
const (
	maxDivertedFile = 256 << 20
	maxDivertedTime = 2 * time.Minute
)

// movedByDiversion reports whether p is the file a package has at from, kept
// under another name by a diversion. A file it cannot compare has no answer,
// which leaves the ones after it to be asked for.
func (c *collector) movedByDiversion(ctx context.Context, p, from string) (bool, error) {
	start := c.opts.Now()
	defer func() { c.divertedTime += c.opts.Now().Sub(start) }()
	cctx, cancel := context.WithTimeout(ctx, maxDivertedTime-c.divertedTime)
	defer cancel()
	moved, err := c.compareDiverted(cctx, p, from)
	switch {
	case err == nil:
		return moved, nil
	case ctx.Err() != nil:
		return false, ctx.Err()
	case cctx.Err() != nil:
		return false, noAnswer("comparing the files that diversions moved took too long")
	}
	return false, err
}

// compareDiverted does so by the checksum the package recorded, because
// dpkg --verify says nothing about a diverted file. dpkg does not record that a
// program was setuid, so a setuid copy of any packaged program also passes.
func (c *collector) compareDiverted(ctx context.Context, p, from string) (bool, error) {
	info, err := os.Lstat(c.host(p))
	if err != nil {
		return false, noAnswer(reason(err))
	}
	var recorded []string
	var unread error
	for _, name := range []string{from, unmergedPath(from), "/usr" + from} {
		if name == "" {
			continue
		}
		found, err := c.dpkgSearch(ctx, name)
		if err != nil {
			return false, err
		}
		if found.packages == "" {
			continue
		}
		if info.Mode()&fs.ModeSetuid == 0 {
			return true, nil
		}
		for _, pkg := range strings.Split(found.packages, ", ") {
			sums, err := c.dpkgChecksums(ctx, pkg)
			if err != nil {
				unread = noAnswer("the checksums of " + pkg + " could not be read: " + err.Error())
			}
			for _, l := range strings.Split(sums, "\n") {
				if sum, path, ok := strings.Cut(l, "  "); ok && dpkgPath(path) == dpkgPath(name) {
					recorded = append(recorded, sum)
				}
			}
		}
	}
	if len(recorded) > 0 {
		sum, err := md5File(ctx, c.host(p), maxDivertedFile)
		if err != nil {
			return false, noAnswer(reason(err))
		}
		if slices.Contains(recorded, sum) {
			return true, nil
		}
	}
	return false, unread
}

// dpkgPath is a path as dpkg compares it: a package can write /usr/bin/su in its
// md5sums as usr/bin/su, ./usr/bin/su or /usr/bin/su.
func dpkgPath(p string) string {
	for strings.HasPrefix(p, "/") || strings.HasPrefix(p, "./") {
		p = p[1:]
	}
	return strings.TrimSuffix(p, "/")
}

// dpkgSums is the md5sums file of a package, and why it may lack lines.
type dpkgSums struct {
	text string
	err  error
}

// dpkgChecksums returns the md5sums file of an installed package, or "" when it
// has none. dpkg writes one for every package that does not bring its own. Each
// package is asked for once, so one that hangs costs its timeout once.
func (c *collector) dpkgChecksums(ctx context.Context, pkg string) (string, error) {
	if s, ok := c.checksums[pkg]; ok {
		return s.text, s.err
	}
	out, stderr, _, err := c.askPackages(ctx, "dpkg-query", "--control-show", pkg, "md5sums")
	if code, _ := platform.ExitCode(err); code == 2 && strings.HasSuffix(string(stderr), "control file 'md5sums' does not exist\n") {
		err = nil
	}
	s := dpkgSums{text: string(out), err: err}
	if c.checksums == nil {
		c.checksums = map[string]dpkgSums{}
	}
	c.checksums[pkg] = s
	return s.text, s.err
}

// md5File returns the checksum dpkg records for a file. It opens like hashFile,
// and stops at limit and when ctx ends.
func md5File(ctx context.Context, p string, limit int64) (string, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // a setuid file of the host, only read
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	if fi.Size() > limit {
		return "", errTooLarge
	}
	h := md5.New() //nolint:gosec // G401: the checksum dpkg records
	n, err := io.Copy(h, io.LimitReader(ctxReader{ctx, f}, limit+1))
	if err != nil {
		return "", err
	}
	if n > limit {
		return "", errTooLarge
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ctxReader ends a long read when its context does.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(b []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(b)
}

// dpkgLiteral escapes the wildcards of dpkg -S. Without it a file named
// /usr/bin/pass?d would be answered with the owner of passwd.
var dpkgLiteral = strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`)

// isNotOwned reports whether the tool answered that no package owns p, which is
// the path as it was asked for. The answer must end the output and name p, so a
// file name that quotes such an answer is not one.
func isNotOwned(tool, p string, out, stderr []byte, cut bool, err error) bool {
	code, exited := platform.ExitCode(err)
	if err != nil && (!exited || code != 1) {
		return false
	}
	if tool == "rpm" { // a notice, which rpm writes to stdout and errors to stderr
		return strings.HasSuffix(string(out), "file "+p+" is not owned by any package\n")
	}
	// dpkg warns of every missing file list first, which can push the answer past
	// what is kept. It exits with 1 only for this answer, and with 2 on an error.
	if cut {
		return err != nil && strings.HasPrefix(string(stderr), "dpkg-query: warning: ")
	}
	return strings.HasSuffix(string(stderr), "no path found matching pattern "+p+"\n")
}

func unmergedPath(p string) string {
	for _, d := range []string{"/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib64/"} {
		if strings.HasPrefix(p, d) {
			return strings.TrimPrefix(p, "/usr")
		}
	}
	return ""
}

func (c *collector) packageVerify(ctx context.Context, phase int) {
	switch {
	case platform.Has(c.opts.Runner, "dpkg"):
		c.verify(ctx, phase, "dpkg", "--verify")
	case platform.Has(c.opts.Runner, "rpm"):
		c.verify(ctx, phase, "rpm", "-Va")
	default:
		c.record(Artifact{Name: "pkg-verify", Path: c.next("pkg-verify", "txt"), Phase: phase, Kind: "command",
			Error: "no dpkg or rpm, so installed files were not checked against their packages"}, nil)
	}
}

// verify runs the package check. What it wrote to stderr about evidence it could
// not read goes beside it, because the check can still exit 0 then.
func (c *collector) verify(ctx context.Context, phase int, argv ...string) {
	a := Artifact{Name: "pkg-verify", Path: c.next("pkg-verify", "txt"), Phase: phase, Kind: "command", Argv: argv}
	cctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	out, stderr, cut, err := c.opts.Runner.RunStderr(cctx, argv[0], argv[1:]...)
	if err != nil {
		a.Error = err.Error()
	}
	c.record(a, out)

	found := uncheckedLines(argv[0], string(stderr))
	// An empty list for a failed rpm check says all of stderr was looked at,
	// where the artifact's error holds only its start.
	examined := argv[0] == "rpm" && len(stderr) > 0 && strings.HasPrefix(a.Error, "exit status ")
	if len(found) == 0 && !cut && !examined {
		return
	}
	e := Artifact{Name: verifyStderr, Path: c.next(verifyStderr, "txt"), Phase: phase, Kind: "derived",
		Source: "stderr of " + strings.Join(argv, " ")}
	if cut {
		e.Error = "the package check wrote too many errors and only the first were read"
	}
	c.record(e, []byte(found.text()))
}

// hashFile opens without blocking and refuses anything but a regular file, so
// a pipe put into a bundle cannot hang its verification.
func hashFile(p string) (string, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // this binary, or an artifact of the bundle being sealed
	if err != nil {
		return "", err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return "", err
	} else if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s: not a regular file", p)
	}
	h := sha256.New()
	if _, err := io.Copy(h, bufio.NewReader(f)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hostname() string {
	h, _ := os.Hostname()
	return h
}

// operator is the person behind sudo, when there is one.
func operator() string {
	if u := os.Getenv("SUDO_USER"); u != "" {
		return u + " (via sudo)"
	}
	return os.Getenv("USER")
}
