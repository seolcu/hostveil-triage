package triage

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata" // the machine analysing a bundle may have no zone files

	"github.com/seolcu/hostveil-triage/internal/platform"
)

// maxGzipDecompress bounds the uncompressed bytes read from a single .gz
// artifact so a crafted compressed log cannot exhaust memory.
const maxGzipDecompress = 64 << 20

// bundle is a collected directory opened for analysis.
type bundle struct {
	dir     string
	realDir string
	m       Manifest
	unread  map[string]string // artifact path -> why its text is missing or cut
}

func openBundle(dir string) (*bundle, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	realDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(absDir, "manifest.json")) //nolint:gosec // the bundle the operator named
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("manifest.json: %w", err)
	}
	bun := &bundle{dir: absDir, realDir: realDir, m: m, unread: map[string]string{}}
	for _, a := range m.Artifacts {
		if _, err := bun.artifactPath(a.Path); err != nil {
			return nil, fmt.Errorf("manifest.json: %w", err)
		}
	}
	return bun, nil
}

func (b *bundle) artifactPath(rel string) (string, error) {
	return validateArtifactPath(b.dir, b.realDir, rel)
}

func validateArtifactPath(absDir, realDir, rel string) (string, error) {
	if rel == "" || filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") {
		return "", fmt.Errorf("invalid artifact path %q", rel)
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid artifact path %q", rel)
		}
	}
	clean := filepath.Clean(rel)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("invalid artifact path %q", rel)
	}
	full := filepath.Join(absDir, clean)
	r, err := filepath.Rel(absDir, full)
	if err != nil || r == "." || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("artifact path %q escapes bundle directory", rel)
	}
	cur := full
	for {
		_, lerr := os.Lstat(cur)
		if lerr == nil {
			eval, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return "", fmt.Errorf("artifact path %q cannot be resolved: %w", rel, err)
			}
			er, err := filepath.Rel(realDir, eval)
			escaped := err != nil || er == ".." || strings.HasPrefix(er, ".."+string(filepath.Separator))
			if cur == full && er == "." {
				escaped = true
			}
			if escaped {
				return "", fmt.Errorf("artifact path %q resolves outside bundle directory", rel)
			}
			break
		}
		if !errors.Is(lerr, fs.ErrNotExist) {
			return "", fmt.Errorf("artifact path %q: %w", rel, lerr)
		}
		parent := filepath.Dir(cur)
		if parent == cur || parent == absDir {
			break
		}
		cur = parent
	}
	return full, nil
}

// all returns every artifact with this logical name, oldest log first when
// they are rotations of one log (auth.log.3.gz before auth.log.1 before
// auth.log), so events come out in time order.
func (b *bundle) all(name string) []Artifact {
	var out []Artifact
	for _, a := range b.m.Artifacts {
		// A failed artifact that holds output is read too: rpm -Va exits non-zero
		// when a file differs, and a partial readiness check still has findings.
		if a.Name == name && (a.Error == "" || a.Size > 0) {
			out = append(out, a)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if rotation(out[i].Source) != rotation(out[j].Source) {
			return rotation(out[i].Source) > rotation(out[j].Source)
		}
		return out[i].Path < out[j].Path
	})
	return out
}

var rotationSuffix = regexp.MustCompile(`(?:\.(\d{1,5})|[-.](\d{8})(?:-?\d+)?)(?:\.(?:gz|xz|bz2|zst))?$`)

// rotation ranks a log among its rotations, higher for older. Debian numbers
// them (auth.log.2.gz); Fedora, RHEL and SUSE date them (secure-20261220).
func rotation(p string) int {
	m := rotationSuffix.FindStringSubmatch(p)
	switch {
	case m == nil:
		return 0
	case m[1] != "":
		n, _ := strconv.Atoi(m[1])
		return n
	}
	n, _ := strconv.Atoi(m[2])
	return 100000000 - n
}

func (b *bundle) one(name string) (Artifact, string, bool) {
	as := b.all(name)
	if len(as) == 0 {
		return Artifact{}, "", false
	}
	return as[0], b.text(as[0]), true
}

// text reads an artifact, decompressing a rotated .gz log. What it cannot read
// in full goes into unread, which gaps reports.
func (b *bundle) text(a Artifact) string {
	full, err := b.artifactPath(a.Path)
	if err != nil {
		b.unread[a.Path] = err.Error()
		return ""
	}
	data, err := platform.ReadFileNoFollow(full, maxFileCopy)
	if err != nil {
		b.unread[a.Path] = err.Error()
		return ""
	}
	switch ext := path.Ext(a.Path); ext {
	case ".xz", ".bz2", ".zst":
		b.unread[a.Path] = ext + " files are not decompressed"
		return ""
	case ".gz":
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			b.unread[a.Path] = err.Error()
			return ""
		}
		defer func() { _ = zr.Close() }()
		out, err := io.ReadAll(io.LimitReader(zr, maxGzipDecompress+1))
		if err != nil {
			b.unread[a.Path] = "read only in part: " + err.Error()
		}
		if len(out) > maxGzipDecompress {
			out = out[:maxGzipDecompress]
			b.unread[a.Path] = fmt.Sprintf("only the first %d MiB were read", maxGzipDecompress>>20)
		}
		return string(out)
	}
	return string(data)
}

// location is the time zone of the collected host, which classic syslog,
// fail2ban and journalctl times are written in. A bundle that does not name one
// is read in the zone of the machine analysing it.
func (b *bundle) location() *time.Location {
	if _, text, ok := b.one("timedatectl"); ok {
		if name := platform.ShowProperty(text, "Timezone"); name != "" {
			if loc, err := time.LoadLocation(name); err == nil {
				return loc
			}
		}
	}
	return time.Local
}

type analysis struct {
	owners   map[string]string // path -> package, "-" for none, from pkg-owner
	modified map[string]bool   // paths the package manager says changed
	b        *bundle
	now      time.Time
	since    time.Time
	loc      *time.Location // the collected host's time zone
	res      Result
	sshRead  []located         // what sshLines returned, kept because two rules read it
	twofold  []logLines        // access log lines with a second request after the status
	svcUID   map[string]string // uid -> name of the web-server accounts
}

// Analyze derives indicators, gaps and a timeline from a bundle on disk.
func Analyze(dir string) (*Result, *Manifest, error) {
	b, err := openBundle(dir)
	if err != nil {
		return nil, nil, err
	}
	an := &analysis{b: b, now: b.m.StartedUTC, since: b.m.Since, svcUID: map[string]string{}, loc: b.location()}
	an.loadPackages()
	an.accounts()
	an.ssh()
	an.fail2ban()
	an.web()
	an.processes()
	an.userlandRootkit()
	an.network()
	an.kernel()
	an.audit()
	an.persistence()
	an.persistenceExtended()
	an.containers()
	an.integrity()
	an.antiForensics()
	an.timelineBoots()
	an.gaps()
	an.correlate()

	sort.SliceStable(an.res.Indicators, func(i, j int) bool {
		if an.res.Indicators[i].Verdict.rank() != an.res.Indicators[j].Verdict.rank() {
			return an.res.Indicators[i].Verdict.rank() < an.res.Indicators[j].Verdict.rank()
		}
		if an.res.Indicators[i].ID != an.res.Indicators[j].ID {
			return an.res.Indicators[i].ID < an.res.Indicators[j].ID
		}
		return an.res.Indicators[i].Detail < an.res.Indicators[j].Detail
	})
	sort.SliceStable(an.res.Timeline, func(i, j int) bool {
		if !an.res.Timeline[i].Time.Equal(an.res.Timeline[j].Time) {
			return an.res.Timeline[i].Time.Before(an.res.Timeline[j].Time)
		}
		if an.res.Timeline[i].Source != an.res.Timeline[j].Source {
			return an.res.Timeline[i].Source < an.res.Timeline[j].Source
		}
		return an.res.Timeline[i].What < an.res.Timeline[j].What
	})
	return &an.res, &b.m, nil
}

// IDPrefix namespaces every indicator, so that no indicator ID can be taken for
// a Hostveil finding ID such as ssh.rootlogin.
const IDPrefix = "triage."

func (an *analysis) add(in Indicator) {
	if len(in.MITRE) == 0 {
		in.MITRE = LookupMITRE(in.ID)
	}
	in.ID = IDPrefix + in.ID
	in.First, in.Last = writableTime(in.First), writableTime(in.Last)
	if n := maxEvidence(in.ID); len(in.Evidence) > n {
		in.Evidence = in.Evidence[:n]
	}
	an.res.Indicators = append(an.res.Indicators, in)
}

// maxEvidence bounds the lines an indicator quotes. Ten are enough where the
// rest repeat them. The recent-change indicator asks the reader to recognise
// each file, so it has a higher limit.
func maxEvidence(id string) int {
	if id == IDPrefix+"persistence.recent-change" {
		return 200
	}
	return 10
}

func (an *analysis) event(t time.Time, source, what, artifact string) {
	t = writableTime(t)
	if t.IsZero() || t.Before(an.since) {
		return
	}
	an.res.Timeline = append(an.res.Timeline, Event{Time: t, Source: source, What: what, Artifact: artifact})
}

// writableTime bounds a time read from a log to the years JSON can hold. One
// crafted log line would otherwise make the whole analysis impossible to write.
func writableTime(t time.Time) time.Time {
	switch y := t.Year(); {
	case y > 9999:
		return time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	case y < 1:
		return time.Time{}
	}
	return t
}

func lines(s string) []string { return strings.Split(strings.TrimRight(s, "\n"), "\n") }

// --- accounts ------------------------------------------------------------

var webServerUsers = map[string]bool{"www-data": true, "apache": true, "nginx": true, "http": true}

func (an *analysis) accounts() {
	a, passwd, ok := an.b.one("passwd")
	if !ok {
		return
	}
	for i, l := range lines(passwd) {
		f := strings.Split(l, ":")
		if len(f) < 7 {
			continue
		}
		if webServerUsers[f[0]] {
			an.svcUID[f[2]] = f[0]
		}
		if f[2] == "0" && f[0] != "root" {
			an.add(Indicator{ID: "account.uid0", Verdict: Compromise,
				Title:    "An account other than root has root's user ID",
				Detail:   "Account " + f[0] + " has UID 0, which gives it full root rights under another name. No distribution creates such an account. Intruders do, because it keeps working after root's password is changed.",
				Evidence: []Evidence{{Artifact: a.Path, Line: i + 1, Text: l}}})
		}
	}
	if s, text, ok := an.b.one("shadow-summary"); ok {
		shells := loginShells(passwd)
		for i, l := range lines(text) {
			f := strings.Split(l, "\t")
			if len(f) >= 2 && f[1] == "empty" && shells[f[0]] {
				an.add(Indicator{ID: "account.empty-password", Verdict: Compromise,
					Title:    "A login account has an empty password",
					Detail:   "Account " + f[0] + " can log in without a password. No distribution ships an account like this, so someone on this host removed the password.",
					Evidence: []Evidence{{Artifact: s.Path, Line: i + 1, Text: f[0] + "\tempty"}}})
			}
		}
	}
}

func loginShells(passwd string) map[string]bool {
	out := map[string]bool{}
	for _, l := range lines(passwd) {
		f := strings.Split(l, ":")
		if len(f) >= 7 && !platform.IsNonLoginShell(f[6]) {
			out[f[0]] = true
		}
	}
	return out
}

// --- ssh -----------------------------------------------------------------

var (
	sshRepeat = regexp.MustCompile(`^message repeated (\d+) times: \[ ?(.*?) ?\]\s*$`)
	// sshd writes "for <user> from <address> port <n> ssh2", then for a key
	// ": <type> <fingerprint>" and for a certificate also its ID.
	sshFailedKnown   = regexp.MustCompile(`^Failed \S+ for \S+ from (\S+) port (\d+)(?: ssh2)?(?:: (.*))?$`)
	sshFailedUnknown = regexp.MustCompile(`^Failed \S+ for invalid user .* from (\S+) port (\d+) ssh2(?:: (.*))?$`)
	sshAccepted      = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port \d+(?: ssh2)?(?:: \S+ (SHA256:\S+))?`)
)

// sshFailure is one line sshd logged about a login that failed.
type sshFailure struct {
	ip, port string // port is empty in the "Invalid user" line of older versions
	opening  bool   // "Invalid user", logged once at the start of a connection
	unknown  bool   // the user name does not exist
	key      string // the fingerprint of a refused public key, when logged
}

// failedLogin reads a failed attempt. Whoever connects chooses the name of an
// unknown user and the ID of a certificate, spaces included. opened is the
// address and port of the "Invalid user" line of the same connection, which
// ends with them and so tells the real address from one in either text.
func failedLogin(msg string, opened sshFailure) (f sshFailure, ok bool) {
	if strings.HasPrefix(msg, "Invalid user ") {
		i := strings.LastIndex(msg, " from ")
		if i < 0 {
			return f, false
		}
		ip, rest, _ := strings.Cut(msg[i+len(" from "):], " ")
		f = sshFailure{ip: ip, opening: true, unknown: true}
		if port, ok := strings.CutPrefix(rest, "port "); ok {
			f.port, _, _ = strings.Cut(port, " ")
		}
		return f, f.ip != ""
	}
	method, rest, _ := strings.Cut(msg, " for ")
	isKey := method == "Failed publickey"
	if !isKey && method != "Failed password" && !strings.HasPrefix(method, "Failed keyboard-interactive") {
		return f, false
	}
	f.unknown = strings.HasPrefix(rest, "invalid user ")
	var info string
	if _, after, found := strings.Cut(rest, " from "+opened.ip+" port "+opened.port+" ssh2"); f.unknown && opened.port != "" && found {
		f.ip, f.port, info = opened.ip, opened.port, strings.TrimPrefix(after, ": ")
	} else {
		re := sshFailedKnown
		if f.unknown {
			re = sshFailedUnknown
		}
		if m := re.FindStringSubmatch(msg); m != nil {
			f.ip, f.port, info = m[1], m[2], m[3]
		} else if i := strings.LastIndex(rest, " from "); i >= 0 {
			f.ip, _, _ = strings.Cut(rest[i+len(" from "):], " ")
		}
	}
	if w := strings.Fields(info); isKey && len(w) >= 2 {
		f.key = w[1]
	}
	return f, f.ip != ""
}

// sshConn is what has been counted of one connection. Its last count may be
// for a line that sshd logs beside the password's own.
type sshConn struct {
	port        string
	unknown     bool
	counted     bool
	pendingName bool
	pendingKey  bool
}

// sshKeys is what one address offered. conns are the connections that sent keys
// and no password, and counted is what the address was charged for keys.
type sshKeys struct {
	seen           map[string]bool
	conns, counted int
}

// agentKeys is sshd's default MaxAuthTries. One connection can offer no more
// keys than that, and an SSH agent offers the same ones every time.
const agentKeys = 6

// sshAttempts counts attempts. Every password sent is one, and so is a refused
// key without a fingerprint. An unknown user name counts only when its
// connection sent nothing else. Refused keys count once a connection, until an
// address has offered more than agentKeys different ones; then each is one.
type sshAttempts struct {
	conns  map[string]*sshConn
	keys   map[string]*sshKeys
	opened map[string]sshFailure // the last "Invalid user" line of each process
}

// add reads a message logged n times. It returns the address a failed login
// came from and how many attempts to add. tag is the program name and process
// ID, and sshd runs one process per connection.
func (s *sshAttempts) add(tag, msg string, n int) (ip string, added int, ok bool) {
	f, ok := failedLogin(msg, s.opened[tag])
	if !ok {
		return "", 0, false
	}
	if f.opening {
		s.opened[tag] = f
	}
	id := tag + " " + f.ip
	c := s.conns[id]
	if c == nil || f.opening || c.unknown != f.unknown || (c.port != "" && f.port != "" && c.port != f.port) {
		c = &sshConn{unknown: f.unknown}
		s.conns[id] = c
	}
	if f.port != "" {
		c.port = f.port
	}
	k := s.keys[f.ip]
	if k == nil {
		k = &sshKeys{seen: map[string]bool{}}
		s.keys[f.ip] = k
	}
	switch {
	case f.key != "":
		k.seen[f.key] = true
		if !c.counted {
			k.conns++
			c.pendingKey = true
		}
	case f.opening:
		added, c.pendingName = n, true
	default:
		added = n
		if c.pendingName {
			added--
		}
		if c.pendingKey {
			k.conns--
		}
		c.pendingName, c.pendingKey = false, false
	}
	c.counted = true
	want := k.conns
	if len(k.seen) > agentKeys {
		want = max(want, len(k.seen))
	}
	added += want - k.counted
	k.counted = want
	return f.ip, added, true
}

// sshMessage returns what sshd logged on a line, under which program name and
// process ID, and how many times. rsyslog folds identical messages into
// "message repeated 2 times: [ ... ]", which does not count the first one.
func sshMessage(line string) (tag, msg string, n int, ok bool) {
	// The program name must end the text before the first ": ", so that text
	// another program logged is not read as sshd's.
	head, msg, ok := strings.Cut(line, ": ")
	if !ok {
		return "", "", 0, false
	}
	tag = head[strings.LastIndexByte(head, ' ')+1:]
	name, _, _ := strings.Cut(tag, "[")
	if name != "sshd" && !strings.HasPrefix(name, "sshd-") {
		return "", "", 0, false
	}
	if strings.HasPrefix(msg, "message repeated ") {
		if r := sshRepeat.FindStringSubmatch(msg); r != nil {
			if n, err := strconv.Atoi(r[1]); err == nil && n > 0 && n < 1<<20 {
				return tag, r[2], n, true
			}
		}
	}
	return tag, msg, 1, true
}

// logTime reads the timestamp at the start of a syslog or journal line:
// RFC 3339 (rsyslog's default on current Debian and Ubuntu, and
// journalctl -o short-iso) or the classic "Oct  5 13:01:02", whose year is
// taken as the one that puts it closest before now. loc is the zone of the host
// that wrote the line.
func logTime(line string, now time.Time, loc *time.Location) time.Time {
	if sp := strings.IndexByte(line, ' '); sp > 0 {
		if t, err := time.Parse(time.RFC3339Nano, line[:sp]); err == nil {
			return t.UTC()
		}
		if t, err := time.Parse("2006-01-02T15:04:05-0700", line[:sp]); err == nil {
			return t.UTC()
		}
	}
	if len(line) >= 15 {
		if t, err := time.ParseInLocation("Jan _2 15:04:05", line[:15], loc); err == nil {
			t = t.AddDate(now.Year(), 0, 0)
			if t.After(now.Add(24 * time.Hour)) {
				t = t.AddDate(-1, 0, 0)
			}
			return t.UTC()
		}
	}
	return time.Time{}
}

type located struct {
	art  Artifact
	line int
	text string
	t    time.Time
}

// sshLines prefers the auth log files and falls back to the journal, which
// on most hosts carries the same events; reading both would count every
// attempt twice. An auth log left over from before a move to the journal has
// no entries in the window.
func (an *analysis) sshLines() []located {
	if an.sshRead == nil {
		an.sshRead = an.sshLinesIn("auth-log")
		if len(an.sshRead) == 0 {
			an.sshRead = an.sshLinesIn("journal-sshd")
		}
	}
	return an.sshRead
}

func (an *analysis) sshLinesIn(name string) []located {
	src := an.b.all(name)
	var out []located
	for _, a := range src {
		for i, l := range lines(an.b.text(a)) {
			if _, _, _, ok := sshMessage(l); !ok {
				continue
			}
			t := logTime(l, an.now, an.loc)
			if !t.IsZero() && t.Before(an.since) {
				continue
			}
			out = append(out, located{a, i + 1, l, t})
		}
	}
	return out
}

func (an *analysis) authorizedFingerprints() map[string]bool {
	out := map[string]bool{}
	for _, a := range an.b.all("authorized_keys") {
		for _, l := range lines(an.b.text(a)) {
			for _, field := range strings.Fields(l) {
				blob, err := base64.StdEncoding.DecodeString(field)
				if err != nil || len(blob) < 20 {
					continue
				}
				sum := sha256.Sum256(blob)
				out["SHA256:"+base64.RawStdEncoding.EncodeToString(sum[:])] = true
			}
		}
	}
	return out
}

func (an *analysis) ssh() {
	type source struct {
		fails       int
		first, last time.Time
		ev          []Evidence
	}
	failed := map[string]*source{}
	attempts := sshAttempts{conns: map[string]*sshConn{}, keys: map[string]*sshKeys{}, opened: map[string]sshFailure{}}
	total := 0
	afterGuessing := 0
	var firstFail, lastFail time.Time
	keys := an.authorizedFingerprints()

	for _, l := range an.sshLines() {
		tag, msg, times, _ := sshMessage(l.text)
		if ip, n, ok := attempts.add(tag, msg, times); ok {
			s := failed[ip]
			if s == nil {
				s = &source{first: l.t}
				failed[ip] = s
				an.event(l.t, "ssh", "first failed login from "+ip, l.art.Path)
			}
			s.fails += n
			s.last = l.t
			total += n
			if firstFail.IsZero() {
				firstFail = l.t
			}
			lastFail = l.t
			if n > 0 && len(s.ev) < 3 {
				s.ev = append(s.ev, Evidence{Artifact: l.art.Path, Line: l.line, Text: l.text})
			}
			continue
		}
		m := sshAccepted.FindStringSubmatch(msg)
		if m == nil {
			continue
		}
		method, user, ip, fp := m[1], m[2], m[3], m[4]
		an.event(l.t, "ssh", fmt.Sprintf("login accepted: %s by %s from %s", user, method, ip), l.art.Path)
		ev := Evidence{Artifact: l.art.Path, Line: l.line, Text: l.text}
		if s := failed[ip]; s != nil && s.fails >= 5 {
			afterGuessing++
			an.add(Indicator{ID: "login.after-guessing", Verdict: Compromise,
				Title:  "A login succeeded from an address that had been guessing passwords",
				Detail: fmt.Sprintf("%s logged in as %s from %s after %d failed attempts from the same address. Unless this was you, someone broke in.", method, user, ip, s.fails),
				First:  s.first, Last: l.t, Count: s.fails,
				Evidence: append(append([]Evidence{}, s.ev...), ev)})
			continue
		}
		if method == "password" || strings.HasPrefix(method, "keyboard-interactive") {
			an.add(Indicator{ID: "login.password", Verdict: Suspicious,
				Title:  "Someone logged in over SSH with a password",
				Detail: fmt.Sprintf("%s logged in from %s with a password. If you log in with keys, this was not you.", user, ip),
				First:  l.t, Evidence: []Evidence{ev}})
		}
		if fp != "" && len(keys) > 0 && !keys[fp] {
			an.add(Indicator{ID: "login.key-not-authorized-now", Verdict: Suspicious,
				Title:  "A login used a key that is no longer in any authorized_keys",
				Detail: fmt.Sprintf("%s logged in from %s with key %s, which no authorized_keys file on this host now contains. You may have removed an old key. An intruder may also add a key, use it and remove it.", user, ip, fp),
				First:  l.t, Evidence: []Evidence{ev}})
		}
	}
	if total > 0 {
		var top []string
		for ip := range failed {
			top = append(top, ip)
		}
		sort.Slice(top, func(i, j int) bool {
			if failed[top[i]].fails != failed[top[j]].fails {
				return failed[top[i]].fails > failed[top[j]].fails
			}
			return top[i] < top[j]
		})
		var ev []Evidence
		for _, ip := range top[:min(3, len(top))] {
			ev = append(ev, failed[ip].ev[0])
		}
		detail := fmt.Sprintf("%d failed SSH logins from %d addresses, none followed by a success from the same address. "+
			"Every server reachable from the internet receives these. They show only that someone tried.", total, len(failed))
		if afterGuessing > 0 {
			detail = fmt.Sprintf("%d failed SSH logins from %d addresses; %d login(s) later succeeded from a guessing address (see login.after-guessing above).",
				total, len(failed), afterGuessing)
		}
		an.add(Indicator{ID: "login.guessing", Verdict: Attempt,
			Title:  "SSH password guessing",
			Detail: detail,
			Count:  total, First: firstFail, Last: lastFail, Evidence: ev})

		// Nearly every failure from one address on the operator's own network
		// means the guesses arrive through a proxy or a port forward. sshd
		// and fail2ban see only the proxy, so a ban lands on it.
		if p := top[0]; total >= proxiedMinFailures && failed[p].fails*10 >= total*9 && internalAddr(p) {
			an.add(Indicator{ID: "login.guessing-through-proxy", Verdict: Suspicious,
				Title: "SSH password guessing arrives through a proxy on your own network",
				Detail: fmt.Sprintf("%d of %d failed SSH logins came from %s, a private, CGNAT or loopback address. "+
					"A proxy or port forward in front of sshd hides the real sources, so fail2ban "+
					"can only ban the proxy. Rate-limit per source at the proxy, or forward the client address to sshd.",
					failed[p].fails, total, p),
				Count: failed[p].fails, First: failed[p].first, Last: failed[p].last, Evidence: failed[p].ev})
		}
	}
}

// proxiedMinFailures is how many failures a host must see before one
// internal address carrying nearly all of them reads as a proxy.
const proxiedMinFailures = 50

var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// internalAddr reports whether addr is private, CGNAT (100.64/10, which
// Tailscale uses) or loopback: an address on the operator's own network.
func internalAddr(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && (ip.IsPrivate() || ip.IsLoopback() || cgnat.Contains(ip))
}

// --- fail2ban --------------------------------------------------------------

// fail2banTime reads fail2ban's own "2006-01-02 15:04:05,000" prefix, which
// it writes in the host's local time.
func fail2banTime(line string, loc *time.Location) time.Time {
	if len(line) < 19 {
		return time.Time{}
	}
	t, err := time.ParseInLocation("2006-01-02 15:04:05", line[:19], loc)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

var fail2banLine = regexp.MustCompile(`\[([^\]]+)\]\s+(Found|Ban)\s+(\S+)`)

// fail2ban reads what the jails matched from fail2ban's own log. The
// counters `fail2ban-client status` prints start again at zero on every
// restart, so they can read 0 for a jail that matched thousands of lines the
// day before; the log keeps them.
func (an *analysis) fail2ban() {
	type jail struct{ found, bans int }
	jails := map[string]*jail{}
	internalBans := map[string]bool{}
	var ev, internalEv []Evidence
	var first, last time.Time
	for _, a := range an.b.all("fail2ban-log") {
		for i, line := range lines(an.b.text(a)) {
			m := fail2banLine.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			t := fail2banTime(line, an.loc)
			if !t.IsZero() && t.Before(an.since) {
				continue
			}
			j := jails[m[1]]
			if j == nil {
				j = &jail{}
				jails[m[1]] = j
			}
			if !t.IsZero() {
				if first.IsZero() || t.Before(first) {
					first = t
				}
				if t.After(last) {
					last = t
				}
			}
			if m[2] == "Found" {
				j.found++
				continue
			}
			j.bans++
			if !t.IsZero() {
				an.event(t, "fail2ban", fmt.Sprintf("banned %s in jail %s", m[3], m[1]), a.Path)
			}
			e := Evidence{Artifact: a.Path, Line: i + 1, Text: line}
			if len(ev) < 3 {
				ev = append(ev, e)
			}
			if internalAddr(m[3]) {
				if !internalBans[m[3]] && len(internalEv) < 3 {
					internalEv = append(internalEv, e)
				}
				internalBans[m[3]] = true
			}
		}
	}
	if len(jails) == 0 {
		return
	}
	names := make([]string, 0, len(jails))
	found, bans := 0, 0
	for name, j := range jails {
		names = append(names, fmt.Sprintf("%s: %d matched, %d bans", name, j.found, j.bans))
		found += j.found
		bans += j.bans
	}
	sort.Strings(names)
	an.add(Indicator{ID: "bans.recorded", Verdict: Attempt,
		Title: "fail2ban matched failures and banned addresses",
		Detail: fmt.Sprintf("fail2ban's log records %d matched failures and %d bans (%s). "+
			"These are counted from the log. `fail2ban-client status` starts again at 0 when fail2ban restarts, "+
			"so it can show less.", found, bans, strings.Join(names, "; ")),
		Count: found, First: first, Last: last, Evidence: ev})

	if len(internalBans) > 0 {
		addrs := make([]string, 0, len(internalBans))
		for a := range internalBans {
			addrs = append(addrs, a)
		}
		sort.Strings(addrs)
		an.add(Indicator{ID: "bans.internal-address", Verdict: Suspicious,
			Title: "fail2ban banned an address on your own network",
			Detail: fmt.Sprintf("fail2ban banned %s, a private, CGNAT or loopback address. When that address is a proxy "+
				"or port forward, the ban blocks every user behind it. The attackers are not banned "+
				"themselves and can still reach any port the jail does not cover.", strings.Join(addrs, ", ")),
			Count: len(addrs), Evidence: internalEv})
	}
}

// --- web -----------------------------------------------------------------

var (
	accessLine = regexp.MustCompile(`^(?:\S+:\d+ )?(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) `)
	// The client picks the user name, so it may hold spaces and brackets. A
	// quote in it is logged escaped, so only a real time comes before a bare one.
	spacedUserLine = regexp.MustCompile(`^(?:\S+:\d+ )?(\S+) - .*? \[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:[.,]\d+)? [+-]\d{4})\] "(\S+) (\S+)[^"]*" (\d{3}) `)
	// The time as the server writes it. What a client sends has its quotes
	// escaped, so only the real time comes before a bare one.
	bareTime = regexp.MustCompile(`\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:[.,]\d+)? [+-]\d{4})\] "`)
	// A request after that quote, with escaped quotes and any run of spaces.
	looseRequest = regexp.MustCompile(`^ *((?:[^\s"\\]|\\\S)+) +((?:[^\s"\\]|\\\S)+)(?:[^"\\]|\\.)*" (\d{3})(?:\s|$)`)
	hostPort     = regexp.MustCompile(`^\S+:\d+$`)
	// In a log that puts a virtual host first, no line has only three fields
	// before the time, and no client can make one.
	ordinaryLine = regexp.MustCompile(`(?m)^\S+ \S+ \S+ \[\d{2}/\w{3}/\d{4}:[^\]\n]*\] "`)
	probePath    = regexp.MustCompile(`(?i)(/\.env|/\.git/|/\.htpasswd|/\.aws/|phpmyadmin|/wp-login\.php|/wp-admin|/xmlrpc\.php|/cgi-bin/|\.\./|%2e%2e|/etc/passwd|/actuator|/server-status|/vendor/phpunit)`)
	uploadExec   = regexp.MustCompile(`(?i)/(?:uploads?|files|tmp|temp|cache|images?|media|storage|attachments?)/[^?]*\.(?:php\d?|phtml|phar|jsp|aspx?|cgi)(?:[?/]|$)`)
	exportPath   = regexp.MustCompile(`(?i)/(?:export|download|backup|dump)(?:/|\b)`)
)

// matchAccessLine splits a combined log line and reads its time; the fields are
// nil when it cannot. spacedUserLine reads what accessLine cannot: also where
// that took a "[" in the user name for the time, or an IPv6 client for a host.
func matchAccessLine(l string) ([]string, time.Time) {
	if !strings.Contains(l, `] "`) {
		return nil, time.Time{}
	}
	m := accessLine.FindStringSubmatch(l)
	t, ok := accessTime(m)
	if ok {
		first, rest, _ := strings.Cut(l, " ")
		_, user, _ := strings.Cut(rest, " ")
		if isAddress(m[1]) || !isAddress(first) || strings.HasPrefix(user, "- ") {
			return m, t
		}
	}
	s := spacedUserLine.FindStringSubmatch(l)
	if st, sok := accessTime(s); sok {
		return s, st
	}
	s = matchIdentLine(l)
	if st, sok := accessTime(s); sok {
		return s, st
	}
	if ok {
		return m, t
	}
	return nil, time.Time{}
}

// matchIdentLine reads a spaced user name after an ident, which IdentityCheck
// fills with what the client's host answered. A proxy in front of the client
// leaves the same shape, so where that is possible the address is unknownClient.
func matchIdentLine(l string) []string {
	client, rest, _ := strings.Cut(l, " ")
	if !isAddress(client) && hostPort.MatchString(client) {
		client, rest, _ = strings.Cut(rest, " ")
	}
	ident, user, _ := strings.Cut(rest, " ")
	if !isAddress(client) {
		return nil
	}
	m := spacedUserLine.FindStringSubmatch("x - " + user)
	if m == nil {
		return nil
	}
	m[1] = client
	if strings.HasPrefix(user, "- ") || isAddress(strings.Trim(ident, `",()[]`)) {
		m[1] = unknownClient
	}
	return m
}

func timeBeforeRequest(l string) []int {
	if !strings.Contains(l, `] "`) {
		return nil // most lines of a container's output
	}
	return bareTime.FindStringSubmatchIndex(l)
}

// matchLooseLine reads a line matchAccessLine cannot, in a log whose time,
// request and status are in the usual order. The client is the one an ordinary
// request would have after the same start of the line, or else unknownClient: a
// first field of X-Forwarded-For lists addresses the client made up.
func matchLooseLine(l string) ([]string, time.Time) {
	at := timeBeforeRequest(l)
	if at == nil {
		return nil, time.Time{}
	}
	r := looseRequest.FindStringSubmatch(l[at[1]:])
	if r == nil {
		return nil, time.Time{}
	}
	m := []string{l, unknownClient, l[at[2]:at[3]], r[1], r[2], r[3]}
	if plain, _ := matchAccessLine(l[:at[1]] + `GET /" 200 `); plain != nil && plain[2] == m[2] {
		m[1] = plain[1]
	}
	t, ok := accessTime(m)
	if !ok {
		return nil, time.Time{}
	}
	return m, t
}

var (
	// The end of a quoted field, a status, and at once a second quoted request.
	statusThenRequest = regexp.MustCompile(`^" \d{3} "[A-Z]+ `)
	// The protocol at the end of a request. nginx answers HTTP/1.10, and httpd a
	// small "http" where it is told to.
	endsWithProtocol = regexp.MustCompile(`(?i) HTTP/\d+(?:\.\d+)?$`)
)

// twofoldRequest reports whether the field read as the request has no protocol
// and a quoted request with one follows the status at once. The format may put
// the User-Agent first, or the client may have sent that Referer, and one line
// does not say which.
func twofoldRequest(l, status string) bool {
	// A usual line has a size here, and stops at this.
	if !strings.Contains(l, `" `+status+` "`) {
		return false
	}
	at := timeBeforeRequest(l)
	if at == nil {
		return false
	}
	first := l[at[1]:]
	end := closingQuote(first)
	if end < 0 || hasProtocol(first[:end]) || !statusThenRequest.MatchString(first[end:]) {
		return false
	}
	second := first[end+len(`" 200 "`):]
	end = closingQuote(second)
	return end >= 0 && hasProtocol(second[:end])
}

// closingQuote is where the first quote that is not escaped stands, or -1.
func closingQuote(s string) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

// hasProtocol matches only the end of a request, however long it is.
func hasProtocol(request string) bool {
	request = strings.TrimRight(request, " ")
	return endsWithProtocol.MatchString(request[max(0, len(request)-16):])
}

var (
	// What an access log writes for a connection without a request ("-" 408), and
	// for a request without an answer. Neither has anything to judge.
	notServed = regexp.MustCompile(`^(?:[^"\\]|\\.)*" (?:[013-9]\d{2}|[0-]\s[0-])(?:\s|$)`)

	requestTime   = regexp.MustCompile(`\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}(?: [+-]\d{4})?`)
	quotedRequest = regexp.MustCompile(`"[A-Za-z]+ +(?:[^"\\]|\\.)*HTTP/\d(?:\.\d)?\\?"`)
	quotedStatus  = regexp.MustCompile(`" \d{3}(?:\s|$)`)
	jsonStatus    = regexp.MustCompile(`"\w*[sS]tatus"\s*:\s*"?[1-5]\d{2}\b`)
	nginxError    = regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} \[\w+\] `)
)

// recordsRequest reports whether a line that was not read holds a web request
// from the window. Container output is mostly other text, and so are error logs,
// which quote requests too.
func recordsRequest(l string, accessLog bool, since time.Time) bool {
	if at := timeBeforeRequest(l); at != nil && notServed.MatchString(l[at[1]:]) {
		return false
	}
	if times := requestTime.FindAllString(l, -1); times != nil && (strings.Contains(l, `"`) || strings.Contains(l, "HTTP/")) {
		// A client can put an old time beside the real one.
		return slices.ContainsFunc(times, func(s string) bool {
			t, err := time.Parse("02/Jan/2006:15:04:05 -0700", s)
			return err != nil || !t.Before(since)
		})
	}
	if strings.HasPrefix(l, "{") && accessLog && jsonStatus.MatchString(l) {
		return true
	}
	return strings.Contains(l, "HTTP/") && quotedRequest.MatchString(l) && !nginxError.MatchString(l)
}

// cutLine reports whether a line lost its end because the log was copied while
// it was being written, or its start because the log was shortened.
func cutLine(l string, first, unterminated bool) bool {
	if unterminated && !quotedStatus.MatchString(l) {
		return true
	}
	start, _, _ := strings.Cut(l, `"`)
	return first && strings.Contains(start, "]") && !strings.Contains(start, "[")
}

// unknownClient marks a request whose line does not say which field is the
// client. Such requests are judged, but not counted by address.
const unknownClient = ""

func isAddress(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

// hostBeforeNoAddress reports whether m took its address from a line shaped
// like "host - - user [time]", where the first "-" may be the address.
func hostBeforeNoAddress(l string, m []string) bool {
	rest, ok := strings.CutPrefix(l, m[1]+" - - ")
	return ok && m[1] != "-" && !isAddress(m[1]) && !strings.HasPrefix(rest, "[")
}

func accessTime(m []string) (time.Time, bool) {
	if m == nil {
		return time.Time{}, false
	}
	t, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[2])
	return t, err == nil
}

type hit struct {
	ip, method, path string
	noClient         bool // ip is not known
	status           int
	reqSize          int64
	t                time.Time
	at               located
}

func (h hit) evidence() Evidence {
	return Evidence{Artifact: h.at.art.Path, Line: h.at.line, Text: h.at.text, noClient: h.noClient}
}

// logLines counts some of the lines of one log.
type logLines struct {
	source string
	lines  int
}

func (an *analysis) webHits() (out []hit, unread []logLines) {
	sources := append(an.b.all("web-log"), an.b.all("container-log")...)
	for _, a := range sources {
		text := an.b.text(a)
		clientFirst := sync.OnceValue(func() bool { return ordinaryLine.MatchString(text) })
		missed, twofold := 0, 0
		all := lines(text)
		for i, l := range all {
			if jh, ok := parseJSONWebHit(l, a, i+1); ok {
				if jh.t.Before(an.since) {
					continue
				}
				if u, err := url.PathUnescape(jh.path); err == nil {
					jh.path = u
				}
				out = append(out, jh)
				continue
			}
			m, t := matchAccessLine(l)
			if m == nil {
				m, t = matchLooseLine(l)
			}
			if m == nil {
				unterminated := i == len(all)-1 && !strings.HasSuffix(text, "\n")
				if recordsRequest(l, a.Name == "web-log", an.since) && !cutLine(l, i == 0, unterminated) {
					missed++
				}
				continue
			}
			if t.Before(an.since) {
				continue
			}
			if twofoldRequest(l, m[5]) {
				twofold++ // judged as read, and named for a person to look at
			}
			if hostBeforeNoAddress(l, m) && !clientFirst() {
				m[1] = unknownClient
			}
			st, _ := strconv.Atoi(m[5])
			p := m[4]
			if u, err := url.PathUnescape(p); err == nil {
				p = u
			}
			out = append(out, hit{
				ip:      m[1],
				method:  m[3],
				path:    p,
				status:  st,
				reqSize: parseTrailingReqSize(l),
				t:       t.UTC(),
				at:      located{a, i + 1, l, t.UTC()},
			})
		}
		src := a.Source
		if src == "" {
			src = a.Path
		}
		if missed > 0 {
			unread = append(unread, logLines{src, missed})
		}
		if twofold > 0 {
			an.twofold = append(an.twofold, logLines{src, twofold})
		}
	}
	return out, unread
}

// unreadRequests names the logs with lines that were not read.
func (an *analysis) unreadRequests(logs []logLines) {
	if len(logs) == 0 {
		return
	}
	an.res.Gaps = append(an.res.Gaps, Gap{Question: "Which web requests are in the access log lines that could not be read?",
		Reason: "These logs have lines that record a web request in a form triage does not read, with the number of lines: " + countLines(logs) + "."})
}

// twofoldRequests names the logs with lines that can be read two ways.
func (an *analysis) twofoldRequests() {
	if len(an.twofold) == 0 {
		return
	}
	an.res.Gaps = append(an.res.Gaps, Gap{Question: "Which requests do the access log lines with two quoted requests record?",
		Reason: "These logs have lines where a quoted request follows the status and the field before it has no protocol. " +
			"Triage judged the field before the status. If the log puts the User-Agent there, the request after the status was not judged. " +
			"The number of lines: " + countLines(an.twofold) + "."})
}

// countLines names the logs and counts their lines. The lines themselves are
// not quoted, because a client chose most of their text.
func countLines(logs []logLines) string {
	var parts []string
	for _, u := range logs[:min(10, len(logs))] {
		parts = append(parts, fmt.Sprintf("%s (%d)", u.source, u.lines))
	}
	more := ""
	if n := len(logs) - len(parts); n > 0 {
		more = fmt.Sprintf("; and %d more", n)
	}
	return strings.Join(parts, "; ") + more
}

func (an *analysis) web() {
	hits, unread := an.webHits()
	an.unreadRequests(unread)
	an.twofoldRequests()
	if len(hits) == 0 {
		return
	}
	errs := map[string]int{}
	exports := map[string][]hit{}
	var probeHits, uploads, largeReqs []hit
	unknown := 0
	for _, h := range hits {
		counted := h.ip != unknownClient
		if !counted {
			unknown++
			h.ip, h.noClient = "-", true
		}
		if counted && h.status >= 400 && h.status < 500 {
			errs[h.ip]++
		}
		ok := h.status >= 200 && h.status < 300
		if ok && probePath.MatchString(h.path) {
			probeHits = append(probeHits, h)
		}
		if ok && uploadExec.MatchString(h.path) {
			uploads = append(uploads, h)
		}
		if counted && ok && h.method == "GET" && exportPath.MatchString(h.path) {
			exports[h.ip] = append(exports[h.ip], h)
		}
		if (h.method == "POST" || h.method == "PUT") && h.reqSize >= 65536 && (ok || h.status >= 500) {
			largeReqs = append(largeReqs, h)
		}
	}

	if unknown > 0 {
		an.res.Gaps = append(an.res.Gaps, Gap{Question: "Did one address scan the web server or download many exports?",
			Reason: fmt.Sprintf("The access logs do not say clearly which client sent %d requests, so these were not counted by address.", unknown)})
	}

	scanners, probes := 0, 0
	var scannerIPs []string
	for ip, n := range errs {
		if n >= 20 {
			scanners++
			probes += n
			scannerIPs = append(scannerIPs, ip)
		}
	}
	sort.Slice(scannerIPs, func(i, j int) bool {
		if errs[scannerIPs[i]] != errs[scannerIPs[j]] {
			return errs[scannerIPs[i]] > errs[scannerIPs[j]]
		}
		return scannerIPs[i] < scannerIPs[j]
	})
	var ev []Evidence
	for _, ip := range scannerIPs[:min(3, len(scannerIPs))] {
		ev = append(ev, Evidence{Text: fmt.Sprintf("%s: %d client errors", ip, errs[ip])})
	}
	if scanners > 0 {
		an.add(Indicator{ID: "web.scanning", Verdict: Attempt,
			Title: "Automated scanning of the web server",
			Detail: fmt.Sprintf("%d addresses produced %d client errors (4xx) between them. Vulnerability scanners cause these by requesting files that do not exist. "+
				"They show only that someone looked.", scanners, probes),
			Count: probes, Evidence: ev})
	}
	if len(probeHits) > 0 {
		var ev []Evidence
		for _, h := range probeHits {
			ev = append(ev, h.evidence())
			an.event(h.t, "web", fmt.Sprintf("probe answered %d: %s %s from %s", h.status, h.method, h.path, h.ip), h.at.art.Path)
		}
		an.add(Indicator{ID: "web.probe-answered", Verdict: Suspicious,
			Title: "A scanner's request got a successful answer",
			Detail: fmt.Sprintf("%d requests for paths scanners look for (secrets files, admin panels, path traversal) were answered 2xx. "+
				"A page you put at such a path is harmless. If a .env file or a .git directory was served, its contents have leaked, so check these first.", len(probeHits)),
			Count: len(probeHits), First: probeHits[0].t, Last: probeHits[len(probeHits)-1].t, Evidence: ev})
	}
	if len(uploads) > 0 {
		var ev []Evidence
		for _, h := range uploads {
			ev = append(ev, h.evidence())
			an.event(h.t, "web", fmt.Sprintf("script in an upload directory answered %d: %s %s from %s", h.status, h.method, h.path, h.ip), h.at.art.Path)
		}
		an.add(Indicator{ID: "web.script-in-upload-dir", Verdict: Compromise,
			Title: "A script in an upload directory was executed",
			Detail: fmt.Sprintf("%d requests ran a server-side script (.php and similar) under a directory meant for uploaded files, and got a successful answer. "+
				"Applications do not keep code there, so this is probably an uploaded webshell.", len(uploads)),
			Count: len(uploads), First: uploads[0].t, Last: uploads[len(uploads)-1].t, Evidence: ev})
	}
	if len(largeReqs) > 0 {
		var ev []Evidence
		for _, h := range largeReqs {
			ev = append(ev, h.evidence())
			an.event(h.t, "web", fmt.Sprintf("large %s (%d bytes) to %s answered %d from %s", h.method, h.reqSize, h.path, h.status, h.ip), h.at.art.Path)
		}
		an.add(Indicator{
			ID:       "web.large-request",
			Verdict:  Suspicious,
			Title:    "Unusually large POST or PUT requests were recorded",
			Detail:   fmt.Sprintf("%d POST/PUT requests carried 64 KiB or more and returned 2xx or 5xx. Ordinary file uploads look like this, and so do exploit payloads and webshell uploads.", len(largeReqs)),
			Count:    len(largeReqs),
			First:    largeReqs[0].t,
			Last:     largeReqs[len(largeReqs)-1].t,
			Evidence: ev,
		})
	}
	exportIPs := make([]string, 0, len(exports))
	for ip := range exports {
		exportIPs = append(exportIPs, ip)
	}
	sort.Strings(exportIPs)
	var bulk []Evidence
	var bulkFirst, bulkLast time.Time
	var who []string
	downloads := 0
	for _, ip := range exportIPs {
		hs := exports[ip]
		if len(hs) < 20 {
			continue
		}
		first, last := hs[0], hs[len(hs)-1]
		an.event(first.t, "web", fmt.Sprintf("bulk export began: %d downloads from %s", len(hs), ip), first.at.art.Path)
		downloads += len(hs)
		if len(who) < 10 {
			who = append(who, fmt.Sprintf("%s made %d between %s and %s", ip, len(hs), first.t.Format(time.RFC3339), last.t.Format(time.RFC3339)))
		}
		bulk = append(bulk, Evidence{Artifact: first.at.art.Path, Line: first.at.line, Text: first.at.text})
		if bulkFirst.IsZero() || first.t.Before(bulkFirst) {
			bulkFirst = first.t
		}
		if last.t.After(bulkLast) {
			bulkLast = last.t
		}
	}
	// One indicator for all of them, because a download site would otherwise
	// fill the report.
	if len(bulk) > 0 {
		an.add(Indicator{ID: "web.bulk-export", Verdict: Suspicious,
			Title: "An address downloaded many exports",
			Detail: fmt.Sprintf("%d address(es) each made 20 or more successful export or download requests. %s. A person exporting their own work makes a few, and a script copying the site makes this many. If most visitors do it, downloading is probably what the site is for.",
				len(bulk), strings.Join(who, "; ")),
			Count: downloads, First: bulkFirst, Last: bulkLast, Evidence: bulk})
	}
}

// --- processes -----------------------------------------------------------

var shellish = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ash": true, "busybox": true,
	"nc": true, "ncat": true, "netcat": true, "socat": true, "perl": true, "python": true, "python3": true,
	"ruby": true, "curl": true, "wget": true}

func scratchPath(p string) bool {
	for _, d := range []string{"/tmp/", "/var/tmp/", "/dev/shm/"} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

// programDir reports whether p is in a directory packages install programs and
// libraries into. /usr/local is not one of them.
func programDir(p string) bool {
	for _, d := range []string{"/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/",
		"/bin/", "/sbin/", "/lib/", "/lib64/"} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

func (an *analysis) processes() {
	if a, text, ok := an.b.one("proc-exe"); ok {
		var replaced []Evidence
		for i, l := range lines(text) {
			pid, exe, ok := strings.Cut(l, "\t")
			if !ok {
				continue
			}
			if strings.HasPrefix(exe, "/memfd:") {
				an.add(Indicator{ID: "process.memfd-exec", Verdict: Compromise,
					Title:    "A process is running directly from anonymous memory (memfd)",
					Detail:   "Process " + pid + " runs " + exe + ". A program started from memory (memfd_create) leaves no file on disk, which malware uses to avoid being found.",
					Evidence: []Evidence{{Artifact: a.Path, Line: i + 1, Text: l}}})
				continue
			}
			if old, gone := strings.CutSuffix(exe, " (deleted)"); gone && programDir(old) {
				replaced = append(replaced, Evidence{Artifact: a.Path, Line: i + 1, Text: l})
				continue
			}
			if scratchPath(exe) || strings.HasSuffix(exe, " (deleted)") {
				an.add(Indicator{ID: "process.exe-unusual", Verdict: Compromise,
					Title:    "A program is running from a temporary directory or was deleted after it started",
					Detail:   "Process " + pid + " runs " + exe + ". Installed software runs from where its package put it. Intruders run tools from /tmp or /dev/shm, or delete them once started, to hide them.",
					Evidence: []Evidence{{Artifact: a.Path, Line: i + 1, Text: l}}})
			}
		}
		if len(replaced) > 0 {
			an.add(Indicator{ID: "process.exe-replaced", Verdict: Suspicious,
				Title:    "Programs are running from system files that were replaced or deleted",
				Detail:   fmt.Sprintf("%d process(es) run a program whose file under a system directory is gone. A package upgrade does this to every service it does not restart. An intruder who deletes a tool after starting it leaves the same trace. Check that each program was upgraded, then restart it.", len(replaced)),
				Count:    len(replaced),
				Evidence: replaced})
		}
	}
	if a, text, ok := an.b.one("ps"); ok {
		for i, l := range lines(text) {
			f := strings.Fields(l)
			if len(f) < 5 || !webServerUsers[f[2]] {
				continue
			}
			prog := path.Base(f[4])
			if shellish[prog] {
				an.add(Indicator{ID: "process.webuser-shell", Verdict: Compromise,
					Title:    "The web server's account is running a shell or network tool",
					Detail:   "Account " + f[2] + " is running " + strings.Join(f[4:], " ") + ". A web server does not start a shell by itself, but a webshell does.",
					Evidence: []Evidence{{Artifact: a.Path, Line: i + 1, Text: l}}})
			}
		}
	}
}

// --- audit ---------------------------------------------------------------

var (
	auditSyscall = regexp.MustCompile(`type=SYSCALL msg=audit\((\d+)\.\d+:\d+\).* syscall=(?:59|221|execve|11) .*?\bsuccess=(\S+).*?\beuid=(\d+).*?\bcomm=(?:"([^"]*)"|[0-9A-F]+) exe="([^"]*)".*?\bkey=(\S+)`)
)

func (an *analysis) audit() {
	cmds := an.auditCommands()
	var ev []Evidence
	var first, last time.Time
	var sampleCmds []string
	seenCmd := map[string]bool{}
	n := 0
	for _, a := range an.b.all("audit-log") {
		for i, l := range lines(an.b.text(a)) {
			m := auditSyscall.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			who, svc := an.svcUID[m[3]]
			if !svc {
				continue
			}
			sec, _ := strconv.ParseInt(m[1], 10, 64)
			t := time.Unix(sec, 0).UTC()
			if t.Before(an.since) {
				continue
			}
			n++
			if first.IsZero() {
				first = t
			}
			last = t
			cmdline := ""
			if idm := auditMsgIDRe.FindStringSubmatch(l); idm != nil {
				cmdline = cmds[idm[1]]
			}
			what := fmt.Sprintf("%s executed %s (%s)", who, m[5], m[4])
			if cmdline != "" {
				what = fmt.Sprintf("%s executed %s: %s", who, m[5], cmdline)
				if !seenCmd[cmdline] && len(sampleCmds) < 5 {
					seenCmd[cmdline] = true
					sampleCmds = append(sampleCmds, cmdline)
				}
			}
			an.event(t, "audit", what, a.Path)
			if len(ev) < 10 {
				ev = append(ev, Evidence{Artifact: a.Path, Line: i + 1, Text: l})
			}
		}
	}
	if n > 0 {
		detail := fmt.Sprintf("The audit log recorded %d programs started by a web server account. Unless your web application runs programs itself, "+
			"an attacker ran these commands through it.", n)
		if len(sampleCmds) > 0 {
			detail += " Recorded command lines: " + strings.Join(sampleCmds, "; ") + "."
		}
		an.add(Indicator{ID: "audit.webuser-exec", Verdict: Compromise,
			Title:    "The web server's account started programs",
			Detail:   detail,
			Count:    n,
			First:    first,
			Last:     last,
			Evidence: ev})
	}
}

// --- persistence -----------------------------------------------------------

var dangerousCommand = regexp.MustCompile(`(?i)((?:curl|wget)\b[^|;#]*\|\s*(?:ba|da|z)?sh\b|base64\s+(?:-d|--decode)|/dev/(?:tcp|udp)/|\bnc(?:at)?\b[^|;#]*\s-e\s|(?:^|[\s=;&|("'])(?:/tmp|/var/tmp|/dev/shm)/\S+)`)

// scratchOutput is output sent to a file in a temporary directory, as in
// "backup.sh > /tmp/backup.log 2>&1". Writing there runs nothing.
var scratchOutput = regexp.MustCompile(`(?:\d|&)?>[>|&]?\s*["']?(?:/tmp|/var/tmp|/dev/shm)/[^\s;&|)"']+["']?`)

// dangerousPart returns the part of a command that downloads and runs
// something or runs it from a temporary directory, or "".
func dangerousPart(cmd string) string {
	return strings.TrimSpace(dangerousCommand.FindString(scratchOutput.ReplaceAllString(cmd, " ")))
}

func (an *analysis) persistence() {
	for _, name := range []string{"cron", "unit"} {
		for _, a := range an.b.all(name) {
			for i, l := range lines(an.b.text(a)) {
				t := strings.TrimSpace(l)
				if t == "" || strings.HasPrefix(t, "#") {
					continue
				}
				if name == "unit" && !strings.HasPrefix(t, "Exec") {
					continue
				}
				if m := dangerousPart(t); m != "" {
					an.add(Indicator{ID: "persistence.download-and-run", Verdict: Compromise,
						Title:    "A scheduled job or service runs a downloaded or hidden program",
						Detail:   a.Source + " runs `" + strings.TrimSpace(m) + "`. Malware starts itself this way: it pipes a download into a shell, decodes base64, opens /dev/tcp or runs from /tmp. Packages do not.",
						Evidence: []Evidence{{Artifact: a.Path, Line: i + 1, Text: l}}})
				}
			}
		}
	}
	if a, text, ok := an.b.one("preload"); ok && strings.TrimSpace(text) != "" {
		an.add(Indicator{ID: "persistence.ld-preload", Verdict: Compromise,
			Title:    "A library is preloaded into every program",
			Detail:   "/etc/ld.so.preload names " + strings.Join(strings.Fields(text), ", ") + ". Every program on the host loads it first. No distribution uses this file, but rootkits do.",
			Evidence: []Evidence{{Artifact: a.Path, Line: 1, Text: strings.TrimSpace(text)}}})
	}

	// Recent changes to persistence files.
	a, text, ok := an.b.one("recent-files")
	if !ok {
		return
	}
	var ev []Evidence
	for i, l := range lines(text)[1:] {
		f := strings.Split(l, "\t")
		if len(f) < 6 || !persistencePath(f[0]) || an.packaged(f[0]) {
			continue
		}
		// An enablement symlink is the trace of `systemctl enable`, and the
		// unit it points to is judged on its own; passwd- and friends are
		// the copies the account tools keep of the previous version.
		if strings.HasPrefix(f[1], "L") || strings.HasSuffix(f[0], "-") {
			continue
		}
		mt, _ := time.Parse(time.RFC3339, f[4])
		ct, _ := time.Parse(time.RFC3339, f[5])
		an.event(ct, "file", "changed: "+f[0], a.Path)
		ev = append(ev, Evidence{Artifact: a.Path, Line: i + 2, Text: l})
		// Backdating is judged only where it hides something that runs.
		// Shell start-up files are copied from /etc/skel with their original
		// times every time an account is made, so there it is the norm.
		if executesPath(f[0]) && ct.Sub(mt) > 7*24*time.Hour && !ct.Before(an.since) {
			an.add(Indicator{ID: "file.timestamp-mismatch", Verdict: Suspicious,
				Title:    "A file's modification time is older than its last change",
				Detail:   f[0] + " says it was modified " + mt.Format("2006-01-02") + " but its inode changed " + ct.Format("2006-01-02 15:04") + ". Someone may have set the date back with `touch -d` to hide a change. Restoring a file from a backup looks the same.",
				Evidence: []Evidence{{Artifact: a.Path, Line: i + 2, Text: l}}})
		}
	}
	if len(ev) > 0 {
		an.add(Indicator{ID: "persistence.recent-change", Verdict: Suspicious,
			Title:  "Start-up, login or privilege files changed recently",
			Detail: fmt.Sprintf("%d files that decide what runs at boot or on a schedule, who can log in, or who can become root changed in the window. Each should match something you did.", len(ev)),
			Count:  len(ev), Evidence: ev})
	}
}

// executesPath is the subset of persistencePath whose files are run, by
// cron, systemd, the loader or a login shell's PATH.
func executesPath(p string) bool {
	for _, pre := range []string{"/etc/cron", "/var/spool/cron/", "/etc/systemd/system/", "/etc/ld.so.preload",
		"/etc/rc.local", "/etc/profile.d/", "/usr/local/bin/", "/usr/local/sbin/"} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

func persistencePath(p string) bool {
	for _, pre := range []string{"/etc/cron", "/var/spool/cron/", "/etc/systemd/system/", "/etc/sudoers", "/etc/passwd", "/etc/shadow",
		"/etc/group", "/etc/ld.so.preload", "/etc/rc.local", "/etc/profile.d/", "/usr/local/bin/", "/usr/local/sbin/"} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return strings.HasSuffix(p, "/.ssh/authorized_keys") || strings.HasSuffix(p, "/.bashrc") || strings.HasSuffix(p, "/.profile")
}

// --- integrity -------------------------------------------------------------

var dpkgVerifyLine = regexp.MustCompile(`^([.?A-Za-z0-9]{9})\s+(c?)\s*(/.*?)\r?$`)

func (an *analysis) loadPackages() {
	an.owners, an.modified = map[string]string{}, map[string]bool{}
	if _, text, ok := an.b.one("pkg-owner"); ok {
		for _, l := range lines(text) {
			if p, owner, ok := strings.Cut(l, "\t"); ok {
				an.owners[p] = owner
			}
		}
	}
	if _, text, ok := an.b.one("pkg-verify"); ok {
		for _, l := range lines(text) {
			if m := dpkgVerifyLine.FindStringSubmatch(l); m != nil {
				an.modified[m[3]] = true
			}
		}
	}
}

// packaged reports whether the package manager installed p unchanged,
// which explains an old mtime under a new ctime, and a recent change made
// by an upgrade.
func (an *analysis) packaged(p string) bool {
	o, ok := an.owners[p]
	return ok && o != "-" && !an.modified[p]
}

func (an *analysis) integrity() {
	suid := map[string]bool{}
	if _, text, ok := an.b.one("suid"); ok {
		for _, l := range lines(text)[1:] {
			p, _, _ := strings.Cut(l, "\t")
			suid[p] = true
		}
	}
	if a, text, ok := an.b.one("pkg-owner"); ok {
		for i, l := range lines(text) {
			p, owner, ok := strings.Cut(l, "\t")
			if ok && owner == "-" && suid[p] {
				an.add(Indicator{ID: "integrity.setuid-unpackaged", Verdict: Compromise,
					Title:    "A setuid program no package installed",
					Detail:   p + " runs as its owner whoever starts it, and no installed package owns it. Intruders leave a setuid copy of a shell to become root again later.",
					Evidence: []Evidence{{Artifact: a.Path, Line: i + 1, Text: l}}})
			}
		}
	}
	a, text, ok := an.b.one("pkg-verify")
	if !ok {
		return
	}
	var ev []Evidence
	for i, l := range lines(text) {
		m := dpkgVerifyLine.FindStringSubmatch(l)
		if m == nil || m[2] == "c" || !strings.Contains(m[1], "5") {
			continue
		}
		p := m[3]
		if programDir(p) {
			ev = append(ev, Evidence{Artifact: a.Path, Line: i + 1, Text: l})
		}
	}
	if len(ev) > 0 {
		an.add(Indicator{ID: "integrity.package-file-modified", Verdict: Compromise,
			Title:  "Installed programs no longer match their packages",
			Detail: fmt.Sprintf("%d programs or libraries have contents different from what their package installed according to the package manager's checksums. Rootkits replace system programs to hide themselves.", len(ev)),
			Count:  len(ev), Evidence: ev})
	}
}

// --- anti-forensics --------------------------------------------------------

func (an *analysis) antiForensics() {
	if a, text, ok := an.b.one("history-links"); ok {
		for i, l := range lines(text) {
			f := strings.Split(l, "\t")
			if len(f) >= 3 && f[2] == "/dev/null" {
				an.add(Indicator{ID: "antiforensic.history-disabled", Verdict: Suspicious,
					Title:    "A shell history is linked to /dev/null",
					Detail:   f[0] + " points at /dev/null, so nothing typed in that account's shell is kept. Some people set this up themselves, and intruders often do.",
					Evidence: []Evidence{{Artifact: a.Path, Line: i + 1, Text: l}}})
			}
		}
	}
	if a, text, ok := an.b.one("log-sizes"); ok {
		for i, l := range lines(text)[1:] {
			f := strings.Split(l, "\t")
			if len(f) >= 4 && f[3] == "0" && (strings.HasSuffix(f[0], "/wtmp") || strings.HasSuffix(f[0], "/auth.log")) {
				an.add(Indicator{ID: "antiforensic.log-emptied", Verdict: Suspicious,
					Title:    "A login record is empty",
					Detail:   f[0] + " is empty. The system writes to it on every login, so on a host in use it was either rotated a moment ago or cleared by hand.",
					Evidence: []Evidence{{Artifact: a.Path, Line: i + 2, Text: l}}})
			}
		}
	}
}

// --- gaps ------------------------------------------------------------------

// readinessGaps maps each forensic-readiness finding to the investigation
// question it leaves unanswerable.
var readinessGaps = map[string]string{
	"forensic.journald-volatile":        "What happened before the last reboot?",
	"forensic.journald-retention":       "Does the journal reach back 90 days?",
	"forensic.logrotate-short":          "Do the authentication and web logs reach back 90 days?",
	"forensic.auditd-missing":           "What programs did the web server's account run?",
	"forensic.service-exec-unaudited":   "What programs did the web server's account run?",
	"forensic.audit-identity-unaudited": "Who modified accounts, sudo rules, or SSH configuration, and when?",
	"forensic.time-unsynced":            "Can the times in these logs be trusted and compared with other systems' logs?",
	"forensic.weblog-no-size":           "Did a request carry an unusually large body, as exploit payloads do?",
	"forensic.no-remote-log":            "If the logs here were edited, is there an untouched copy?",
	"forensic.docker-log-disabled":      "What happened inside running containers?",
}

// readinessQuestion is the gap a readiness check leaves when it could not run
// or finish.
const readinessQuestion = "Which logs does this host not keep?"

// collectionGaps maps each artifact the rules read to the question that stays
// open when its collection failed.
var collectionGaps = map[string]string{
	"ps":           "Is a process hidden, or is the web server's account running a shell?",
	"proc-exe":     "Is a program running from a temporary directory or from memory?",
	"ss":           "Does a shell hold a connection to another host?",
	"lsmod":        "Is a kernel module hidden?",
	"sys-modules":  "Is a kernel module hidden?",
	"bpftool-prog": "Do eBPF programs hook the kernel?",
	"pkg-owner":    "Which setuid and start-up files came from no package?",
	"pkg-verify":   "Were installed programs replaced?",
	"suid":         "Which setuid programs are on this host?",
	"recent-files": "Which files changed recently?",

	"container-ps":      "What is running in containers?",
	"container-inspect": "Which containers can change the host?",
	"container-diff":    "Which files were written inside containers?",
	"container-top":     "Which programs run inside containers?",
}

// collection reports what the bundle lacks or the analysis could not read, so
// that a rule without its input does not look like one that found nothing.
func (an *analysis) collection() {
	seen := map[string]bool{}
	var logs []string
	for _, a := range an.b.m.Artifacts {
		reason := a.Error
		if reason == "" {
			reason = an.b.unread[a.Path]
		}
		// The package check exits non-zero when it lists a changed file, and
		// can exit 0 having skipped some.
		if a.Name == "pkg-verify" && an.b.unread[a.Path] == "" {
			reason = an.b.verifyIncomplete(a)
		}
		if reason == "" {
			continue
		}
		q, ok := collectionGaps[a.Name]
		// Damage in evidence with no question of its own is listed by file.
		damaged := !ok && a.Error == ""
		if a.Kind == "file" || strings.HasSuffix(a.Name, "-log") || damaged {
			src := a.Source
			if src == "" {
				src = a.Path
			}
			logs = append(logs, src+" ("+reason+")")
			continue
		}
		if !ok || seen[q] {
			continue
		}
		seen[q] = true
		an.res.Gaps = append(an.res.Gaps, Gap{Question: q, Reason: "The " + a.Name + " evidence is missing or incomplete: " + reason + "."})
	}
	if len(logs) == 0 {
		return
	}
	more := ""
	if n := len(logs) - 10; n > 0 {
		logs, more = logs[:10], fmt.Sprintf("; and %d more", n)
	}
	an.res.Gaps = append(an.res.Gaps, Gap{Question: "What do the files that could not be read contain?",
		Reason: strings.Join(logs, "; ") + more + "."})
}

func (an *analysis) gaps() {
	for _, a := range an.b.m.Artifacts {
		if a.Name == "readiness" && a.Error != "" {
			an.res.Gaps = append(an.res.Gaps, Gap{Question: readinessQuestion,
				Reason: "The forensic-readiness check did not finish: " + a.Error + "."})
		}
	}
	if a, text, ok := an.b.one("readiness"); ok {
		var fs []struct{ ID, Title, Description string }
		if err := json.Unmarshal([]byte(text), &fs); err != nil {
			an.b.unread[a.Path] = err.Error()
		}
		seen := map[string]bool{}
		for _, f := range fs {
			q, ok := readinessGaps[f.ID]
			if !ok || seen[q] {
				continue
			}
			seen[q] = true
			an.res.Gaps = append(an.res.Gaps, Gap{Question: q, Reason: f.Title, Finding: f.ID})
		}
	}
	an.collection()
	// What the logs cover in fact, whatever the configuration says.
	if l := an.sshLines(); len(l) == 0 {
		an.res.Gaps = append(an.res.Gaps, Gap{Question: "Who logged in over SSH, and from where?",
			Reason: "No SSH log entries were collected for the window: no auth log, and the journal had none."})
	} else if first := l[0].t; !first.IsZero() && first.Sub(an.since) > 48*time.Hour {
		an.res.Gaps = append(an.res.Gaps, Gap{Question: "Who logged in over SSH, and from where, across the whole window?",
			Reason: "The oldest SSH log entry is from " + first.Format("2006-01-02") + "; nothing older was kept."})
	}
}
