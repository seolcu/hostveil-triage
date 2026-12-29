package triage

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
	"time"
)

// DiffChange is one difference between a baseline bundle and a later one from the
// same host.
type DiffChange struct {
	Category string  `json:"category"` // account, ssh-key, persistence, suid, socket, kernel-module, container, package, preload
	Action   string  `json:"action"`   // added, removed, modified
	Verdict  Verdict `json:"verdict"`  // compromise, suspicious, attempt (used as info/low)
	Subject  string  `json:"subject"`
	Detail   string  `json:"detail"`
	Before   string  `json:"before,omitempty"`
	After    string  `json:"after,omitempty"`
}

// DiffResult holds the changes since the baseline.
type DiffResult struct {
	BaselineHost string       `json:"baseline_host"`
	CurrentHost  string       `json:"current_host"`
	BaselineUTC  time.Time    `json:"baseline_utc"`
	CurrentUTC   time.Time    `json:"current_utc"`
	Changes      []DiffChange `json:"changes"`
	Gaps         []DiffGap    `json:"gaps"`
}

// DiffGap is evidence one bundle lacks or holds only in part, so a change in it
// may be missing from Changes.
type DiffGap struct {
	Category string `json:"category"` // as in DiffChange
	Bundle   string `json:"bundle"`   // baseline, current
	Artifact string `json:"artifact"` // logical name in the manifest
	Source   string `json:"source,omitempty"`
	Reason   string `json:"reason"`
	// Uncompared is what the current bundle lists here and the baseline cannot
	// say anything about.
	Uncompared []string `json:"uncompared,omitempty"`
}

// Counts returns how many diff changes carry each verdict.
func (d DiffResult) Counts() map[Verdict]int {
	out := map[Verdict]int{}
	for _, ch := range d.Changes {
		out[ch.Verdict]++
	}
	return out
}

// diffListings are the artifacts that list one kind of thing each. Collection
// records all of them except container-ps, which a host without a container
// runtime does not have.
var diffListings = []struct {
	name, category string
	header         int // lines before the first row
	optional       bool
	diff           func(base, curr *bundle, res *DiffResult)
}{
	{name: "passwd", category: "account", diff: diffAccounts},
	{name: "preload", category: "preload", optional: true, diff: diffPreload},
	{name: "suid", category: "suid", header: 1, diff: diffSUID},
	{name: "ss", category: "socket", diff: diffListeningSockets},
	{name: "lsmod", category: "kernel-module", header: 1, diff: diffKernelModules},
	{name: "container-ps", category: "container", optional: true, diff: diffContainers},
	{name: "pkg-verify", category: "package", diff: diffPackageVerify},
}

// diffFiles are the start-up files compared by path and hash.
var diffFiles = []string{"cron", "unit", "user-unit", "sudoers", "sshd-dropin", "profile"}

// Diff compares two evidence bundles offline and reports state changes
// against the baseline: accounts, SSH keys, persistence files, setuid
// binaries, listening sockets, kernel modules, containers, and package
// verification findings. Evidence that either bundle lacks becomes a gap.
func Diff(baselineDir, currentDir string) (*DiffResult, error) {
	base, err := openBundle(baselineDir)
	if err != nil {
		return nil, fmt.Errorf("baseline bundle: %w", err)
	}
	curr, err := openBundle(currentDir)
	if err != nil {
		return nil, fmt.Errorf("current bundle: %w", err)
	}

	res := &DiffResult{
		BaselineHost: base.m.Host,
		CurrentHost:  curr.m.Host,
		BaselineUTC:  base.m.StartedUTC,
		CurrentUTC:   curr.m.StartedUTC,
		Changes:      []DiffChange{},
		Gaps:         []DiffGap{},
	}

	for _, l := range diffListings {
		b, c := diffGaps(base, curr, l.name, l.category, l.optional)
		found := &DiffResult{}
		if curr.listed(l.name, l.header) {
			l.diff(base, curr, found)
		}
		// Against a listing that was never made everything looks new, so only
		// what is a sign of compromise by itself counts as a change.
		if !base.listed(l.name, l.header) {
			owners := packageOwnerMap(curr)
			for _, ch := range found.Changes {
				if compromiseByItself(ch, owners) {
					res.addChanges(true, ch)
				} else if ch.Action != "removed" {
					b[0].Uncompared = append(b[0].Uncompared, ch.Subject)
				}
			}
			sort.Strings(b[0].Uncompared)
		} else if l.name == "suid" && len(b) > 0 {
			older := olderSetuid(base, curr, b[0])
			for _, ch := range found.Changes {
				if older(ch.Subject) {
					b[0].Uncompared = append(b[0].Uncompared, ch.Subject)
				} else {
					res.addChanges(true, ch)
				}
			}
			sort.Strings(b[0].Uncompared)
		} else {
			res.addChanges(len(b) > 0, found.Changes...)
		}
		res.Gaps = append(append(res.Gaps, b...), c...)
	}

	b, c := diffGaps(base, curr, "authorized_keys", "ssh-key", true)
	found := &DiffResult{}
	diffAuthorizedKeys(base, curr, found, b)
	res.addChanges(len(b) > 0, found.Changes...)
	res.Gaps = append(append(res.Gaps, b...), c...)
	for _, name := range diffFiles {
		b, c := diffGaps(base, curr, name, "persistence", true)
		found := &DiffResult{}
		diffArtifactSet(base, curr, name, "persistence", Suspicious, found)
		res.addChanges(len(b) > 0, found.Changes...)
		res.Gaps = append(append(res.Gaps, b...), c...)
	}

	sort.SliceStable(res.Changes, func(i, j int) bool {
		if res.Changes[i].Verdict.rank() != res.Changes[j].Verdict.rank() {
			return res.Changes[i].Verdict.rank() < res.Changes[j].Verdict.rank()
		}
		if res.Changes[i].Category != res.Changes[j].Category {
			return res.Changes[i].Category < res.Changes[j].Category
		}
		return res.Changes[i].Subject < res.Changes[j].Subject
	})
	return res, nil
}

// addChanges adds changes, and says so on each one that an incomplete baseline
// may only have failed to list.
func (d *DiffResult) addChanges(incomplete bool, changes ...DiffChange) {
	for _, ch := range changes {
		if incomplete && ch.Before == "" {
			ch.Detail += " The baseline is incomplete here, so this may be older."
		}
		d.Changes = append(d.Changes, ch)
	}
}

// compromiseByItself reports whether a healthy host never has what the change
// shows, whatever the baseline held. The setuid rule is the one analyze has;
// where the owner is unknown, the directory decides.
func compromiseByItself(ch DiffChange, owners map[string]string) bool {
	switch ch.Category {
	case "package", "preload":
		return true
	case "account":
		return ch.Verdict == Compromise && ch.Subject != "root"
	case "suid":
		owner, known := owners[ch.Subject]
		return owner == "-" || (!known && !programDir(ch.Subject))
	}
	return false
}

// olderSetuid returns a test for programs that were already setuid when a
// partial baseline missed them. A package owns such a program and was checked
// against it, and its ctime, which chmod updates, is older than the baseline.
// Ownership alone would also excuse one an intruder made setuid.
func olderSetuid(base, curr *bundle, gap DiffGap) func(string) bool {
	modified, verified := verifyResults(curr)
	if !verified {
		return func(string) bool { return false }
	}
	owners, rows := packageOwnerMap(curr), parseSetuid(curr)
	if mergedUsr(rows) {
		for p := range rows {
			if alias := unmergedPath(p); alias != "" && modified[alias] {
				modified[p] = true
			}
		}
	}
	// dpkg -S answers for a diverted file also when the list of its package is
	// missing, so where one was, that answer does not show the file was checked.
	errs := verifyErrors(&curr.m)
	skipped := errs != nil && (errs.Size > 0 || errs.Error != "")
	started := base.m.StartedUTC.Truncate(time.Second) // a listing has whole seconds
	return func(p string) bool {
		owner, ctime := owners[p], rows[p]
		unchecked := skipped && strings.Contains(owner, "diversion ")
		return owner != "" && owner != "-" && !unchecked && !modified[p] &&
			!ctime.IsZero() && ctime.Before(started) && walkMissed(gap, p)
	}
}

// mergedUsr reports whether /bin and /sbin are links into /usr, where a package
// may have recorded /usr/bin/su as /bin/su. The setuid walk does not follow
// links, so a program listed under one of them is a file of its own.
func mergedUsr(setuid map[string]time.Time) bool {
	for p := range setuid {
		if strings.HasPrefix(p, "/bin/") || strings.HasPrefix(p, "/sbin/") {
			return false
		}
	}
	return true
}

// verifyResults returns the files whose content or mode is not the package's,
// or whose content could not be read ("?" in the third column). ok is false
// when the check did not compare the installed files.
func verifyResults(b *bundle) (modified map[string]bool, ok bool) {
	var text string
	found := false
	for _, a := range b.m.Artifacts {
		if a.Name != "pkg-verify" {
			continue
		}
		if !b.verifyCompared(a) {
			return nil, false
		}
		text, found = b.text(a), true
		if b.unread[a.Path] != "" {
			return nil, false
		}
	}
	if !found {
		return nil, false
	}
	modified = map[string]bool{}
	for _, l := range lines(text) {
		if m := dpkgVerifyLine.FindStringSubmatch(l); m != nil && (strings.ContainsAny(m[1], "5M") || m[1][2] == '?') {
			modified[m[3]] = true
		}
	}
	return modified, true
}

// walkMissed reports whether the error of a walk says it may not have reached
// p: it stopped early, or it names p or a directory above it.
func walkMissed(gap DiffGap, p string) bool {
	if strings.HasPrefix(gap.Reason, walkInterrupted) || strings.HasPrefix(gap.Reason, walkStopped) {
		return true
	}
	for _, e := range walkErrors(gap.Reason, strings.Fields(gap.Source)) {
		for d := p; d != "/" && d != "."; d = path.Dir(d) {
			if strings.HasPrefix(e, d+": ") {
				return true
			}
		}
	}
	return false
}

// walkErrors splits a walk's error into its "path: reason" entries. A name can
// hold "; /usr/bin: ", so a new entry starts only after a whole one, and in the
// order the roots were walked: a name under /tmp cannot pass for an entry
// about /usr.
func walkErrors(reason string, roots []string) (out []string) {
	root := func(e string) int {
		return slices.IndexFunc(roots, func(r string) bool {
			return strings.HasPrefix(e, r+"/") || strings.HasPrefix(e, r+": ")
		})
	}
	for i, part := range strings.Split(reason, "; /") {
		if i == 0 {
			out = append(out, part)
			continue
		}
		last := &out[len(out)-1]
		if strings.Contains(*last, ": ") && root("/"+part) >= root(*last) {
			out = append(out, "/"+part)
		} else {
			*last += "; /" + part
		}
	}
	return out
}

// packageOwnerMap reads the owners by path as parseSetuid returns it.
func packageOwnerMap(b *bundle) map[string]string {
	out := map[string]string{}
	if _, text, ok := b.one("pkg-owner"); ok {
		for _, l := range lines(text) {
			if i := strings.LastIndexByte(l, '\t'); i >= 0 {
				out[field(l[:i])] = l[i+1:]
			}
		}
	}
	return out
}

// diffGaps says why the artifacts with this name cannot answer in full, for
// each bundle.
func diffGaps(base, curr *bundle, name, category string, optional bool) (b, c []DiffGap) {
	b, inBase := base.gapsIn("baseline", name, category)
	c, inCurr := curr.gapsIn("current", name, category)
	if !inBase && !optional {
		b = append(b, DiffGap{Category: category, Bundle: "baseline", Artifact: name, Reason: "the bundle does not have this evidence"})
	}
	// Collection records nothing for a host without a container runtime, and a
	// runtime that was there before may have been removed or hidden.
	if !inCurr && (!optional || (name == "container-ps" && inBase)) {
		c = append(c, DiffGap{Category: category, Bundle: "current", Artifact: name, Reason: "the bundle does not have this evidence"})
	}
	return b, c
}

func (b *bundle) gapsIn(side, name, category string) (out []DiffGap, found bool) {
	for _, a := range b.m.Artifacts {
		if a.Name != name {
			continue
		}
		found = true
		reason := a.Error
		switch {
		case name == "pkg-verify":
			reason = b.verifyIncomplete(a) // it exits non-zero when it lists a changed file
		case name == "container-ps" && strings.HasPrefix(reason, containersCapped):
			reason = "" // the listing itself names every container
		}
		// Start-up files are compared by the hash in the manifest alone.
		if reason == "" && category != "persistence" {
			b.text(a)
			reason = b.unread[a.Path]
		}
		if reason != "" {
			out = append(out, DiffGap{Category: category, Bundle: side, Artifact: name, Source: a.Source, Reason: reason})
		}
	}
	return out, found
}

// listed reports whether a listing was made, if only in part. A walk that
// skipped a directory and matched nothing was made; one that was interrupted
// before its first match, or a failed command without output, was not.
func (b *bundle) listed(name string, header int) bool {
	gaps, found := b.gapsIn("", name, "")
	if len(gaps) == 0 {
		return found || name == "preload" || name == "container-ps"
	}
	_, text, _ := b.one(name)
	text = strings.TrimSpace(text)
	if text == "" {
		return false
	}
	return len(lines(text)) > header || (name == "suid" && !strings.HasPrefix(gaps[0].Reason, walkInterrupted))
}

// failedSources are the files a bundle names but does not hold.
func (b *bundle) failedSources(name string) map[string]bool {
	out := map[string]bool{}
	for _, a := range b.m.Artifacts {
		if a.Name == name && (a.Error != "" || b.unread[a.Path] != "") {
			out[a.Source] = true
		}
	}
	return out
}

func diffAccounts(base, curr *bundle, res *DiffResult) {
	bAcc := parsePasswdMap(base)
	cAcc := parsePasswdMap(curr)
	for user, after := range cAcc {
		before, existed := bAcc[user]
		if !existed {
			v := Suspicious
			if after.uid == "0" {
				v = Compromise
			}
			res.Changes = append(res.Changes, DiffChange{
				Category: "account",
				Action:   "added",
				Verdict:  v,
				Subject:  user,
				Detail:   fmt.Sprintf("New account %s (uid=%s, shell=%s) did not exist in the baseline.", user, after.uid, after.shell),
				After:    after.raw,
			})
			continue
		}
		if before.uid != after.uid || before.shell != after.shell {
			v := Suspicious
			if after.uid == "0" && before.uid != "0" {
				v = Compromise
			}
			res.Changes = append(res.Changes, DiffChange{
				Category: "account",
				Action:   "modified",
				Verdict:  v,
				Subject:  user,
				Detail:   fmt.Sprintf("Account %s changed (uid %s -> %s, shell %s -> %s).", user, before.uid, after.uid, before.shell, after.shell),
				Before:   before.raw,
				After:    after.raw,
			})
		}
	}
	for user, before := range bAcc {
		if _, exists := cAcc[user]; !exists {
			res.Changes = append(res.Changes, DiffChange{
				Category: "account",
				Action:   "removed",
				Verdict:  Attempt,
				Subject:  user,
				Detail:   fmt.Sprintf("Account %s was removed since the baseline.", user),
				Before:   before.raw,
			})
		}
	}
}

type passwdEntry struct{ uid, shell, raw string }

func parsePasswdMap(b *bundle) map[string]passwdEntry {
	out := map[string]passwdEntry{}
	_, text, ok := b.one("passwd")
	if !ok {
		return out
	}
	for _, l := range lines(text) {
		f := strings.Split(l, ":")
		if len(f) < 7 {
			continue
		}
		out[f[0]] = passwdEntry{uid: f[2], shell: f[6], raw: l}
	}
	return out
}

// diffAuthorizedKeys compares key files. Keys in a file the baseline names but
// could not read go into its gap.
func diffAuthorizedKeys(base, curr *bundle, res *DiffResult, gaps []DiffGap) {
	bKeys := collectKeyLines(base)
	cKeys := collectKeyLines(curr)
	bFailed, cFailed := base.failedSources("authorized_keys"), curr.failedSources("authorized_keys")
	for src, keys := range cKeys {
		if bFailed[src] {
			for i := range gaps {
				if gaps[i].Source == src {
					gaps[i].Uncompared = sortedKeys(keys)
				}
			}
			continue
		}
		prev := bKeys[src]
		for k := range keys {
			if !prev[k] {
				res.Changes = append(res.Changes, DiffChange{
					Category: "ssh-key",
					Action:   "added",
					Verdict:  Suspicious,
					Subject:  src,
					Detail:   fmt.Sprintf("A new SSH public key was added to %s since the baseline.", src),
					After:    oneLine(k),
				})
			}
		}
	}
	for src, prev := range bKeys {
		cur, held := cKeys[src]
		// A file the current bundle lacks may be one it could not read.
		if bFailed[src] || cFailed[src] || (!held && len(cFailed) > 0) {
			continue
		}
		for k := range prev {
			if !cur[k] {
				res.Changes = append(res.Changes, DiffChange{
					Category: "ssh-key",
					Action:   "removed",
					Verdict:  Attempt,
					Subject:  src,
					Detail:   fmt.Sprintf("An SSH public key was removed from %s since the baseline.", src),
					Before:   oneLine(k),
				})
			}
		}
	}
}

func collectKeyLines(b *bundle) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, a := range b.all("authorized_keys") {
		m := map[string]bool{}
		for _, l := range lines(b.text(a)) {
			t := strings.TrimSpace(l)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			m[t] = true
		}
		out[a.Source] = m
	}
	return out
}

func diffArtifactSet(base, curr *bundle, name, category string, verdict Verdict, res *DiffResult) {
	bMap := map[string]Artifact{}
	for _, a := range base.all(name) {
		bMap[a.Source] = a
	}
	cMap := map[string]Artifact{}
	for _, a := range curr.all(name) {
		cMap[a.Source] = a
	}
	bFailed, cFailed := base.failedSources(name), curr.failedSources(name)
	for src, ca := range cMap {
		if bFailed[src] || cFailed[src] {
			continue
		}
		ba, existed := bMap[src]
		if !existed {
			res.Changes = append(res.Changes, DiffChange{
				Category: category,
				Action:   "added",
				Verdict:  verdict,
				Subject:  src,
				Detail:   fmt.Sprintf("%s file %s was added since the baseline.", name, src),
				After:    ca.SHA256,
			})
			continue
		}
		if ba.SHA256 != ca.SHA256 {
			res.Changes = append(res.Changes, DiffChange{
				Category: category,
				Action:   "modified",
				Verdict:  verdict,
				Subject:  src,
				Detail:   fmt.Sprintf("%s file %s changed since the baseline.", name, src),
				Before:   ba.SHA256,
				After:    ca.SHA256,
			})
		}
	}
}

func diffPreload(base, curr *bundle, res *DiffResult) {
	_, bText, _ := base.one("preload")
	_, cText, _ := curr.one("preload")
	// The loader takes any other whitespace as part of a name.
	bTrim, cTrim := strings.Trim(bText, " \t\n"), strings.Trim(cText, " \t\n")
	if bTrim == cTrim || cTrim == "" {
		return
	}
	res.Changes = append(res.Changes, DiffChange{
		Category: "preload",
		Action:   "added",
		Verdict:  Compromise,
		Subject:  "/etc/ld.so.preload",
		Detail:   "/etc/ld.so.preload changed or appeared since the baseline.",
		Before:   bTrim,
		After:    cTrim,
	})
}

func diffSUID(base, curr *bundle, res *DiffResult) {
	before := parseSetuid(base)
	for p := range parseSetuid(curr) {
		if _, existed := before[p]; !existed {
			res.Changes = append(res.Changes, DiffChange{
				Category: "suid",
				Action:   "added",
				Verdict:  Compromise,
				Subject:  p,
				Detail:   fmt.Sprintf("New setuid binary %s was not present in the baseline.", p),
				After:    p,
			})
		}
	}
}

// parseSetuid returns the ctime of each listed program, zero if unreadable.
// Paths are compared as written, because a name may end in a space. v1.0.1 did
// not escape a tab in one, so the columns are counted from the end.
func parseSetuid(b *bundle) map[string]time.Time {
	out := map[string]time.Time{}
	_, text, ok := b.one("suid")
	if !ok {
		return out
	}
	for _, l := range lines(text)[1:] {
		if strings.TrimSpace(l) == "" {
			continue
		}
		f := strings.Split(l, "\t")
		name := max(1, len(f)-strings.Count(walkHeader, "\t"))
		ctime, _ := time.Parse(time.RFC3339, strings.TrimSpace(f[len(f)-1]))
		if p := field(strings.Join(f[:name], "\t")); p != "" {
			out[p] = ctime
		}
	}
	return out
}

func diffListeningSockets(base, curr *bundle, res *DiffResult) {
	bSock := parseListeningSockets(base)
	cSock := parseListeningSockets(curr)
	for key, line := range cSock {
		if _, existed := bSock[key]; !existed {
			res.Changes = append(res.Changes, DiffChange{
				Category: "socket",
				Action:   "added",
				Verdict:  Suspicious,
				Subject:  key,
				Detail:   fmt.Sprintf("New listening socket %s was not open in the baseline.", key),
				After:    oneLine(line),
			})
		}
	}
}

func parseListeningSockets(b *bundle) map[string]string {
	out := map[string]string{}
	_, text, ok := b.one("ss")
	if !ok {
		return out
	}
	for _, l := range lines(text) {
		f := strings.Fields(l)
		if len(f) < 5 {
			continue
		}
		if f[1] != "LISTEN" && f[1] != "UNCONN" {
			continue
		}
		key := f[0] + " " + f[4]
		out[key] = l
	}
	return out
}

func diffKernelModules(base, curr *bundle, res *DiffResult) {
	bMods := parseLsmod(base)
	cMods := parseLsmod(curr)
	for mod := range cMods {
		if !bMods[mod] {
			res.Changes = append(res.Changes, DiffChange{
				Category: "kernel-module",
				Action:   "added",
				Verdict:  Suspicious,
				Subject:  mod,
				Detail:   fmt.Sprintf("Kernel module %s was loaded after the baseline.", mod),
				After:    mod,
			})
		}
	}
}

func parseLsmod(b *bundle) map[string]bool {
	out := map[string]bool{}
	_, text, ok := b.one("lsmod")
	if !ok {
		return out
	}
	for i, l := range lines(text) {
		if i == 0 {
			continue
		}
		f := strings.Fields(l)
		if len(f) > 0 {
			out[f[0]] = true
		}
	}
	return out
}

func diffContainers(base, curr *bundle, res *DiffResult) {
	bCon := parseContainerPS(base)
	cCon := parseContainerPS(curr)
	for name, img := range cCon {
		prevImg, existed := bCon[name]
		if !existed {
			res.Changes = append(res.Changes, DiffChange{
				Category: "container",
				Action:   "added",
				Verdict:  Suspicious,
				Subject:  name,
				Detail:   fmt.Sprintf("Container %s (image %s) was not running in the baseline.", name, img),
				After:    img,
			})
			continue
		}
		if prevImg != img {
			res.Changes = append(res.Changes, DiffChange{
				Category: "container",
				Action:   "modified",
				Verdict:  Suspicious,
				Subject:  name,
				Detail:   fmt.Sprintf("Container %s image changed from %s to %s.", name, prevImg, img),
				Before:   prevImg,
				After:    img,
			})
		}
	}
}

func parseContainerPS(b *bundle) map[string]string {
	out := map[string]string{}
	_, text, ok := b.one("container-ps")
	if !ok {
		return out
	}
	for _, l := range lines(text) {
		f := strings.Split(l, "\t")
		if len(f) >= 3 {
			out[strings.TrimSpace(f[1])] = strings.TrimSpace(f[2])
		}
	}
	return out
}

func diffPackageVerify(base, curr *bundle, res *DiffResult) {
	bMod := parseModifiedBinaries(base)
	cMod := parseModifiedBinaries(curr)
	for p, line := range cMod {
		if _, existed := bMod[p]; !existed {
			res.Changes = append(res.Changes, DiffChange{
				Category: "package",
				Action:   "modified",
				Verdict:  Compromise,
				Subject:  p,
				Detail:   fmt.Sprintf("Packaged binary or library %s failed checksum verification after the baseline.", p),
				After:    line,
			})
		}
	}
}

func parseModifiedBinaries(b *bundle) map[string]string {
	out := map[string]string{}
	_, text, ok := b.one("pkg-verify")
	if !ok {
		return out
	}
	for _, l := range lines(text) {
		m := dpkgVerifyLine.FindStringSubmatch(l)
		if m == nil || m[2] == "c" || !strings.Contains(m[1], "5") {
			continue
		}
		p := m[3]
		if programDir(p) {
			out[p] = l
		}
	}
	return out
}

// DiffReport renders a baseline diff for a person.
func DiffReport(d *DiffResult) string {
	var b strings.Builder
	c := d.Counts()
	fmt.Fprintf(&b, "# Changes since the baseline: %s to %s\n\n", Printable(d.BaselineHost), Printable(d.CurrentHost))
	fmt.Fprintf(&b, "Baseline: %s (UTC)\nCurrent:  %s (UTC)\n\n",
		d.BaselineUTC.Format(time.RFC3339), d.CurrentUTC.Format(time.RFC3339))
	switch {
	case len(d.Changes) == 0 && len(d.Gaps) == 0:
		b.WriteString("No changes since the baseline.\n")
		return b.String()
	case len(d.Changes) == 0:
		b.WriteString("No changes in the evidence that could be compared. The comparison is incomplete, so a change may have been missed.\n")
	default:
		fmt.Fprintf(&b, "| Verdict | Changes |\n|---|---|\n| compromise | %d |\n| suspicious | %d |\n| info | %d |\n\n",
			c[Compromise], c[Suspicious], c[Attempt])
	}
	for _, ch := range d.Changes {
		label := string(ch.Verdict)
		if ch.Verdict == Attempt {
			label = "info"
		}
		fmt.Fprintf(&b, "- **%s** [%s/%s] `%s`: %s\n", label, ch.Category, ch.Action, oneLine(ch.Subject), Printable(ch.Detail))
	}
	if len(d.Gaps) > 0 {
		b.WriteString("\n## Evidence that could not be compared in full\n\n")
		for _, g := range d.Gaps {
			what := g.Artifact
			if g.Source != "" {
				what += " " + g.Source
			}
			fmt.Fprintf(&b, "- [%s] %s bundle, `%s`: %s\n", g.Category, g.Bundle, oneLine(what), oneLine(g.Reason))
			for _, item := range g.Uncompared {
				fmt.Fprintf(&b, "  - in the current bundle: `%s`\n", oneLine(item))
			}
		}
	}
	return b.String()
}
