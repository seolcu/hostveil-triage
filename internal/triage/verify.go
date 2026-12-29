package triage

import (
	"fmt"
	"slices"
	"strings"
)

// verifyStderr names the artifact with the lines of the package check's stderr
// that say something was not checked. A bundle may not have it.
const verifyStderr = "pkg-verify-stderr"

// The lines kept of them, and the runes of each.
const (
	maxUnchecked     = 20
	maxUncheckedLine = 200
)

// unchecked is what a package check said it could not read.
type unchecked []string

// uncheckedLines picks those lines out of stderr. dpkg exits 0 after skipping
// the files of a package without a list, and rpm after failing to read its
// database. Their other warnings leave nothing out.
func uncheckedLines(tool, stderr string) (out unchecked) {
	for _, l := range strings.Split(stderr, "\n") {
		switch tool {
		case "dpkg":
			if !strings.HasPrefix(l, "dpkg: warning: files list file for package ") {
				continue
			}
		case "rpm":
			if !rpmFailed(strings.Split(l, "error: ")[1:]) {
				continue
			}
		}
		out = append(out, l)
	}
	return out
}

// rpmFailed reports whether any of these errors is rpm's own, and not that of a
// package's %verify script.
func rpmFailed(errs []string) bool {
	return slices.ContainsFunc(errs, func(e string) bool { return !strings.HasPrefix(e, "%verify(") })
}

// text bounds the lines and writes out control codes, which a package's script
// can print. A line is kept once. The last one always ends the text, also when it
// repeats an earlier one, because it is often what stopped the check.
func (u unchecked) text() string {
	if len(u) == 0 {
		return ""
	}
	bounded := func(l string) string {
		if r := []rune(l); len(r) > maxUncheckedLine {
			l = string(r[:maxUncheckedLine]) + "…"
		}
		return Printable(l)
	}
	var kept []string
	last := bounded(u[len(u)-1])
	seen := map[string]bool{last: true}
	for _, l := range u {
		if l = bounded(l); !seen[l] {
			seen[l] = true
			kept = append(kept, l)
		}
	}
	kept = append(kept, last)
	if n := len(kept) - maxUnchecked; n > 0 {
		kept = append(kept[:maxUnchecked-1], fmt.Sprintf("and %d more lines", n), kept[len(kept)-1])
	}
	return strings.Join(kept, "\n") + "\n"
}

// verifyGaveUp reports whether a package check stopped part way. dpkg exits
// with 2 then, and with 0 or 1 after a full check. rpm exits the same either
// way, but prints an error, as it also does for a package's own %verify script.
// errs is the artifact of its stderr, nil in a bundle without one.
func verifyGaveUp(a Artifact, errs *Artifact) bool {
	if a.Name != "pkg-verify" || len(a.Argv) == 0 {
		return false
	}
	status, msg, _ := strings.Cut(strings.TrimPrefix(a.Error, "exit status "), ": ")
	switch a.Argv[0] {
	case "dpkg":
		return status != "1"
	case "rpm":
		if errs != nil {
			return errs.Size > 0
		}
		entries := strings.Split(msg, "error: ")[1:]
		// Older bundles keep only the start of stderr. A last error cut too
		// short to tell from another failed script counts as one of them.
		if last, cut := strings.CutSuffix(msg, "…"); cut && len(entries) > 1 {
			if i := strings.LastIndex(last, "error: "); i >= 0 && strings.HasPrefix("%verify(", last[i+len("error: "):]) {
				entries = entries[:len(entries)-1]
			}
		}
		return rpmFailed(entries)
	}
	return false
}

// verifyErrors is the manifest's artifact of the package check's stderr.
func verifyErrors(m *Manifest) *Artifact {
	for i := range m.Artifacts {
		if m.Artifacts[i].Name == verifyStderr {
			return &m.Artifacts[i]
		}
	}
	return nil
}

// verifyIncomplete says why a package check left something unchecked, or ""
// when it did not.
func (b *bundle) verifyIncomplete(a Artifact) string {
	errs := verifyErrors(&b.m)
	// What fails the check whatever stderr held: dpkg's status, a timeout, no
	// output. Without the artifact of stderr, the error is judged too.
	judged := errs
	if errs != nil {
		judged = &Artifact{}
	}
	if a.Error != "" && !ordinaryExit(a, judged) {
		return a.Error
	}
	if errs == nil || (errs.Size == 0 && errs.Error == "") {
		return ""
	}
	// Each line is quoted as code, so it cannot pass for the report's own text.
	var quoted []string
	text := lines(b.text(*errs))
	// The first two, and the last, which is often what ended the check.
	if len(text) > 3 {
		text = []string{text[0], text[1], text[len(text)-1]}
	}
	for _, l := range text {
		if l != "" {
			quoted = append(quoted, "`"+oneLine(l)+"`")
		}
	}
	reason := "the package check reported that it could not check everything"
	if errs.Error != "" {
		reason += " (" + errs.Error + ")"
	}
	if why := b.unread[errs.Path]; why != "" {
		return reason + ", and its errors could not be read: " + why
	}
	if len(quoted) == 0 {
		return reason
	}
	return reason + ": " + strings.Join(quoted, " ")
}

// verifyCompared reports whether the package check went through the installed
// files, so that one it did not list passed. dpkg does even where it skips a
// package without a file list, and dpkg -S names no owner for those files. rpm
// that could not read its database may have checked none.
func (b *bundle) verifyCompared(a Artifact) bool {
	if len(a.Argv) > 0 && a.Argv[0] == "dpkg" {
		return a.Error == "" || ordinaryExit(a, nil)
	}
	return b.verifyIncomplete(a) == ""
}
