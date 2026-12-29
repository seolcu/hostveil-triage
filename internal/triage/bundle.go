package triage

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Run collects a bundle, analyses it, writes the analysis beside it, and
// seals the manifest. It returns the result and the manifest's SHA-256,
// which the caller shows the operator to record elsewhere.
func Run(ctx context.Context, opts Options) (*Result, *Manifest, string, error) {
	if opts.Root == "" {
		opts.Root = "/"
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	m, err := Collect(ctx, opts)
	if err != nil {
		return nil, nil, "", err
	}
	readiness(ctx, opts, m)
	m.FinishedUTC = opts.Now().UTC()
	if err := writeManifest(opts.Out, m); err != nil {
		return nil, nil, "", err
	}
	// The commands after the interruption all failed, so a verdict would rest
	// on almost nothing. The manifest above keeps what was collected.
	if ctx.Err() != nil {
		return nil, nil, "", fmt.Errorf("collection was interrupted; the bundle in %s is incomplete", opts.Out)
	}

	res, _, err := Analyze(opts.Out)
	if err != nil {
		return nil, nil, "", err
	}
	files, err := writeAnalysis(opts.Out, res, m)
	if err != nil {
		return nil, nil, "", err
	}
	for _, f := range files {
		sum, _ := hashFile(filepath.Join(opts.Out, f))
		st, _ := os.Stat(filepath.Join(opts.Out, f))
		size := int64(0)
		if st != nil {
			size = st.Size()
		}
		m.Artifacts = append(m.Artifacts, Artifact{Name: "analysis", Path: f, Kind: "derived", SHA256: sum, Size: size, CollectedAt: opts.Now().UTC()})
	}
	m.AnalysisFiles = files
	if err := writeManifest(opts.Out, m); err != nil {
		return nil, nil, "", err
	}
	if opts.SignKey != "" {
		if _, err := SignBundle(opts.Out, opts.SignKey); err != nil {
			return nil, nil, "", notSealed(opts.Out, err)
		}
	}
	if opts.TSAURL != "" {
		if _, err := TimestampBundle(ctx, opts.Out, opts.TSAURL); err != nil {
			return nil, nil, "", notSealed(opts.Out, err)
		}
	}
	seal, err := hashFile(filepath.Join(opts.Out, "manifest.json"))
	return res, m, seal, err
}

// notSealed says that the evidence is safe when only the sealing failed.
func notSealed(dir string, err error) error {
	return fmt.Errorf("the bundle in %s is complete, but sealing it failed; read its report.md and try again with `hostveil triage seal`: %w", dir, err)
}

// readinessArgv is the scan readiness records. A scan limited with --only
// saves nothing on the host.
func readinessArgv(hostveil string) []string {
	return []string{hostveil, "scan", "--only", "forensic", "--json"}
}

type readinessRow struct{ ID, Title, Description string }

// readiness records what the installed Hostveil's forensic-readiness check
// says about the live host, so the gaps it implies can be derived from the
// bundle later. A check that failed or was incomplete leaves an
// error on the artifact, which gaps reports.
func readiness(ctx context.Context, opts Options, m *Manifest) {
	a := Artifact{Name: "readiness", Path: "artifacts/readiness.json", Phase: 3, Kind: "derived",
		Source: "Hostveil forensic-readiness check", CollectedAt: opts.Now().UTC()}
	rows, err := readinessRows(ctx, opts)
	if err != nil {
		a.Error = err.Error()
	}
	if rows != nil {
		data, _ := json.MarshalIndent(rows, "", "  ")
		if werr := os.WriteFile(filepath.Join(opts.Out, a.Path), data, 0o400); werr != nil {
			a.Error = werr.Error()
		} else {
			sum := sha256.Sum256(data)
			a.SHA256, a.Size = hex.EncodeToString(sum[:]), int64(len(data))
		}
	}
	m.Artifacts = append(m.Artifacts, a)
}

// readinessRows returns nil rows when the check gave no answer at all.
func readinessRows(ctx context.Context, opts Options) ([]readinessRow, error) {
	if opts.Hostveil == "" {
		return nil, errors.New("hostveil is not installed on this host")
	}
	argv := readinessArgv(opts.Hostveil)
	out, runErr := opts.Runner.Run(ctx, argv[0], argv[1:]...)
	var report struct {
		Findings []readinessRow `json:"findings"`
		Domains  []struct {
			Source string `json:"source"`
			State  string `json:"state"`
			Reason string `json:"reason"`
		} `json:"domains"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		if runErr != nil {
			return nil, runErr
		}
		return nil, fmt.Errorf("reading the output of hostveil scan: %w", err)
	}
	for _, d := range report.Domains {
		if d.Source != "forensic" {
			continue
		}
		rows := append([]readinessRow{}, report.Findings...)
		switch d.State {
		case "done":
			return rows, nil
		case "degraded":
			return rows, errors.New(d.Reason)
		}
		return nil, fmt.Errorf("the check is %s: %s", d.State, d.Reason)
	}
	return nil, errors.New("this hostveil has no forensic-readiness check; it needs 3.36.0 or newer")
}

func writeManifest(dir string, m *Manifest) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	p := filepath.Join(dir, "manifest.json")
	_ = os.Chmod(p, 0o600)
	if err := os.WriteFile(p, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Chmod(p, 0o400)
}

func writeAnalysis(dir string, res *Result, m *Manifest) ([]string, error) {
	data, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "indicators.json"), append(data, '\n'), 0o400); err != nil {
		return nil, err
	}
	var tl strings.Builder
	w := csv.NewWriter(&tl)
	_ = w.Write([]string{"time_utc", "source", "event", "artifact"})
	for _, e := range res.Timeline {
		_ = w.Write([]string{e.Time.Format(time.RFC3339), e.Source, e.What, e.Artifact})
	}
	w.Flush()
	if err := os.WriteFile(filepath.Join(dir, "timeline.csv"), []byte(tl.String()), 0o400); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "report.md"), []byte(Report(res, m)), 0o400); err != nil {
		return nil, err
	}
	return []string{"indicators.json", "timeline.csv", "report.md"}, nil
}

// Report renders the analysis for a person.
func Report(res *Result, m *Manifest) string {
	var b strings.Builder
	c := res.Counts()
	fmt.Fprintf(&b, "# Triage of %s\n\n", Printable(m.Host))
	fmt.Fprintf(&b, "Collected %s to %s (UTC) by %s, looking back to %s.\n\n",
		m.StartedUTC.Format(time.RFC3339), m.FinishedUTC.Format(time.RFC3339), Printable(m.Operator), m.Since.Format("2006-01-02"))
	switch {
	case c[Compromise] > 0:
		fmt.Fprintf(&b, "**%d sign(s) of compromise.** Treat this host as compromised until each one below is explained. Copy this bundle off the host before you reboot it or clean anything up.\n\n", c[Compromise])
	case c[Suspicious] > 0:
		fmt.Fprintf(&b, "**No sign of compromise, %d thing(s) to confirm.** A normal host can also do each of these, so check that they match something you did.\n\n", c[Suspicious])
	default:
		b.WriteString("**No sign of compromise in what this host recorded.** This does not prove the host is clean. The questions the evidence cannot answer are listed below.\n\n")
	}
	fmt.Fprintf(&b, "| Verdict | Count |\n|---|---|\n| compromise | %d |\n| suspicious | %d |\n| attempt | %d |\n\n", c[Compromise], c[Suspicious], c[Attempt])

	if len(res.Chains) > 0 {
		b.WriteString("## Correlated attack chains\n\n")
		for _, ch := range res.Chains {
			fmt.Fprintf(&b, "- **%s** (`%s` %s): %s\n", ch.MaxVerdict, ch.EntityType, Printable(ch.Entity), Printable(ch.Summary))
		}
		b.WriteString("\n")
	}

	for _, v := range []Verdict{Compromise, Suspicious, Attempt} {
		var ins []Indicator
		for _, in := range res.Indicators {
			if in.Verdict == v {
				ins = append(ins, in)
			}
		}
		if len(ins) == 0 {
			continue
		}
		fmt.Fprintf(&b, "## %s\n\n", strings.ToUpper(string(v[:1]))+string(v[1:]))
		for _, in := range ins {
			mitreTag := ""
			if len(in.MITRE) > 0 {
				mitreTag = " [" + strings.Join(in.MITRE, ", ") + "]"
			}
			fmt.Fprintf(&b, "### %s (`%s`%s)\n\n%s\n\n", in.Title, in.ID, mitreTag, Printable(in.Detail))
			for _, e := range in.Evidence {
				loc := e.Artifact
				if e.Line > 0 {
					loc = fmt.Sprintf("%s:%d", e.Artifact, e.Line)
				}
				if loc != "" {
					fmt.Fprintf(&b, "- `%s`: `%s`\n", oneLine(loc), oneLine(e.Text))
				} else {
					fmt.Fprintf(&b, "- %s\n", oneLine(e.Text))
				}
			}
			b.WriteString("\n")
		}
	}
	if len(res.Gaps) > 0 {
		b.WriteString("## What this bundle cannot answer\n\n")
		for _, g := range res.Gaps {
			fmt.Fprintf(&b, "- **%s** %s", g.Question, Printable(g.Reason))
			if g.Finding != "" {
				fmt.Fprintf(&b, " (`hostveil explain %s`)", g.Finding)
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}
	b.WriteString("## Chain of custody\n\n")
	fmt.Fprintf(&b, "Every file in this bundle is listed in `manifest.json` with its SHA-256, the command or path it came from, and when it was collected. "+
		"Check it again with `hostveil triage verify <this directory>`, and compare the manifest's own SHA-256 with the one recorded when it was collected.\n")
	var failed []string
	for _, a := range m.Artifacts {
		if a.Error != "" && !ordinaryExit(a) {
			failed = append(failed, Printable(a.Path)+": "+oneLine(a.Error))
		}
	}
	if len(failed) > 0 {
		sort.Strings(failed)
		b.WriteString("\nCould not collect, or collected only in part:\n\n")
		for _, f := range failed {
			fmt.Fprintf(&b, "- %s\n", f)
		}
	}
	return b.String()
}

// Printable makes text from the examined host safe to show. Log lines, command
// lines and file names can hold line breaks that forge report text, and terminal
// escape or bidirectional codes that hide it, so those are written out as \x1b.
func Printable(s string) string {
	var b strings.Builder
	for _, r := range strings.ReplaceAll(s, "\r\n", " ") {
		switch {
		case r == '\n' || r == '\r' || r == '\t' || unicode.Is(unicode.Zs, r):
			b.WriteByte(' ')
		case unicode.IsPrint(r):
			b.WriteRune(r)
		default:
			b.WriteString(strings.Trim(strconv.QuoteRuneToASCII(r), "'"))
		}
	}
	return b.String()
}

// ordinaryExit reports whether a command answered and exited non-zero, as
// rpm -Va does when a file differs. Without output, or without an exit
// status (a timeout, a missing tool), the question was not answered.
func ordinaryExit(a Artifact) bool {
	return a.Kind == "command" && a.Size > 0 && strings.HasPrefix(a.Error, "exit status ") && !verifyGaveUp(a)
}

// verifyGaveUp reports whether a package check stopped part way. dpkg exits
// with 2 then, and with 0 or 1 after a full check. rpm exits the same either
// way, but prints an error, as it also does for a package's own %verify script.
func verifyGaveUp(a Artifact) bool {
	if a.Name != "pkg-verify" || len(a.Argv) == 0 {
		return false
	}
	status, stderr, _ := strings.Cut(strings.TrimPrefix(a.Error, "exit status "), ": ")
	switch a.Argv[0] {
	case "dpkg":
		return status != "1"
	case "rpm":
		return slices.ContainsFunc(strings.Split(stderr, "error: ")[1:], func(e string) bool {
			return !strings.HasPrefix(e, "%verify(")
		})
	}
	return false
}

func oneLine(s string) string {
	s = strings.ReplaceAll(Printable(s), "`", "'")
	if r := []rune(s); len(r) > 220 {
		return string(r[:220]) + "…"
	}
	return s
}

// VerifyResult is what Verify found.
type VerifyResult struct {
	Checked  int
	Mismatch []string
	Missing  []string
	Extra    []string
	Seal     string
}

// OK reports whether the bundle is exactly what its manifest says.
func (v VerifyResult) OK() bool {
	return len(v.Mismatch) == 0 && len(v.Missing) == 0 && len(v.Extra) == 0
}

// Verify re-hashes every file the manifest lists and looks for files it
// does not list.
func Verify(dir string) (VerifyResult, error) {
	var v VerifyResult
	b, err := openBundle(dir)
	if err != nil {
		return v, err
	}
	v.Seal, _ = hashFile(filepath.Join(b.dir, "manifest.json"))
	listed := map[string]bool{"manifest.json": true, SignatureFile: true, TimestampFile: true}
	for _, a := range b.m.Artifacts {
		full, err := b.artifactPath(a.Path)
		if err != nil {
			return v, err
		}
		listed[a.Path] = true
		sum, err := hashFile(full)
		if err != nil {
			if a.Size == 0 && a.Error != "" {
				continue // never written: recorded as a collection failure
			}
			v.Missing = append(v.Missing, a.Path)
			continue
		}
		v.Checked++
		if sum != a.SHA256 {
			v.Mismatch = append(v.Mismatch, a.Path)
		}
	}
	err = filepath.WalkDir(b.dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(b.dir, p)
		if !listed[filepath.ToSlash(rel)] {
			v.Extra = append(v.Extra, rel)
		}
		return nil
	})
	return v, err
}
