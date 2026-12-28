// Command hostveil-triage is the Hostveil add-on behind "hostveil triage". It
// collects a read-only evidence bundle from a Linux host and reports whether
// the bundle shows a compromise. It also runs on its own, for a machine that
// only analyses bundles.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/seolcu/hostveil-triage/internal/platform"
	"github.com/seolcu/hostveil-triage/internal/triage"
)

// version is overridden with -ldflags at release time.
var version = "dev"

const usage = `Hostveil triage: collect evidence from a Linux host and say whether it shows a compromise

Usage:
  hostveil triage [flags]                 Collect a read-only evidence bundle and analyse it
  hostveil triage verify [flags] DIR      Re-hash a bundle; check its signature and timestamp
  hostveil triage analyze [--json] DIR    Analyse a bundle again, on any machine
  hostveil triage diff [--json] BASE CUR  Compare two bundles
  hostveil triage seal [flags] DIR        Sign or timestamp a bundle after collection
  hostveil triage keygen [--out PREFIX]   Create an Ed25519 signing key pair
  hostveil triage export [flags] DIR      Export a bundle as CASE/UCO JSON-LD
  hostveil triage version                 Print the version

Run a subcommand with --help for its flags. Exit code 3 means the bundle shows
a sign of compromise. Exit code 4 from diff means it found none, but one of the
bundles lacks evidence, so the comparison is incomplete.

Collection flags:
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string) int {
	sub := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "":
		return cmdCollect(ctx, args)
	case "verify":
		return cmdVerify(args)
	case "analyze":
		return cmdAnalyze(args)
	case "diff":
		return cmdDiff(args)
	case "keygen":
		return cmdKeygen(args)
	case "seal":
		return cmdSeal(ctx, args)
	case "export":
		return cmdExport(args)
	case "version":
		fmt.Println("hostveil-triage", version)
		return 0
	}
	fmt.Fprintf(os.Stderr, "hostveil: unknown triage command %q\n\n%s", sub, usage)
	return 2
}

// newFlags returns a flag set whose usage line is "hostveil triage <synopsis>".
func newFlags(synopsis string) *flag.FlagSet {
	fs := flag.NewFlagSet("triage", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: hostveil triage "+synopsis)
		fs.PrintDefaults()
	}
	return fs
}

// parse reads the flags and checks the number of arguments. It returns the
// exit code to stop with, or -1 to carry on.
func parse(fs *flag.FlagSet, args []string, narg int) int {
	for _, a := range args {
		if a == "-h" || a == "-help" || a == "--help" {
			fs.SetOutput(os.Stdout)
		}
	}
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2
	}
	if fs.NArg() != narg {
		fs.Usage()
		return 2
	}
	return -1
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "hostveil:", err)
	return 1
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// compromiseCode is 3 when the result shows a compromise.
func compromiseCode(res interface {
	Counts() map[triage.Verdict]int
}) int {
	if res.Counts()[triage.Compromise] > 0 {
		return 3
	}
	return 0
}

func cmdAnalyze(args []string) int {
	fs := newFlags("analyze [--json] <bundle-dir>")
	asJSON := fs.Bool("json", false, "output structured JSON")
	if code := parse(fs, args, 1); code >= 0 {
		return code
	}
	res, m, err := triage.Analyze(fs.Arg(0))
	if err != nil {
		return fail(err)
	}
	if *asJSON {
		printJSON(struct {
			Manifest *triage.Manifest `json:"manifest"`
			Result   *triage.Result   `json:"result"`
		}{Manifest: m, Result: res})
		return compromiseCode(res)
	}
	fmt.Print(triage.Report(res, m))
	return compromiseCode(res)
}

// hostveilPath finds the hostveil binary. Hostveil sets HOSTVEIL_BIN when it
// starts this program; otherwise only the packaged path is tried, because this
// may run as root and PATH may not be trustworthy.
func hostveilPath() string {
	for _, p := range []string{os.Getenv("HOSTVEIL_BIN"), "/usr/bin/hostveil"} {
		if !filepath.IsAbs(p) {
			continue
		}
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() { //nolint:gosec // G703: set by the hostveil that started this
			return p
		}
	}
	return ""
}

// elevate re-runs the collection under sudo. It goes through hostveil when
// hostveil started this program, so the elevated run sets HOSTVEIL_BIN again
// without passing it through sudo. SUDO_USER is the loop guard, because sudo
// sets it even when its target is not root. If elevation is not possible the
// collection continues with what this user can read.
func elevate(args []string) {
	if os.Geteuid() == 0 || os.Getenv("HOSTVEIL_NO_SUDO") != "" || os.Getenv("SUDO_USER") != "" {
		return
	}
	sudo, err := exec.LookPath("sudo")
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil: no sudo on PATH, so this collects only what the current user can read.")
		return
	}
	argv := []string{"sudo"}
	if hv := os.Getenv("HOSTVEIL_BIN"); hv != "" {
		argv = append(argv, hv, "triage")
	} else if self, err := os.Executable(); err == nil {
		argv = append(argv, self)
	} else {
		return
	}
	fmt.Fprintln(os.Stderr, "Triage needs root to read logs and other accounts' processes; re-running with sudo. "+
		"It changes nothing on the host. Set HOSTVEIL_NO_SUDO=1 to skip this.")
	_ = syscall.Exec(sudo, append(argv, args...), os.Environ()) //nolint:gosec // G204: re-runs this program's own argv
}

// cmdCollect collects a bundle and says what it shows.
func cmdCollect(ctx context.Context, args []string) int {
	fs := newFlags("[flags]")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), usage)
		fs.PrintDefaults()
	}
	var out, since, signKey, tsaURL string
	var asJSON bool
	fs.StringVar(&out, "out", "", "write the evidence bundle to DIR (default ./hostveil-triage-<host>-<time>); put it on another disk if you can")
	fs.StringVar(&since, "since", "30d", "how far back to read logs and file changes, e.g. 7d, 90d, 48h")
	fs.StringVar(&signKey, "sign-key", "", "Ed25519 private key PEM to sign manifest.json (writes manifest.sig)")
	fs.StringVar(&tsaURL, "tsa", "", "RFC 3161 Time Stamping Authority URL to timestamp manifest.json (writes manifest.tsr)")
	fs.BoolVar(&asJSON, "json", false, "output summary as structured JSON")
	if code := parse(fs, args, 0); code >= 0 {
		return code
	}
	if runtime.GOOS != "linux" {
		fmt.Fprintln(os.Stderr, "hostveil: triage collects from Linux hosts; this is "+runtime.GOOS)
		return 2
	}
	window, err := parseSince(since)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostveil:", err)
		return 2
	}
	elevate(args)
	now := time.Now()
	if out == "" {
		h, _ := os.Hostname()
		out = fmt.Sprintf("hostveil-triage-%s-%s", h, now.UTC().Format("20060102T150405Z"))
	}
	if sameFilesystem(out, "/") {
		fmt.Fprintln(os.Stderr, "hostveil: note: the bundle is being written to the filesystem under examination. "+
			"That is fine for a first look. If you may need to show the evidence to someone, write it to another disk with --out.")
	}

	// Collection runs commands that read the whole system, so they get
	// minutes, and room for large outputs.
	runner := platform.DefaultRunner{Timeout: 10 * time.Minute, MaxOutput: 512 << 20}
	// The readiness scan must not contact GitHub or ask for a password.
	_ = os.Setenv("HOSTVEIL_NO_UPDATE_CHECK", "1")
	_ = os.Setenv("HOSTVEIL_NO_SUDO", "1")
	exe, _ := os.Executable()
	fmt.Fprintln(os.Stderr, "Collecting evidence (read-only). This reads every installed file once and can take a few minutes.")
	res, m, seal, err := triage.Run(ctx, triage.Options{
		Out: out, Since: window, Root: "/", Version: version, Exe: exe,
		SignKey: signKey, TSAURL: tsaURL, Now: time.Now, Runner: runner, Hostveil: hostveilPath(),
	})
	if err != nil {
		return fail(err)
	}
	c := res.Counts()
	if asJSON {
		printJSON(struct {
			Bundle       string           `json:"bundle"`
			ManifestHash string           `json:"manifest_sha256"`
			Artifacts    int              `json:"artifacts"`
			Result       *triage.Result   `json:"result"`
			Manifest     *triage.Manifest `json:"manifest"`
		}{Bundle: out, ManifestHash: seal, Artifacts: len(m.Artifacts), Result: res, Manifest: m})
		return compromiseCode(res)
	}
	fmt.Printf("Bundle: %s (%d artifacts)\n", out, len(m.Artifacts))
	fmt.Printf("Compromise: %d   Suspicious: %d   Attempt: %d   Evidence gaps: %d\n",
		c[triage.Compromise], c[triage.Suspicious], c[triage.Attempt], len(res.Gaps))
	for _, in := range res.Indicators {
		if in.Verdict != triage.Attempt {
			fmt.Printf("  %-10s %s (%s)\n", in.Verdict, in.Title, in.ID)
		}
	}
	fmt.Printf("\nRead %s/report.md for the evidence behind each.\n", out)
	fmt.Printf("Manifest SHA-256: %s\n", seal)
	fmt.Println("Write that hash down somewhere this host cannot reach. You need it later to show that the bundle was not changed.")
	return compromiseCode(res)
}

func cmdDiff(args []string) int {
	fs := newFlags("diff [--json] <baseline-dir> <current-dir>")
	asJSON := fs.Bool("json", false, "output structured JSON")
	if code := parse(fs, args, 2); code >= 0 {
		return code
	}
	res, err := triage.Diff(fs.Arg(0), fs.Arg(1))
	if err != nil {
		return fail(err)
	}
	if *asJSON {
		printJSON(res)
	} else {
		fmt.Print(triage.DiffReport(res))
	}
	if code := compromiseCode(res); code != 0 {
		return code
	}
	if len(res.Gaps) > 0 {
		return 4
	}
	return 0
}

func cmdKeygen(args []string) int {
	fs := newFlags("keygen [--out <prefix>]")
	outPrefix := fs.String("out", "hostveil-triage", "output path prefix (<prefix>.key and <prefix>.pub)")
	if code := parse(fs, args, 0); code >= 0 {
		return code
	}
	priv, pub := *outPrefix+".key", *outPrefix+".pub"
	fp, err := triage.GenerateKeyPair(priv, pub)
	if err != nil {
		return fail(err)
	}
	fmt.Printf("Private key: %s (0600)\nPublic key:  %s (0644)\nFingerprint: %s\n", priv, pub, fp)
	return 0
}

// cmdSeal signs or timestamps a bundle that was collected earlier. The
// private key then never has to be on the host under examination.
func cmdSeal(ctx context.Context, args []string) int {
	fs := newFlags("seal [--sign-key <key>] [--tsa <url>] <bundle-dir>")
	var signKey, tsaURL string
	fs.StringVar(&signKey, "sign-key", "", "Ed25519 private key PEM to sign manifest.json (writes manifest.sig)")
	fs.StringVar(&tsaURL, "tsa", "", "RFC 3161 Time Stamping Authority URL to timestamp manifest.json (writes manifest.tsr)")
	if code := parse(fs, args, 1); code >= 0 {
		return code
	}
	if signKey == "" && tsaURL == "" {
		fs.Usage()
		return 2
	}
	dir := fs.Arg(0)
	v, err := triage.Verify(dir)
	if err != nil {
		return fail(err)
	}
	if !v.OK() {
		fmt.Fprintln(os.Stderr, "hostveil: the bundle does not match its manifest, so it was not sealed; see `hostveil triage verify`")
		return 1
	}
	if signKey != "" {
		sig, err := triage.SignBundle(dir, signKey)
		if err != nil {
			return fail(err)
		}
		fmt.Printf("Signed with key %s\n", sig.KeyFingerprint)
	}
	if tsaURL != "" {
		info, err := triage.TimestampBundle(ctx, dir, tsaURL)
		if err != nil {
			return fail(err)
		}
		fmt.Printf("Timestamped %s by %s\n", info.GenTimeUTC.Format(time.RFC3339), info.Signer)
	}
	fmt.Printf("Manifest SHA-256: %s\n", v.Seal)
	fmt.Println("Compare it with the hash printed when the bundle was collected. Sealing does not detect changes made before it.")
	return 0
}

func cmdExport(args []string) int {
	fs := newFlags("export [--format case-uco] [--out <file>] <bundle-dir>")
	var format, outPath string
	fs.StringVar(&format, "format", "case-uco", "export format (case-uco)")
	fs.StringVar(&outPath, "out", "", "write output to FILE (default stdout)")
	if code := parse(fs, args, 1); code >= 0 {
		return code
	}
	if format != "case-uco" {
		fs.Usage()
		return 2
	}
	data, err := triage.ExportCASEUCO(fs.Arg(0))
	if err != nil {
		return fail(err)
	}
	if outPath != "" {
		if err := os.WriteFile(outPath, data, 0o600); err != nil {
			return fail(err)
		}
		return 0
	}
	_, _ = os.Stdout.Write(data)
	return 0
}

func cmdVerify(args []string) int {
	fs := newFlags("verify [--pub-key <pub.pem>] [--tsa-ca <ca.pem>] [--json] <bundle-dir>")
	var asJSON bool
	var pubKey, tsaCA string
	fs.BoolVar(&asJSON, "json", false, "output structured JSON")
	fs.StringVar(&pubKey, "pub-key", "", "Ed25519 public key PEM to verify manifest.sig")
	fs.StringVar(&tsaCA, "tsa-ca", "", "PEM root certificate of the timestamp authority (default: the system's roots)")
	if code := parse(fs, args, 1); code >= 0 {
		return code
	}
	dir := fs.Arg(0)
	v, err := triage.Verify(dir)
	if err != nil {
		return fail(err)
	}
	var sigOK *bool
	var sigErr string
	if pubKey != "" {
		ok := true
		if _, err := triage.VerifySignature(dir, pubKey); err != nil {
			ok = false
			sigErr = err.Error()
		}
		sigOK = &ok
	}
	var tsaOK *bool
	var tsaInfo *triage.TimestampInfo
	var tsaErr string
	if _, err := os.Stat(filepath.Join(dir, triage.TimestampFile)); err == nil {
		ok := true
		info, err := triage.VerifyTimestamp(dir, tsaCA)
		if err != nil {
			ok = false
			tsaErr = err.Error()
		} else {
			tsaInfo = info
		}
		tsaOK = &ok
	}
	overallOK := v.OK() && (sigOK == nil || *sigOK) && (tsaOK == nil || *tsaOK)
	if asJSON {
		printJSON(struct {
			OK             bool                  `json:"ok"`
			Checked        int                   `json:"checked"`
			Seal           string                `json:"manifest_sha256"`
			SignatureOK    *bool                 `json:"signature_ok,omitempty"`
			SignatureError string                `json:"signature_error,omitempty"`
			TSAOK          *bool                 `json:"tsa_ok,omitempty"`
			TSAInfo        *triage.TimestampInfo `json:"tsa_info,omitempty"`
			TSAError       string                `json:"tsa_error,omitempty"`
			Mismatch       []string              `json:"mismatch,omitempty"`
			Missing        []string              `json:"missing,omitempty"`
			Extra          []string              `json:"extra,omitempty"`
		}{OK: overallOK, Checked: v.Checked, Seal: v.Seal, SignatureOK: sigOK, SignatureError: sigErr, TSAOK: tsaOK, TSAInfo: tsaInfo, TSAError: tsaErr, Mismatch: v.Mismatch, Missing: v.Missing, Extra: v.Extra})
		if !overallOK {
			return 1
		}
		return 0
	}
	fmt.Printf("Checked %d files. Manifest SHA-256: %s\n", v.Checked, v.Seal)
	for _, p := range v.Mismatch {
		fmt.Println("  CHANGED  " + triage.Printable(p))
	}
	for _, p := range v.Missing {
		fmt.Println("  MISSING  " + triage.Printable(p))
	}
	for _, p := range v.Extra {
		fmt.Println("  EXTRA    " + triage.Printable(p))
	}
	if sigOK != nil {
		if *sigOK {
			fmt.Println("Ed25519 signature verified against " + pubKey)
		} else {
			fmt.Println("SIGNATURE FAILED: " + sigErr)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, triage.SignatureFile)); err == nil && sigOK == nil {
		fmt.Println("The bundle has a signature, which was not checked. Give the signer's public key with --pub-key.")
	}
	if tsaOK != nil {
		if *tsaOK {
			fmt.Printf("RFC 3161 timestamp verified: %s, signed by %s (host clock skew %.2fs)\n", tsaInfo.GenTimeUTC.Format(time.RFC3339), tsaInfo.Signer, tsaInfo.ClockSkewSec)
		} else {
			fmt.Println("TIMESTAMP FAILED: " + tsaErr)
		}
	}
	if !overallOK {
		fmt.Println("The bundle failed integrity verification.")
		return 1
	}
	fmt.Println("Every file matches its manifest. Compare the manifest hash with the one recorded at collection.")
	return 0
}

// maxSince keeps --since clear of the 292 years a time.Duration can hold.
const maxSince = 100 * 365 * 24 * time.Hour

// parseSince reads "30d", "2w" or a Go duration.
func parseSince(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	for suffix, unit := range map[string]time.Duration{"d": 24 * time.Hour, "w": 7 * 24 * time.Hour} {
		if n, ok := strings.CutSuffix(s, suffix); ok {
			v, err := strconv.Atoi(n)
			if err != nil || v <= 0 {
				return 0, fmt.Errorf("--since %q: want a positive number of days or weeks, e.g. 30d", s)
			}
			if v > int(maxSince/unit) {
				return 0, fmt.Errorf("--since %q: want at most 100 years", s)
			}
			return time.Duration(v) * unit, nil
		}
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("--since %q: want e.g. 30d, 2w or 48h", s)
	}
	return d, nil
}

// sameFilesystem reports whether path (or the directory it will be made
// in) is on the same device as ref.
func sameFilesystem(path, ref string) bool {
	dir := filepath.Clean(path)
	for {
		if _, err := os.Stat(dir); err == nil {
			break
		}
		next := filepath.Dir(dir)
		if next == dir {
			return false
		}
		dir = next
	}
	var a, b syscall.Stat_t
	if syscall.Stat(dir, &a) != nil || syscall.Stat(ref, &b) != nil {
		return false
	}
	return a.Dev == b.Dev
}
