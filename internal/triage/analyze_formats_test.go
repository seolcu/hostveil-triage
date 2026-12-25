package triage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// analyzeFiles analyses a bundle holding only these artifacts.
func analyzeFiles(t *testing.T, arts []Artifact, content map[string]string) *Result {
	t.Helper()
	dir := t.TempDir()
	for p, text := range content {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	data, err := json.Marshal(Manifest{StartedUTC: testNow, Since: testNow.Add(-30 * 24 * time.Hour), Artifacts: arts})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	res, _, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func findIndicator(res *Result, id string) *Indicator {
	for i := range res.Indicators {
		if res.Indicators[i].ID == IDPrefix+id {
			return &res.Indicators[i]
		}
	}
	return nil
}

func TestLocalTimesAreReadInTheCollectedHostsZone(t *testing.T) {
	res := analyzeFiles(t, []Artifact{
		{Name: "timedatectl", Path: "a/tz"},
		{Name: "auth-log", Path: "a/auth.log", Source: "/var/log/auth.log"},
		{Name: "fail2ban-log", Path: "a/f2b", Source: "/var/log/fail2ban.log"},
	}, map[string]string{
		"a/tz":       "Timezone=Pacific/Kiritimati\nNTPSynchronized=yes\n",
		"a/auth.log": "Oct 20 10:00:00 host sshd[9]: Failed password for root from 203.0.113.9 port 4000 ssh2\n",
		"a/f2b":      "2026-10-20 10:00:00,000 fail2ban.actions [1]: NOTICE [sshd] Ban 203.0.113.9\n",
	})
	want := time.Date(2026, 10, 19, 20, 0, 0, 0, time.UTC)
	for _, id := range []string{"login.guessing", "bans.recorded"} {
		in := findIndicator(res, id)
		if in == nil || !in.First.Equal(want) {
			t.Errorf("%s = %+v, want it first seen at %s", id, in, want)
		}
	}
}

func TestDatedRotationsAreReadOldestFirst(t *testing.T) {
	guess := "Oct 17 10:00:00 host sshd[9]: Failed password for root from 203.0.113.9 port 4000 ssh2\n"
	res := analyzeFiles(t, []Artifact{
		{Name: "auth-log", Path: "a/secure", Source: "/var/log/secure"},
		{Name: "auth-log", Path: "a/secure-20261018", Source: "/var/log/secure-20261018"},
	}, map[string]string{
		"a/secure":          "Oct 20 10:00:00 host sshd[9]: Accepted password for root from 203.0.113.9 port 4000 ssh2\n",
		"a/secure-20261018": strings.Repeat(guess, 6),
	})
	if findIndicator(res, "login.after-guessing") == nil {
		t.Errorf("a login after guesses in a dated rotation was missed: %+v", res.Indicators)
	}
	order := []string{"secure-20261011.gz", "secure-20261018", "secure"}
	for i := 1; i < len(order); i++ {
		if rotation(order[i-1]) <= rotation(order[i]) {
			t.Errorf("%s does not rank older than %s", order[i-1], order[i])
		}
	}
}
