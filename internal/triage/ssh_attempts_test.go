package triage

import (
	"fmt"
	"strings"
	"testing"
)

// sshdLog prefixes messages the way syslog does. A message starts with its
// program name and process ID.
func sshdLog(msgs ...string) string {
	var b strings.Builder
	for i, m := range msgs {
		fmt.Fprintf(&b, "Oct 20 10:%02d:%02d host %s\n", i/60, i%60, m)
	}
	return b.String()
}

// Three mistyped passwords for a user name that does not exist, as sshd logged
// them on each distribution, and then the right login.
func TestAMistypedUserNameIsNotGuessing(t *testing.T) {
	const ok = "sshd[200]: Accepted password for bob from 198.51.100.4 port 5000 ssh2"
	for name, msgs := range map[string][]string{
		"one connection each, Ubuntu 24.04": {
			"sshd[101]: Invalid user bbo from 198.51.100.4 port 4001",
			"sshd[101]: pam_unix(sshd:auth): check pass; user unknown",
			"sshd[101]: Failed password for invalid user bbo from 198.51.100.4 port 4001 ssh2",
			"sshd[102]: Invalid user bbo from 198.51.100.4 port 4002",
			"sshd[102]: Failed password for invalid user bbo from 198.51.100.4 port 4002 ssh2",
			"sshd[103]: Invalid user bbo from 198.51.100.4 port 4003",
			"sshd[103]: Failed password for invalid user bbo from 198.51.100.4 port 4003 ssh2",
		},
		"interleaved connections, Debian 13": {
			"sshd-session[101]: Invalid user bbo from 198.51.100.4 port 4001",
			"sshd-session[102]: Invalid user bbo from 198.51.100.4 port 4002",
			"sshd-session[103]: Invalid user bbo from 198.51.100.4 port 4003",
			"sshd-session[101]: Failed password for invalid user bbo from 198.51.100.4 port 4001 ssh2",
			"sshd-session[102]: Failed password for invalid user bbo from 198.51.100.4 port 4002 ssh2",
			"sshd-session[103]: Failed password for invalid user bbo from 198.51.100.4 port 4003 ssh2",
		},
		"keyboard-interactive, Rocky Linux 8": {
			"sshd[101]: Invalid user bbo from 198.51.100.4 port 4001",
			"sshd[101]: Postponed keyboard-interactive for invalid user bbo from 198.51.100.4 port 4001 ssh2 [preauth]",
			"sshd[101]: error: PAM: User not known to the underlying authentication module for illegal user bbo from 198.51.100.4",
			"sshd[101]: Failed keyboard-interactive/pam for invalid user bbo from 198.51.100.4 port 4001 ssh2",
			"sshd[101]: Failed keyboard-interactive/pam for invalid user bbo from 198.51.100.4 port 4001 ssh2",
			"sshd[101]: Failed password for invalid user bbo from 198.51.100.4 port 4001 ssh2",
		},
		"no port in the first line, OpenSSH 6.6": {
			"sshd[101]: Invalid user bbo from 198.51.100.4",
			"sshd[101]: input_userauth_request: invalid user bbo [preauth]",
			"sshd[101]: Failed password for invalid user bbo from 198.51.100.4 port 4001 ssh2",
			"sshd[101]: message repeated 2 times: [ Failed password for invalid user bbo from 198.51.100.4 port 4001 ssh2]",
		},
		"refused keys at LogLevel VERBOSE": {
			"sshd[101]: Invalid user bbo from 198.51.100.4 port 4001",
			"sshd[101]: Failed publickey for invalid user bbo from 198.51.100.4 port 4001 ssh2: RSA SHA256:a",
			"sshd[101]: Failed publickey for invalid user bbo from 198.51.100.4 port 4001 ssh2: ED25519 SHA256:b",
			"sshd[101]: Failed password for invalid user bbo from 198.51.100.4 port 4001 ssh2",
			"sshd[101]: message repeated 2 times: [ Failed password for invalid user bbo from 198.51.100.4 port 4001 ssh2]",
		},
	} {
		res := sshResult(t, sshdLog(append(msgs, ok)...))
		if in := findIndicator(res, "login.after-guessing"); in != nil {
			t.Errorf("%s: read as a compromise after %d attempts", name, in.Count)
		}
		if in := findIndicator(res, "login.guessing"); in == nil || in.Count != 3 {
			t.Errorf("%s: want 3 attempts, got %+v", name, in)
		}
	}
}

func TestGuessingIsStillCounted(t *testing.T) {
	var spread, names, keys, reused []string
	for i := range 5 {
		spread = append(spread,
			fmt.Sprintf("sshd[%d]: Invalid user u%d from 198.51.100.4 port %d", 100+i, i, 4000+i),
			fmt.Sprintf("sshd[%d]: Failed password for invalid user u%d from 198.51.100.4 port %d ssh2", 100+i, i, 4000+i))
		names = append(names, fmt.Sprintf("sshd[%d]: Invalid user u%d from 198.51.100.4", 100+i, i))
		keys = append(keys, fmt.Sprintf("sshd[%d]: Failed publickey for root from 198.51.100.4 port %d ssh2: RSA SHA256:a", 100+i, 4000+i))
		reused = append(reused, fmt.Sprintf("sshd[7]: Failed publickey for root from 198.51.100.4 port %d ssh2: RSA SHA256:a", 4000+i))
	}
	for name, msgs := range map[string][]string{
		"unknown users with a password each": spread,
		"unknown users without a password":   names,
		"a key per connection":               keys,
		"a process ID used again":            reused,
		"one known user": {
			"sshd[101]: Failed password for root from 198.51.100.4 port 4001 ssh2",
			"sshd[101]: message repeated 4 times: [ Failed password for root from 198.51.100.4 port 4001 ssh2]",
		},
		"one unknown user, folded": {
			"sshd[101]: Invalid user x from 198.51.100.4 port 4001",
			"sshd[101]: message repeated 5 times: [ Failed password for invalid user x from 198.51.100.4 port 4001 ssh2]",
		},
	} {
		res := sshResult(t, sshdLog(append(msgs, "sshd[200]: Accepted password for bob from 198.51.100.4 port 5000 ssh2")...))
		if in := findIndicator(res, "login.after-guessing"); in == nil || in.Count != 5 {
			t.Errorf("%s: want a compromise after 5 attempts, got %+v", name, in)
		}
	}
}

// refusedKeys is the log of connections that offer keys, numbered from first on
// in each connection's row.
func refusedKeys(suffix string, conns ...[]int) []string {
	var out []string
	for i, keys := range conns {
		for _, k := range keys {
			fp := ""
			if suffix != "" {
				fp = fmt.Sprintf(suffix, k)
			}
			out = append(out, fmt.Sprintf("sshd[%d]: Failed publickey for root from 198.51.100.4 port %d ssh2%s", 100+i, 4000+i, fp))
		}
	}
	return out
}

func TestRefusedKeysCountByHowManyDiffer(t *testing.T) {
	const fp = ": ED25519 SHA256:key%d"
	agent := []int{1, 2, 3, 4, 5, 6}
	many := make([]int, 500)
	for i := range many {
		many[i] = i
	}
	for name, tc := range map[string]struct {
		msgs []string
		want int // attempts before the login; below 5 it is no compromise
	}{
		"an agent, four connections":        {refusedKeys(fp, agent, agent, agent, agent), 4},
		"24 keys over four connections":     {refusedKeys(fp, agent, []int{7, 8, 9, 10, 11, 12}, []int{13, 14, 15, 16, 17, 18}, []int{19, 20, 21, 22, 23, 24}), 24},
		"seven keys over two connections":   {refusedKeys(fp, agent, []int{1, 2, 7}), 7},
		"500 keys in one connection":        {refusedKeys(fp, many), 500},
		"no fingerprint in the log":         {refusedKeys("", agent), 6},
		"MD5 fingerprints of older sshd":    {refusedKeys(": RSA 00:%02d", agent), 1},
		"certificates and their ID and CA":  {refusedKeys(": RSA-CERT SHA256:%d ID me (serial 1) CA RSA SHA256:ca", agent), 1},
		"one key, more connections than it": {refusedKeys(fp, []int{1}, []int{1}, []int{1}, []int{1}, []int{1}), 5},
	} {
		res := sshResult(t, sshdLog(append(tc.msgs, "sshd[900]: Accepted publickey for root from 198.51.100.4 port 5000 ssh2: RSA SHA256:x")...))
		if in := findIndicator(res, "login.guessing"); in == nil || in.Count != tc.want {
			t.Errorf("%s: want %d attempts, got %+v", name, tc.want, in)
		}
		if in := findIndicator(res, "login.after-guessing"); (in != nil) != (tc.want >= 5) {
			t.Errorf("%s: after-guessing = %+v", name, in)
		}
	}
}

// Without a process ID and port, only the user name tells the connection of an
// unknown user from the next one.
func TestAnUnknownUserDoesNotAbsorbAnotherLogin(t *testing.T) {
	var msgs []string
	for i := range 3 {
		msgs = append(msgs, "sshd: Invalid user x from 198.51.100.4",
			fmt.Sprintf("sshd: Failed password for root from 198.51.100.4 port %d ssh2", 4000+i))
	}
	res := sshResult(t, sshdLog(append(msgs, "sshd: Accepted password for root from 198.51.100.4 port 5000 ssh2")...))
	if in := findIndicator(res, "login.after-guessing"); in == nil || in.Count != 6 {
		t.Errorf("want 6 attempts, got %+v", in)
	}
}

// The client writes the ID in its certificate and the name of an unknown user.
func TestAClientCannotForgeTheAddressOfAFailure(t *testing.T) {
	const id = "ssh2: RSA-CERT SHA256:%d ID x from 192.0.2.1 port 9 ssh2 from 192.0.2.1 (serial 1) CA RSA SHA256:ca"
	for name, line := range map[string]string{
		"certificate ID": "sshd[%[1]d]: Failed publickey for root from 198.51.100.4 port %[1]d " + strings.Replace(id, "%d", "%[1]d", 1),
		"certificate ID, unknown user": "sshd[%[1]d]: Invalid user x from 198.51.100.4 port %[1]d\n" +
			"Oct 20 10:00:00 host sshd[%[1]d]: Failed publickey for invalid user x from 198.51.100.4 port %[1]d " + strings.Replace(id, "%d", "%[1]d", 1),
		"user name": "sshd[%[1]d]: Invalid user x from 192.0.2.1 port 9 ssh2: RSA SHA256:a from 198.51.100.4 port %[1]d\n" +
			"Oct 20 10:00:00 host sshd[%[1]d]: Failed publickey for invalid user x from 192.0.2.1 port 9 ssh2: RSA SHA256:a from 198.51.100.4 port %[1]d ssh2: RSA SHA256:b",
	} {
		var msgs []string
		for i := range 5 {
			msgs = append(msgs, fmt.Sprintf(line, 4000+i))
		}
		res := sshResult(t, sshdLog(append(msgs, "sshd[900]: Accepted password for root from 198.51.100.4 port 5000 ssh2")...))
		if in := findIndicator(res, "login.after-guessing"); in == nil || in.Count != 5 {
			t.Errorf("%s: want 5 attempts from the real address, got %+v", name, in)
		}
	}
}
