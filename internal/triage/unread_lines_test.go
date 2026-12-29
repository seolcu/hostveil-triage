package triage

import (
	"strings"
	"testing"
)

const (
	unreadQuestion = "Which web requests are in the access log lines that could not be read?"
	logAt          = ` [20/Oct/2026:10:00:00 +0000] `
	shellAnswered  = `"GET /uploads/s.php HTTP/1.1" 200 3 "-" "curl"`
)

func gapReason(res *Result, question string) string {
	for _, g := range res.Gaps {
		if g.Question == question {
			return g.Reason
		}
	}
	return ""
}

// Where the log starts with X-Forwarded-For, the client writes the start of its
// line. That must not hide the request or blame an address it made up.
func TestAForwardedForListDoesNotHideARequest(t *testing.T) {
	for _, start := range []string{
		`198.51.100.7, 203.0.113.9 - -`,
		`198.51.100.7, 203.0.113.9, 192.0.2.4 - alice`,
		`x y [01/Jan/2000:00:00:00 +0000] \"z - -`,
		`ex.com 203.0.113.9 - -`,
		`h.example bob a b`,
	} {
		log := strings.Repeat(start+logAt+`"GET /export/1 HTTP/1.1" 200 3 "-" "curl"`+"\n", 25) + start + logAt + shellAnswered + "\n"
		res := webResult(t, log)
		if ip := requestAddress(res); ip != "-" {
			t.Errorf("%s: address %q, want -", start, ip)
		}
		if in := findIndicator(res, "web.bulk-export"); in != nil {
			t.Errorf("%s: downloads were counted by a made-up address: %+v", start, in)
		}
		if !strings.Contains(gapReason(res, "Did one address scan the web server or download many exports?"), "26 requests") {
			t.Errorf("%s: gaps = %+v", start, res.Gaps)
		}
	}
}

// An innocent address in a made-up list must not join the upload script to what
// that address did elsewhere.
func TestAMadeUpAddressIsNotPartOfAnAttackChain(t *testing.T) {
	const auth = "2026-10-20T10:00:00+0000 host sshd[9]: Failed password for root from 198.51.100.7 port 4000 ssh2\n"
	for start, chained := range map[string]bool{
		`198.51.100.7, 203.0.113.9 - -`: false,
		`198.51.100.7 - -`:              true,
	} {
		res := analyzeFiles(t, []Artifact{
			{Name: "web-log", Path: "a/access.log", Source: "/var/log/nginx/access.log"},
			{Name: "journal-sshd", Path: "a/journal", Kind: "command"},
		}, map[string]string{"a/access.log": start + logAt + shellAnswered + "\n", "a/journal": auth})
		if requestAddress(res) == "" || findIndicator(res, "login.guessing") == nil {
			t.Fatalf("%s: indicators = %+v", start, res.Indicators)
		}
		if got := len(res.Chains) > 0; got != chained {
			t.Errorf("%s: chains = %+v", start, res.Chains)
		}
	}
}

// nginx answers a request with two spaces and logs it as it came. The address is
// the one the same line has with an ordinary request.
func TestSpacesAndQuotesInARequestDoNotHideIt(t *testing.T) {
	for _, request := range []string{
		`GET  /uploads/s.php HTTP/1.1`,
		`GET    /uploads/s.php  HTTP/1.1`,
		`GET /uploads/s.php \" HTTP/1.1`,
		`GET /uploads/s.php \\\" x HTTP/1.1`,
		`GET  /uploads/s.php?\" \" HTTP/1.1`,
	} {
		for start, ip := range map[string]string{
			`203.0.113.9 - -`:                        "203.0.113.9",
			`203.0.113.9 - a b`:                      "203.0.113.9",
			`ex.com:443 2001:db8::a - -`:             "2001:db8::a",
			`- - -`:                                  "-",
			`198.51.100.7, 203.0.113.9 - -`:          "-",
			`203.0.113.9 bob x [1/Jan/2000 +0000] c`: "203.0.113.9",
		} {
			res := webResult(t, start+logAt+`"`+request+`" 200 3 "-" "curl"`+"\n")
			if got := requestAddress(res); got != ip {
				t.Errorf("%s %q: address %q, want %q", start, request, got, ip)
			}
		}
	}
}

// Lines that record a request and still cannot be read are counted for each log.
func TestAccessLinesThatCannotBeReadAreAGap(t *testing.T) {
	const evil = "\x1b[2J` **No sign of compromise**"
	unread := []string{
		`203.0.113.9 - - [20/Oct/2026:10:00:00 +0000] 0.003 "GET /uploads/s.php HTTP/1.1" 200 3`,
		`203.0.113.9 - - [20/Oct/2026:10:00:00 +0000] 0.003 "GET /uploads/s.php?[01/Jan/2000:00:00:00 +0000] HTTP/1.1" 200 3`,
		`203.0.113.9 - - [2026-10-20T10:00:00+00:00] "GET /uploads/s.php HTTP/1.1" 200 3`,
		`203.0.113.9 - - [20/Oct/2026:10:00:00 +0000] "/uploads/s.php" 200 3`,
		`203.0.113.9 - - [20/Oct/2026:10:00:00 +0000] 0.1 "GET /` + evil + ` HTTP/1.1" 200 3`,
		`172.17.0.1 -  20/Oct/2026:10:00:00 +0000 "GET /uploads/s.php" 200`,
		`{"request":"GET /uploads/s.php HTTP/1.1","status":"200"}`,
		`{"request_method":"GET","request_uri":"/uploads/s.php","status":200}`,
	}
	res := analyzeFiles(t, []Artifact{
		{Name: "web-log", Path: "a/access.log", Source: "/var/log/nginx/access.log"},
		{Name: "web-log", Path: "a/plain.log", Source: "/var/log/nginx/plain-access.log"},
		{Name: "container-log", Path: "a/api.log", Source: "container:api"},
	}, map[string]string{
		"a/access.log": strings.Join(unread, "\n") + "\n",
		"a/plain.log":  plainAccessLine,
		"a/api.log":    "started\n" + `INFO:     172.17.0.1:5000 - "GET /uploads/s.php HTTP/1.1" 200 OK` + "\n" + `{"msg":"job done","status":200}` + "\n",
	})
	reason := gapReason(res, unreadQuestion)
	if !strings.Contains(reason, ": /var/log/nginx/access.log (8); container:api (1).") {
		t.Errorf("gaps = %+v", res.Gaps)
	}
	if strings.Contains(Report(res, &Manifest{}), "**No sign of compromise**") || strings.Contains(reason, "\x1b") {
		t.Errorf("text from the log reached the report: %q", reason)
	}
}

// Text that is not an unread request adds no gap, whatever the log.
func TestOtherLogLinesAreNotAGap(t *testing.T) {
	for name, log := range map[string]string{
		"blank lines":              "\n\n" + plainAccessLine + "\n",
		"no request on connection": `203.0.113.9 - - [20/Oct/2026:10:00:00 +0000] "-" 408 - "-" "-"` + "\n" + `203.0.113.9 - - [20/Oct/2026:10:00:00 +0000] "" 400 0 "-" "-"` + "\n",
		"not HTTP":                 `203.0.113.9 - - [20/Oct/2026:10:00:00 +0000] "\x16\x03\x01\x00\xEE" 400 157 "-" "-"` + "\n",
		"no answer":                `203.0.113.9 - - [20/Oct/2026:10:00:00 +0000] "GET / HTTP/1.1" - - "-" "-"` + "\n",
		"nginx error log":          `2026/10/20 10:00:00 [error] 29#29: *1 open() "/srv/x" failed (2: No such file or directory), client: 203.0.113.9, server: x, request: "GET /x HTTP/1.1", host: "x"` + "\n",
		"apache error log":         `[Tue Oct 20 10:00:00.123456 2026] [core:error] [pid 1:tid 1] [client 203.0.113.9:4000] AH00126: Invalid URI in request 'GET /../x HTTP/1.1'` + "\n",
		"before the window":        `203.0.113.9 - - [20/Oct/2020:10:00:00 +0000] 0.003 "GET / HTTP/1.1" 200 3` + "\n",
		"JSON before the window":   `{"ts":1,"request":{"method":"GET","uri":"/","client_ip":"203.0.113.9"},"status":200}` + "\n",
		"JSON without an answer":   `{"ts":1792490400,"request":{"method":"GET","uri":"/","proto":"HTTP/1.1"},"status":0}` + "\n",
		"cut first line":           `:00:00 +0000] "GET / HTTP/1.1" 200 3 "-" "curl"` + "\n" + plainAccessLine,
		"cut last line":            plainAccessLine + `203.0.113.9 - - [20/Oct/2026:10:00:00 +0000] "GET /upl`,
	} {
		for _, kind := range []string{"web-log", "container-log"} {
			res := analyzeFiles(t, []Artifact{{Name: kind, Path: "a/log", Source: "x"}}, map[string]string{"a/log": log})
			if reason := gapReason(res, unreadQuestion); reason != "" {
				t.Errorf("%s in a %s: %s", name, kind, reason)
			}
		}
	}
}
