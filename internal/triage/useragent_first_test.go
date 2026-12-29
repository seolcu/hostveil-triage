package triage

import (
	"strings"
	"testing"
)

const twofoldQuestion = "Which requests do the access log lines with two quoted requests record?"

// The field before the status may be the request or the User-Agent, so it is
// judged as main judged it, and the line is named for a person to look at. A
// client writes the Referer, so what follows the status must not hide a request.
func TestARequestAfterTheStatusDoesNotHideTheOneBefore(t *testing.T) {
	for _, line := range []string{
		// A format without the protocol: "%m %U" %>s "%{Referer}i".
		`1.1.1.1 - -` + logAt + `"POST /uploads/x.php" 200 "GET / HTTP/1.1"`,
		`1.1.1.1` + logAt + `"POST /uploads/x.php" 200 "GET / HTTP/1.1" "-"`,
		// A format with the User-Agent first.
		`1.1.1.1` + logAt + `"Mozilla /uploads/x.php" 200 "GET / HTTP/1.1"`,
		`1.1.1.1 - -` + logAt + `"Mozilla /uploads/x.php" 200 "GET / HTTP/1.1"`,
		`1.1.1.1` + logAt + `"Mozilla /uploads/x.php \"" 200 "POST /a HTTP/2.0"`,
	} {
		res := webResult(t, line+"\n")
		if findIndicator(res, "web.script-in-upload-dir") == nil {
			t.Errorf("%s: indicators = %+v", line, res.Indicators)
		}
		if reason := gapReason(res, twofoldQuestion); !strings.HasSuffix(reason, "access.log (1).") {
			t.Errorf("%s: gaps = %+v", line, res.Gaps)
		}
		if gapReason(res, unreadQuestion) != "" {
			t.Errorf("%s: a line that was read is called unread: %+v", line, res.Gaps)
		}
	}
}

// A request with a protocol is one, whatever follows the status, and so is one
// without where no quoted request follows the status.
func TestARequestBeforeTheStatusIsStillRead(t *testing.T) {
	for _, line := range []string{
		`1.1.1.1` + logAt + `"POST /uploads/x.php HTTP/1.1" 200 "GET / HTTP/1.1"`,
		// nginx answers these versions, and httpd a small "http" where it is let.
		`1.1.1.1 - -` + logAt + `"POST /uploads/x.php HTTP/1.10" 200 "GET / HTTP/1.1" "-"`,
		`1.1.1.1 - -` + logAt + `"POST /uploads/x.php HTTP/1.001" 200 "GET / HTTP/1.1" "-"`,
		`1.1.1.1 - -` + logAt + `"POST /uploads/x.php http/1.1" 200 "GET / HTTP/1.1"`,
		`1.1.1.1` + logAt + `"GET  /uploads/x.php  HTTP/1.1 " 200 "GET / HTTP/1.1"`,
		`1.1.1.1 - -` + logAt + `"GET /uploads/x.php" 200 3`,
		`1.1.1.1 - -` + logAt + `"GET /uploads/x.php" 200 3 "GET / HTTP/1.1" "-"`,
		`1.1.1.1 - -` + logAt + `"GET /uploads/x.php" 200 "-" "curl"`,
		`1.1.1.1 - -` + logAt + `"GET /uploads/x.php" 200 "http://h/GET / HTTP/1.1" "-"`,
		`1.1.1.1` + logAt + `"GET /uploads/x.php" 200 "\"GET / HTTP/1.1"`,
		// The quoted field after the status only starts like a request.
		`1.1.1.1 - -` + logAt + `"GET /uploads/x.php" 200 "GET / x" "curl"`,
		`1.1.1.1 - -` + logAt + `"GET /uploads/x.php" 200 "GET /a HTTP/1.1 x" "-"`,
	} {
		res := webResult(t, line+"\n")
		if findIndicator(res, "web.script-in-upload-dir") == nil || gapReason(res, unreadQuestion) != "" || gapReason(res, twofoldQuestion) != "" {
			t.Errorf("%s: indicators = %+v, gaps = %+v", line, res.Indicators, res.Gaps)
		}
	}
}
