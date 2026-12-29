package triage

import "testing"

// A format that puts the User-Agent and the status before the request lets the
// client write what reads as a request.
func TestAUserAgentBeforeTheStatusIsNotARequest(t *testing.T) {
	for _, line := range []string{
		`1.1.1.1` + logAt + `"Mozilla /uploads/x.php" 200 "GET / HTTP/1.1"`,
		`1.1.1.1` + logAt + `"Mozilla/5.0 (X11; /uploads/x.php)" 200 "GET / HTTP/1.1" "-"`,
		`1.1.1.1 - -` + logAt + `"Mozilla /uploads/x.php" 200 "GET / HTTP/1.1"`,
		`1.1.1.1` + logAt + `"Mozilla \" /uploads/x.php" 200 "POST /a HTTP/2.0"`,
	} {
		res := webResult(t, line+"\n")
		if in := findIndicator(res, "web.script-in-upload-dir"); in != nil {
			t.Errorf("%s: %+v", line, in)
		}
		if gapReason(res, unreadQuestion) == "" {
			t.Errorf("%s: gaps = %+v", line, res.Gaps)
		}
	}
}

// A request with a protocol is one, whatever follows the status, and so is one
// without where no quoted request follows the status.
func TestARequestBeforeTheStatusIsStillRead(t *testing.T) {
	for _, line := range []string{
		`1.1.1.1` + logAt + `"GET /uploads/x.php HTTP/1.1" 200 "GET / HTTP/1.1"`,
		`1.1.1.1 - -` + logAt + `"GET /uploads/x.php HTTP/1.1" 200 "GET / HTTP/1.1"`,
		`1.1.1.1` + logAt + `"GET  /uploads/x.php  HTTP/1.1 " 200 "GET / HTTP/1.1"`,
		`1.1.1.1 - -` + logAt + `"GET /uploads/x.php" 200 3`,
		`1.1.1.1 - -` + logAt + `"GET /uploads/x.php" 200 3 "GET / HTTP/1.1" "-"`,
		`1.1.1.1 - -` + logAt + `"GET /uploads/x.php" 200 "-" "curl"`,
		`1.1.1.1 - -` + logAt + `"GET /uploads/x.php" 200 "http://h/GET / HTTP/1.1" "-"`,
		`1.1.1.1` + logAt + `"GET /uploads/x.php" 200 "\"GET / HTTP/1.1"`,
	} {
		res := webResult(t, line+"\n")
		if findIndicator(res, "web.script-in-upload-dir") == nil || gapReason(res, unreadQuestion) != "" {
			t.Errorf("%s: indicators = %+v, gaps = %+v", line, res.Indicators, res.Gaps)
		}
	}
}
