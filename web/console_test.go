package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func newTestServer(t *testing.T) *webServer {
	t.Helper()
	return &webServer{state: defaultState()}
}

func doGet(t *testing.T, srv http.Handler, target string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func doPost(t *testing.T, srv http.Handler, target string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func TestConsoleHomeCSSAndSecurityHeaders(t *testing.T) {
	srv := newTestServer(t)

	rec := doGet(t, srv, "/")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rec.Code)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{"script-src 'none'", "style-src 'self'", "base-uri 'none'", "form-action 'self'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q missing %q", csp, want)
		}
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}

	body := rec.Body.String()
	for _, want := range []string{
		"Legatus — Local Operator Console",
		"ERRORS DETECTED",
		"nexum",
		"concordia",
		"speculum",
		"fari",
		`<link rel="stylesheet" href="/style.css">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET / body missing %q", want)
		}
	}
	if strings.Contains(body, "<script") {
		t.Errorf("pure-Fari web console must emit zero <script> tags")
	}

	cssRec := doGet(t, srv, "/style.css")
	if cssRec.Code != http.StatusOK {
		t.Fatalf("GET /style.css status = %d, want 200", cssRec.Code)
	}
	if ct := cssRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/css") {
		t.Errorf("GET /style.css Content-Type = %q, want text/css", ct)
	}
	cssBody := cssRec.Body.String()
	for _, want := range []string{"--bg-page: #f6f8fa;", ".report-card {", "@media (max-width: 720px)"} {
		if !strings.Contains(cssBody, want) {
			t.Errorf("/style.css missing %q", want)
		}
	}
}

func TestConsoleFiltersTriageAndXSSEscaping(t *testing.T) {
	srv := newTestServer(t)

	// Verify status filter routes isolate matching reports.
	errPage := doGet(t, srv, "/?filter=error").Body.String()
	if !strings.Contains(errPage, "speculum") || strings.Contains(errPage, "fixtures/01-nexum-ok.json") {
		t.Fatalf("filter=error did not isolate error reports")
	}

	// Ingest a new report containing raw XSS payload and confirm strict escaping.
	xss := `<script>alert("xss")</script>`
	addRec := doPost(t, srv, "/reports/add", url.Values{
		"project": {"vestigium"},
		"summary": {"Checked " + xss},
		"source":  {"reports/vestigium.json"},
		"filter":  {"all"},
	})
	if addRec.Code != http.StatusSeeOther || addRec.Header().Get("Location") != "/?filter=all" {
		t.Fatalf("POST /reports/add = %d loc=%q", addRec.Code, addRec.Header().Get("Location"))
	}

	home := doGet(t, srv, "/").Body.String()
	if strings.Contains(home, xss) {
		t.Fatalf("rendered HTML contains unescaped XSS payload")
	}
	if !strings.Contains(home, "&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;") {
		t.Fatalf("expected escaped XSS text in rendered report summary")
	}

	// Resolve seeded speculum error (#3) to OK and verify fleet status transitions to ATTENTION NEEDED.
	resRec := doPost(t, srv, "/reports/resolve", url.Values{"id": {"3"}, "filter": {"all"}})
	if resRec.Code != http.StatusSeeOther {
		t.Fatalf("POST /reports/resolve = %d, want 303", resRec.Code)
	}
	home = doGet(t, srv, "/").Body.String()
	if !strings.Contains(home, "ATTENTION NEEDED") {
		t.Fatalf("expected fleet status ATTENTION NEEDED after resolving error #3")
	}

	// Switch dedupe policy to last.
	polRec := doPost(t, srv, "/policy/set", url.Values{"policy": {"last"}, "filter": {"duplicate"}})
	if polRec.Code != http.StatusSeeOther || polRec.Header().Get("Location") != "/?filter=duplicate" {
		t.Fatalf("POST /policy/set = %d loc=%q", polRec.Code, polRec.Header().Get("Location"))
	}
	dupPage := doGet(t, srv, "/?filter=duplicate").Body.String()
	if !strings.Contains(dupPage, "Policy: last") || !strings.Contains(dupPage, "04-nexum-collision.json") {
		t.Fatalf("dedupe policy update or duplicate filter not reflected")
	}

	// Acknowledge report #1 and clear acknowledged reports.
	ackRec := doPost(t, srv, "/reports/ack", url.Values{"id": {"1"}, "filter": {"open"}})
	if ackRec.Code != http.StatusSeeOther || ackRec.Header().Get("Location") != "/?filter=open" {
		t.Fatalf("POST /reports/ack = %d loc=%q", ackRec.Code, ackRec.Header().Get("Location"))
	}
	clrRec := doPost(t, srv, "/reports/clear-acked", url.Values{"filter": {"all"}})
	if clrRec.Code != http.StatusSeeOther {
		t.Fatalf("POST /reports/clear-acked = %d, want 303", clrRec.Code)
	}
	home = doGet(t, srv, "/").Body.String()
	if strings.Contains(home, "fixtures/01-nexum-ok.json") {
		t.Fatalf("acknowledged report #1 was not cleared")
	}
}

func TestConsoleInvalidInputsAndPersistence(t *testing.T) {
	dataPath := filepath.Join(t.TempDir(), "console-state.json")
	srv := &webServer{state: defaultState(), dataPath: dataPath}

	rec := doGet(t, srv, "/invalid")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "fixtures/06-invalid-report.json") {
		t.Fatalf("GET /invalid = %d, missing seeded invalid input", rec.Code)
	}

	addRec := doPost(t, srv, "/invalid/add", url.Values{
		"source":  {"bad/07-malformed.json"},
		"message": {"trailing garbage after JSON object"},
	})
	if addRec.Code != http.StatusSeeOther || addRec.Header().Get("Location") != "/invalid" {
		t.Fatalf("POST /invalid/add = %d loc=%q", addRec.Code, addRec.Header().Get("Location"))
	}

	// Dismiss #1 and clear dismissed.
	if r := doPost(t, srv, "/invalid/dismiss", url.Values{"id": {"1"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("POST /invalid/dismiss = %d", r.Code)
	}
	if r := doPost(t, srv, "/invalid/clear", nil); r.Code != http.StatusSeeOther {
		t.Fatalf("POST /invalid/clear = %d", r.Code)
	}

	// Reload from persisted JSON file into a fresh webServer instance.
	reloaded := &webServer{state: defaultState(), dataPath: dataPath}
	if err := reloaded.loadLocked(); err != nil {
		t.Fatalf("loadLocked persisted state: %v", err)
	}
	invBody := doGet(t, reloaded, "/invalid").Body.String()
	if strings.Contains(invBody, "fixtures/06-invalid-report.json") {
		t.Fatalf("cleared invalid input reappeared after reload")
	}
	if !strings.Contains(invBody, "bad/07-malformed.json") {
		t.Fatalf("persisted invalid input missing after reload")
	}
}

func TestFaricWebReproducibility(t *testing.T) {
	faricPath := filepath.Join("..", "..", "fari", "bin", "faric")
	if _, err := os.Stat(faricPath); err != nil {
		if looked, lookErr := exec.LookPath("faric"); lookErr == nil {
			faricPath = looked
		} else {
			t.Skip("faric compiler not present in PATH or ../../fari/bin/faric")
		}
	}

	for _, file := range []string{"theme.fari", "console.fari"} {
		cmd := exec.Command(faricPath, "check", file)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("faric check %s failed: %v\n%s", file, err, out)
		}
	}

	compiled, err := exec.Command(faricPath, "web", "console.fari").Output()
	if err != nil {
		t.Fatalf("faric web console.fari failed: %v", err)
	}
	onDisk, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	if !bytes.Equal(compiled, onDisk) {
		t.Fatalf("web/main.go is out of sync with faric web console.fari")
	}
}
