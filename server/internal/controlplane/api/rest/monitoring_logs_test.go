package rest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/novusgate/novusgate/internal/controlplane/firewall"
	"github.com/novusgate/novusgate/internal/controlplane/logs"
	"github.com/novusgate/novusgate/internal/controlplane/otlp"
	"github.com/novusgate/novusgate/internal/controlplane/store"
)

// copiedLog gives s a queue that copies the server's log, as main does.
func copiedLog(t *testing.T, s *Server) *logs.Queue {
	t.Helper()
	captureLogs(t)
	q := logs.New()
	slog.SetDefault(slog.New(q.Handler(slog.Default().Handler())))
	s.SetLogs(q)
	return q
}

// written returns the lines since the last call that start with one of the
// words, without the rest of the server's log.
func written(q *logs.Queue, words ...string) (out []string) {
	batch, _ := q.Take(time.Now())
	for _, l := range batch {
		for _, w := range words {
			if strings.HasPrefix(l.Text, w+" ") {
				out = append(out, l.Text)
			}
		}
	}
	return out
}

func TestLogSettings(t *testing.T) {
	s, _, _ := newMonitoringServer(t)
	put := func(body string) *httptest.ResponseRecorder { return callAs(t, s, "PUT", settings, body, true) }
	for body, code := range map[string]string{
		`{"logs_enabled":true}`:                  "logs_url_required",
		`{"logs_enabled":true,"logs_url":"  "}`:  "logs_url_required",
		`{"logs_url":"http://203.0.113.9:3100"}`: "invalid_logs_url",
		`{"logs_url":"https://127.0.0.1"}`:       "invalid_logs_url",
		`{"logs_headers":"just-a-key"}`:          "invalid_logs_headers",
		`{"logs_headers":"Host: just-a-key"}`:    "invalid_logs_headers",
	} {
		if rec := put(body); rec.Code != 400 || !strings.Contains(rec.Body.String(), code) || strings.Contains(rec.Body.String(), "just-a-key") {
			t.Errorf("%s: %d %s", body, rec.Code, rec.Body)
		}
	}
	rec := callAs(t, s, "POST", "/api/v1/monitoring/logs/test", "", true)
	wantCode(t, "a test without an address", 400, "logs_url_required", rec.Code, rec.Body.String())

	rec = put(`{"logs_enabled":true,"logs_url":"http://10.66.0.3:3100","logs_headers":"X-Scope-OrgID: key-12345"}`)
	got := monitoring(t, rec)
	if !got.LogsEnabled || got.OTLPEnabled || got.PrometheusEnabled || got.LogsURL != "http://10.66.0.3:3100/otlp/v1/logs" || !got.LogsHeadersSet ||
		strings.Join(got.LogsHeaderNames, ",") != "X-Scope-OrgID" || got.OTLPHeadersSet || got.OTLPURL != "" {
		t.Errorf("saved = %+v", got)
	}
	if strings.Contains(rec.Body.String(), "key-12345") {
		t.Errorf("the key was returned: %s", rec.Body)
	}
	assertMatchesSpec(t, s, "PUT", settings, rec)

	// The two modules that send keep their keys apart, and each key goes to
	// the service it was entered for.
	got = monitoring(t, put(`{"logs_enabled":true,"logs_url":"http://10.66.0.3:3100/otlp/v1/logs","otlp_url":"https://otlp.example.com","otlp_headers":"api-key: k"}`))
	if strings.Join(got.LogsHeaderNames, ",") != "X-Scope-OrgID" || strings.Join(got.OTLPHeaderNames, ",") != "api-key" {
		t.Errorf("headers of the numbers saved: %+v", got)
	}
	for _, other := range []string{"https://evil.example", "https://otlp.example.com"} {
		rec = put(`{"logs_enabled":true,"logs_url":"` + other + `","otlp_url":"https://otlp.example.com"}`)
		wantCode(t, other+" gets the key", 400, "logs_headers_required", rec.Code, rec.Body.String())
	}
	got = monitoring(t, put(`{"logs_url":"https://other.example","logs_headers":"","otlp_url":"https://otlp.example.com"}`))
	if got.LogsHeadersSet || len(got.LogsHeaderNames) != 0 || !got.OTLPHeadersSet {
		t.Errorf("headers of the log removed: %+v", got)
	}
}

// logServiceStub is the other side in the tests below.
type logServiceStub struct {
	sent     int
	to       string
	with     []otlp.Header
	message  string
	answer   error
	deadline time.Duration
	during   func(context.Context)
}

func (l *logServiceStub) take(t *testing.T) func(context.Context, otlp.Signal, string, []otlp.Header, []byte) error {
	return func(ctx context.Context, signal otlp.Signal, url string, h []otlp.Header, m []byte) error {
		if signal != otlp.Logs {
			t.Errorf("the log goes out as %+v", signal)
		}
		until, _ := ctx.Deadline()
		l.sent, l.to, l.with, l.message, l.deadline = l.sent+1, url, h, string(m), time.Until(until)
		if l.during != nil {
			l.during(ctx)
		}
		return l.answer
	}
}

// inOrder tells whether the texts stand in the message one after the other.
func inOrder(message string, texts ...string) bool {
	for _, text := range texts {
		i := strings.Index(message, text)
		if i < 0 {
			return false
		}
		message = message[i+len(text):]
	}
	return true
}

func newLogServer(t *testing.T) (*Server, *logServiceStub, *time.Time) {
	t.Helper()
	s, _, _ := newMonitoringServer(t)
	copiedLog(t, s)
	now := time.Now()
	metricsNow = func() time.Time { return now }
	origSend, origName := sendOTLP, serverName
	t.Cleanup(func() { sendOTLP, serverName = origSend, origName })
	serverName = func() string { return "vpn1" }
	service := &logServiceStub{}
	sendOTLP = service.take(t)
	return s, service, &now
}

const (
	logsOn  = `{"logs_enabled":true,"logs_url":"http://10.66.0.3:3100"}`
	logsOff = `{"logs_url":"http://10.66.0.3:3100"}`
	logTest = "/api/v1/monitoring/logs/test"
	// testLine is the whole text: the line about the request has some of it.
	testLine = "test line from the NovusGate panel"
)

func TestLogIsSentOnlyWhenOn(t *testing.T) {
	s, service, _ := newLogServer(t)
	ctx := context.Background()
	put := func(body string) MonitoringResponse { return monitoring(t, callAs(t, s, "PUT", settings, body, true)) }

	slog.Info("line-1")
	if s.logTick(ctx); service.sent != 0 {
		t.Fatal("sent although it is off")
	}
	slog.Info("line-2")
	if n, _ := s.logs.Waiting(); n != 0 {
		t.Errorf("%d lines are kept although the module is off", n)
	}
	put(`{"logs_url":"http://10.66.0.3:3100","logs_headers":"X-Scope-OrgID: vpn"}`)
	slog.Info("line-3")
	if s.logTick(ctx); service.sent != 0 {
		t.Fatal("sent although only the address is saved")
	}
	// The test works before the module is switched on, and sends nothing else.
	if rec := callAs(t, s, "POST", logTest, "", true); rec.Code != 200 || service.sent != 1 ||
		!strings.Contains(service.message, testLine+" user=contract-user") || strings.Contains(service.message, "line-") {
		t.Errorf("test of a module that is off: %d %s, sent %q", rec.Code, rec.Body, service.message)
	}
	// Right after a start it is not known yet that the module is off: lines
	// wait, and the test must not take them along.
	copiedLog(t, s)
	slog.Info("line-3b")
	if rec := callAs(t, s, "POST", logTest, "", true); rec.Code != 200 || strings.Contains(service.message, "line-") {
		t.Errorf("test after a start: %d %s, sent %q", rec.Code, rec.Body, service.message)
	}
	put(logsOn)
	slog.Info("line-4")
	slog.Debug("line-5")
	slog.Warn("line-6", "node", "laptop-01")
	if !s.logTick(ctx) || service.sent != 3 || service.to != "http://10.66.0.3:3100/otlp/v1/logs" || len(service.with) != 1 || service.with[0] != (otlp.Header{Name: "X-Scope-OrgID", Value: "vpn"}) {
		t.Errorf("sent %d times to %q with %q", service.sent, service.to, service.with)
	}
	if m := service.message; !inOrder(m, "vpn1", "change what=", "line-4", "line-6 node=laptop-01") || strings.Contains(m, "line-1") || strings.Contains(m, "line-2") || strings.Contains(m, "line-3") || strings.Contains(m, "line-5") {
		t.Errorf("message = %q", m)
	}
	if got := monitoring(t, callAs(t, s, "GET", settings, "", true)); got.LogsLastSentAt == nil || got.LogsLastFailure != "" || got.LogsWaiting != 0 || got.LogsLost != 0 {
		t.Errorf("after sending: %+v", got)
	}
	if s.logTick(ctx) || service.sent != 3 {
		t.Error("a message without lines was sent")
	}
	// Saving something else leaves the waiting lines alone, off drops them.
	slog.Info("line-7")
	if got := put(`{"device_metrics":true,"logs_enabled":true,"logs_url":"http://10.66.0.3:3100"}`); got.LogsWaiting == 0 || got.LogsLastSentAt == nil {
		t.Errorf("saved without a change of the log: %+v", got)
	}
	if got := put(logsOff); got.LogsWaiting != 0 {
		t.Errorf("switched off: %+v", got)
	}
	put(logsOn)
	if s.logTick(ctx); strings.Contains(service.message, "line-7") {
		t.Errorf("a line from before the switch: %q", service.message)
	}
}

func TestLogLinesSurviveAnOutage(t *testing.T) {
	s, service, now := newLogServer(t)
	ctx := context.Background()
	put := func(body string) MonitoringResponse { return monitoring(t, callAs(t, s, "PUT", settings, body, true)) }
	show := func() MonitoringResponse { return monitoring(t, callAs(t, s, "GET", settings, "", true)) }
	put(logsOn)
	written(s.logs) // the change itself

	slog.Info("line-1")
	service.answer = errors.New("not reachable: connection refused")
	if s.logTick(ctx) || service.sent != 1 {
		t.Fatalf("sent %d times", service.sent)
	}
	slog.Info("line-2")
	got := show()
	if got.LogsLastFailure != "not reachable: connection refused" || got.LogsLastFailedAt == nil || got.LogsLastSentAt != nil || got.LogsWaiting != 3 || got.LogsLost != 0 {
		t.Errorf("during an outage: %+v", got) // both lines and the one about the failure
	}
	*now = now.Add(logsPause - time.Second)
	if s.logTick(ctx); service.sent != 1 {
		t.Error("no pause after a failure")
	}
	// Loki that starts, a wrong key, a wrong address: the lines wait, however
	// long the service asks for, within limits.
	for _, c := range []struct {
		answer *otlp.Refused
		pause  time.Duration
	}{
		{&otlp.Refused{}, logsPause},
		{&otlp.Refused{After: time.Second}, logsPause},
		{&otlp.Refused{After: 5 * time.Minute}, 5 * time.Minute},
		{&otlp.Refused{After: 24 * time.Hour}, logsMaxPause},
	} {
		*now = now.Add(logsMaxPause)
		before := service.sent
		service.answer = c.answer
		s.logTick(ctx)
		*now = now.Add(c.pause - time.Second)
		if s.logTick(ctx); service.sent != before+1 {
			t.Errorf("%+v: sent %d times", c.answer, service.sent-before)
		}
		*now = now.Add(time.Second)
		if s.logTick(ctx); service.sent != before+2 {
			t.Errorf("%+v: not sent after %v", c.answer, c.pause)
		}
	}
	if got := show(); got.LogsWaiting != 3 || got.LogsLost != 0 {
		t.Errorf("after some tries: %+v", got)
	}

	*now = now.Add(logsMaxPause)
	service.answer = nil
	if !s.logTick(ctx) || !inOrder(service.message, "line-1", "log lines not sent to the monitoring service", "line-2") || strings.Count(service.message, "line-1") != 1 {
		t.Errorf("after the outage: %q", service.message)
	}
	if s.logTick(ctx); !strings.Contains(service.message, "log lines are sent to the monitoring service again") {
		t.Errorf("the end of the outage is not in the log: %q", service.message)
	}
	if got := show(); got.LogsLastFailure != "" || got.LogsLastSentAt == nil || got.LogsWaiting != 0 {
		t.Errorf("after the outage: %+v", got)
	}

	// Lines the service will never take do not come back.
	*now = now.Add(time.Second)
	slog.Info("line-3")
	slog.Info("line-4")
	service.answer = &otlp.Refused{Final: true}
	s.logTick(ctx)
	if got := show(); got.LogsLost != 2 || got.LogsWaiting != 1 { // the line about the failure
		t.Errorf("a message that was refused for good: %+v", got)
	}
	*now = now.Add(logsPause)
	slog.Info("line-5")
	slog.Info("line-6")
	service.answer = &otlp.Refused{Final: true, Left: 1}
	if s.logTick(ctx); strings.Contains(service.message, "line-3") || !strings.Contains(service.message, "line-6") {
		t.Errorf("after it: %q", service.message)
	}
	if got := show(); got.LogsLost != 3 || got.LogsWaiting != 0 {
		t.Errorf("a message that was taken in part: %+v", got)
	}

	// Another service: the lines go there, nothing of the old one is shown.
	slog.Info("line-7")
	if got := put(`{"logs_enabled":true,"logs_url":"http://10.66.0.4:3100"}`); got.LogsLost != 0 || got.LogsLastFailure != "" || got.LogsWaiting != 1 {
		t.Errorf("a new address shows the old one's numbers: %+v", got)
	}
	service.answer = nil
	if !s.logTick(ctx) || service.to != "http://10.66.0.4:3100/otlp/v1/logs" || !strings.Contains(service.message, "line-7") {
		t.Errorf("no pause for a new address: %q to %s", service.message, service.to)
	}

	// Nothing is sent without headers that cannot be opened, and nothing lost.
	before := service.sent
	slog.Info("line-8")
	s.logs.Take(*now)
	slog.Info("line-9")
	if err := s.sendLines(ctx, store.MonitoringService{URL: "https://logs.example.com/v1/logs", HeadersLost: true}); !errors.Is(err, errHeadersLost) || service.sent != before {
		t.Errorf("sent without the headers: %v", err)
	}
	if n, lost := s.logs.Waiting(); n < 1 || lost != 0 {
		t.Errorf("%d lines wait, %d lost", n, lost)
	}
}

func TestLogTestLine(t *testing.T) {
	s, service, now := newLogServer(t)
	ctx := context.Background()
	monitoring(t, callAs(t, s, "PUT", settings, logsOn, true))
	written(s.logs)
	test := func() *httptest.ResponseRecorder { return callAs(t, s, "POST", logTest, "", true) }

	// It is the last line, and does not wait for the end of a pause.
	slog.Info("line-1")
	service.answer = &otlp.Refused{}
	s.logTick(ctx)
	if rec := test(); rec.Code != 502 || !strings.Contains(rec.Body.String(), "logs_failed") || service.sent != 2 {
		t.Errorf("failed test: %d %s", rec.Code, rec.Body)
	}
	service.answer = nil
	if rec := test(); rec.Code != 200 || !inOrder(service.message, "line-1", testLine, testLine) {
		t.Errorf("test: %d %s, sent %q", rec.Code, rec.Body, service.message)
	}
	written(s.logs)
	slog.Info("line-2")
	if !s.logTick(ctx) || !strings.Contains(service.message, "line-2") {
		t.Error("a test that worked must end the pause")
	}

	// More lines wait than one message holds: it follows with the last one.
	long := strings.Repeat("x", 7000)
	for i := range 100 {
		slog.Info(fmt.Sprintf("long-%02d", i), "text", long)
	}
	if rec := test(); rec.Code != 200 || strings.Contains(service.message, testLine) || !strings.Contains(service.message, "long-00") {
		t.Errorf("first message: %d %s", rec.Code, rec.Body)
	}
	for s.logTick(ctx) {
	}
	if !inOrder(service.message, "long-99", testLine) {
		t.Error("the test line did not follow")
	}

	// One message at a time: a test waits for the one that is under way, and
	// both end before the API's own write timeout.
	slog.Info("line-3")
	*now = now.Add(time.Hour)
	done := make(chan string)
	service.during = func(context.Context) {
		service.during = nil
		go func() { test(); done <- service.message }()
		select {
		case <-done:
			t.Error("two messages at the same time")
			go func() { done <- "" }()
		case <-time.After(300 * time.Millisecond):
		}
		service.answer = &otlp.Refused{} // to the first one
	}
	s.logTick(ctx)
	service.answer = nil
	if m := <-done; !inOrder(m, "line-3", testLine) {
		t.Errorf("the test after a message that failed: %q", m)
	}
	if service.deadline <= 0 || 2*service.deadline > 13*time.Second {
		t.Errorf("a message may take %v", service.deadline)
	}

	// A closed browser does not cut it off.
	gone, closeBrowser := context.WithCancel(ctx)
	var cut error
	service.during = func(ctx context.Context) { closeBrowser(); cut = ctx.Err() }
	s.handleTestLogs(httptest.NewRecorder(), httptest.NewRequest("POST", logTest, nil).WithContext(gone))
	if cut != nil {
		t.Errorf("test with a closed browser: %v", cut)
	}
}

// How the server stopped is in the log service too.
func TestLogEndsWithTheLastLines(t *testing.T) {
	s, service, _ := newLogServer(t)
	monitoring(t, callAs(t, s, "PUT", settings, logsOn, true))
	slog.Info("Server stopped")
	var cut error
	service.during = func(ctx context.Context) { cut = ctx.Err() }
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if s.RunLogPush(ctx); service.sent != 1 || !strings.Contains(service.message, "Server stopped") || cut != nil {
		t.Errorf("sent %d, %v: %q", service.sent, cut, service.message)
	}
}

// Who logged in, who failed, what was changed: in the server's own log, and
// so in the log service.
func TestLogTellsLoginsAndChanges(t *testing.T) {
	s, seed, _ := newMonitoringServer(t)
	q := copiedLog(t, s)
	now := twoFactorClock(t)
	const from = "ip=198.51.100.200"
	is := func(what string, got []string, want ...string) {
		t.Helper()
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s:\n%s\nwant:\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	words := []string{"login", "change"}

	login(t, s, "contract-user", "contract-pw-1", "")
	is("login", written(q, words...), "login user=contract-user "+from)
	login(t, s, "contract-user", "wrong-pw", "")
	is("wrong password", written(q, words...), "login failed user=contract-user "+from+" status=401")
	login(t, s, "my-password-1", "x", "") // typed into the wrong field
	is("a name no user has", written(q, words...), "login failed user=unknown "+from+" status=401")

	// The password without the code is no failure yet: the code comes next.
	secret, _ := enableTwoFactor(t, s, adminToken, "contract-pw-1", *now)
	written(q)
	login(t, s, "contract-user", "contract-pw-1", "")
	is("first step", written(q, words...))
	login(t, s, "contract-user", "contract-pw-1", "000000")
	is("wrong code", written(q, words...), "login failed user=contract-user "+from+" status=401")
	*now = now.Add(30 * time.Second)
	login(t, s, "contract-user", "contract-pw-1", codeAt(t, secret, *now))
	is("second step", written(q, words...), "login user=contract-user "+from)

	const who = " user=contract-user " + from
	node := "/api/v1/nodes/" + seed.node.ID
	if rec := callAs(t, s, "PUT", node, `{"name":"contract-new-name"}`, true); rec.Code != 200 {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	is("a change", written(q, words...), `change what="`+routeSummary("PUT", "/api/v1/nodes/{id}")+`"`+who+
		` action="PUT /api/v1/nodes/{id}" path=`+node+" status=200")
	callAs(t, s, "GET", "/api/v1/networks", "", true)
	callAs(t, s, "POST", "/api/v1/networks", `{`, true)
	is("reads and changes that failed", written(q, words...))

	// VPN rules have entries of their own in the audit log.
	const rules, rule = "/api/v1/firewall/vpn/rules", `{"name":"contract rule","source_type":"any","dest_type":"any","action":"accept","protocol":"all","enabled":true}`
	var made struct{ ID string }
	rec := callAs(t, s, "POST", rules, rule, true)
	if json.Unmarshal(rec.Body.Bytes(), &made); rec.Code != 201 || made.ID == "" {
		t.Fatalf("rule: %d %s", rec.Code, rec.Body)
	}
	of := who + " action=vpn_rule_%s rule_id=" + made.ID + ` rule_name="contract rule"`
	is("a new rule", written(q, words...), `change what="VPN rule created"`+fmt.Sprintf(of, "created"))
	callAs(t, s, "PUT", rules+"/"+made.ID, rule, true)
	is("a rule changed", written(q, words...), `change what="VPN rule changed"`+fmt.Sprintf(of, "updated"))
	callAs(t, s, "DELETE", rules+"/"+made.ID, "", true)
	is("a rule deleted", written(q, words...), `change what="VPN rule deleted"`+fmt.Sprintf(of, "deleted"))

	engine, _ := newEngineServer(t, firewall.ModeNft)
	written(q)
	callAs(t, engine, "POST", "/api/v1/firewall/vpn/apply", "", true)
	is("rules applied", written(q, words...), `change what="VPN rules applied again" user=engine-admin `+from+" action=vpn_rules_applied")
}

// Every change has words of its own in the log, not only its route.
func TestEveryChangeHasWords(t *testing.T) {
	for _, op := range docOps {
		if op.Method == "GET" {
			continue
		}
		words := routeSummary(op.Method, op.Path)
		t.Logf("%-6s %-55s %s", op.Method, op.Path, words)
		if len(words) < 6 || len(words) > 100 || strings.ContainsAny(words, "()") {
			t.Errorf("%s %s: %q", op.Method, op.Path, words)
		}
	}
	if got := routeSummary("POST", "/nowhere"); got != "" {
		t.Errorf("an unknown route is called %q", got)
	}
}
