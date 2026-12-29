package otlp

import (
	"compress/gzip"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"

	"github.com/novusgate/novusgate/internal/controlplane/metrics"
)

// Written by the official library (Python opentelemetry-proto) from the same
// numbers and lines, and an answer that took all but 3.
const (
	officialRequest = "0a82020a6d0a1b0a0c736572766963652e6e616d65120b0a096e6f767573676174650a1d0a13736572766963652e696e7374616e63652e696412060a0476706e310a130a09686f73742e6e616d6512060a0476706e310a1a0a0f736572766963652e76657273696f6e12070a05302e372e301290010a0b0a096e6f7675736761746512500a01671208412067617567652e2a410a2b19153bb83493bbf51821000000000000f83f3a170a06646576696365120d0a0b6c6170746f702022c68f220a1219153bb83493bbf518210000000000000000122f0a07635f746f74616c120a4120636f756e7465722e3a180a1219153bb83493bbf518210000000010e91c4110021801"
	officialLogs    = "0af8010a6d0a1b0a0c736572766963652e6e616d65120b0a096e6f767573676174650a1d0a13736572766963652e696e7374616e63652e696412060a0476706e310a130a09686f73742e6e616d6512060a0476706e310a1a0a0f736572766963652e76657273696f6e12070a05302e372e301286010a0b0a096e6f76757367617465125e09153bb83493bbf51810091a04494e464f2a210a1f646576696365206f66666c696e65206e6f64653d226c6170746f7020c68f2232130a046e6f6465120b0a096c6170746f7020c68f32130a076e6574776f726b12080a064f6666696365121709163bb83493bbf51810111a054552524f522a030a0178"
	partialAnswer   = "0a100803120c6f7574206f66206f72646572"
)

func TestEncodeIsWhatTheOfficialLibraryWrites(t *testing.T) {
	g := metrics.Family{Name: "g", Help: "A gauge.", Type: metrics.Gauge}
	g.Add(1.5, "device", `laptop "Ə"`)
	g.Add(0)
	c := metrics.Family{Name: "c_total", Help: "A counter.", Type: metrics.Counter}
	c.Add(473668)
	empty := metrics.Family{Name: "empty", Type: metrics.Gauge}
	got := Encode(Resource{Instance: "vpn1", Version: "0.7.0"}, []metrics.Family{g, empty, c}, time.Unix(0, 1798549867123456789))
	if hex.EncodeToString(got) != officialRequest {
		t.Errorf("got  %x\nwant %s", got, officialRequest)
	}
	// One name that is not UTF-8 must not spoil the whole message.
	bad := metrics.Family{Name: "g", Type: metrics.Gauge}
	bad.Add(1, "device", "a\xffb")
	if got := Encode(Resource{}, []metrics.Family{bad}, time.Now()); !strings.Contains(string(got), "a\uFFFDb") {
		t.Errorf("invalid UTF-8 was sent: %q", got)
	}
}

func TestEncodeLogsIsWhatTheOfficialLibraryWrites(t *testing.T) {
	at := time.Unix(0, 1798549867123456789)
	got := EncodeLogs(Resource{Instance: "vpn1", Version: "0.7.0"}, []Line{
		{Time: at, Text: `device offline node="laptop Ə"`, Attrs: []metrics.Label{{Name: "node", Value: "laptop Ə"}, {Name: "network", Value: "Office"}}},
		{Time: at.Add(1), Level: slog.LevelError, Text: "x"}})
	if hex.EncodeToString(got) != officialLogs {
		t.Errorf("got  %x\nwant %s", got, officialLogs)
	}
	if got := EncodeLogs(Resource{}, []Line{{Text: "a\xffb", Attrs: []metrics.Label{{Name: "k", Value: "c\xff"}}}}); !strings.Contains(string(got), "a\uFFFDb") || strings.Contains(string(got), "\xff") {
		t.Errorf("invalid UTF-8 was sent: %q", got)
	}
}

func TestEndpoint(t *testing.T) {
	for in, want := range map[string]string{
		"https://otlp.example.com":                      "https://otlp.example.com/v1/metrics",
		" https://otlp.example.com/otlp/ ":              "https://otlp.example.com/otlp/v1/metrics",
		"https://otlp.example.com/v1/metrics":           "https://otlp.example.com/v1/metrics",
		"http://10.20.0.3:9090/api/v1/otlp":             "http://10.20.0.3:9090/api/v1/otlp/v1/metrics",
		"http://10.20.0.3:9090/api/v1/otlp/v1/metrics/": "http://10.20.0.3:9090/api/v1/otlp/v1/metrics",
		"https://otlp.example.com/otlp/v1/logs":         "https://otlp.example.com/otlp/v1/metrics", // of the other module
	} {
		if got, err := Metrics.Endpoint(in); err != nil || got != want {
			t.Errorf("%q = %q, %v; want %q", in, got, err, want)
		}
	}
	for in, want := range map[string]string{
		"https://otlp.example.com/otlp":                "https://otlp.example.com/otlp/v1/logs",
		"https://otlp.example.com/otlp/v1/logs/":       "https://otlp.example.com/otlp/v1/logs",
		"https://otlp.example.com/otlp/v1/metrics":     "https://otlp.example.com/otlp/v1/logs", // of the other module
		"http://10.20.0.3:4318":                        "http://10.20.0.3:4318/v1/logs",
		"http://10.20.0.3:3100":                        "http://10.20.0.3:3100/otlp/v1/logs", // Loki, the way its users know it
		"http://10.20.0.3:3100/otlp":                   "http://10.20.0.3:3100/otlp/v1/logs",
		"http://10.20.0.3:3100/loki/api/v1/push":       "http://10.20.0.3:3100/otlp/v1/logs",
		"https://logs.example.com/x/loki/api/v1/push/": "https://logs.example.com/x/otlp/v1/logs",
	} {
		if got, err := Logs.Endpoint(in); err != nil || got != want {
			t.Errorf("logs: %q = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "otlp.example.com", "grpc://otlp.example.com", "http://203.0.113.9:4318", "http://127.0.0.1:4318",
		"https://169.254.169.254", "https://user:pw@otlp.example.com", "https://otlp.example.com/?api-key=x", "https://otlp.example.com/#x"} {
		if got, err := Metrics.Endpoint(bad); err == nil {
			t.Errorf("%q was accepted as %q", bad, got)
		}
	}
}

func TestParseHeaders(t *testing.T) {
	got, err := ParseHeaders("Authorization: Basic abc=\r\n\n api-key=k%2F1 \nAuthorization2=Basic%20xyz==\n")
	want := []Header{{"Authorization", "Basic abc="}, {"api-key", "k/1"}, {"Authorization2", "Basic xyz=="}}
	if err != nil || len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Errorf("got %q, %v", got, err)
	}
	// As services print it for a program's environment, copied with more or
	// less around it.
	for _, in := range []string{`a=1%2C2,b=x%20y==`, `"a=1%2C2,b=x%20y=="`, `OTEL_EXPORTER_OTLP_HEADERS=a=1%2C2,b=x%20y==`,
		`export OTEL_EXPORTER_OTLP_HEADERS="a=1%2C2,b=x%20y=="`, `  OTEL_EXPORTER_OTLP_METRICS_HEADERS: 'a=1%2C2, b=x%20y==,'`, `$env:OTEL_EXPORTER_OTLP_TRACES_HEADERS = "a=1%2C2,b=x%20y=="`} {
		if got, err := ParseHeaders(in); err != nil || len(got) != 2 || got[0] != (Header{"a", "1,2"}) || got[1] != (Header{"b", "x y=="}) {
			t.Errorf("%s = %q, %v", in, got, err)
		}
	}
	if got, err := ParseHeaders(`X-Dims: "a",b=c`); err != nil || len(got) != 1 || got[0] != (Header{"X-Dims", `"a",b=c`}) {
		t.Errorf("a comma in Name: value belongs to the value: %q, %v", got, err)
	}
	for _, bad := range []string{"k=secret-1,secret-1", "k=1,k2=secret-1%zz", `export OTEL_EXPORTER_OTLP_HEADERS="secret-1"`, "secret-1", ": secret-1", "a b: secret-1", "k:", "k: secret-1\x01", "k=secret-1%0d%0aHost%3a x", "k=secret-1%zz",
		"content-type: secret-1", "Host: secret-1", strings.Repeat("k: secret-1\n", 11)} {
		if _, err := ParseHeaders(bad); err == nil || strings.Contains(err.Error(), "secret-1") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestSend(t *testing.T) {
	status, kind, answer, wait := 200, contentType, "", ""
	var got *http.Request
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		z, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Errorf("not gzip: %v", err)
			return
		}
		b, _ := io.ReadAll(z)
		body = string(b)
		w.Header().Set("Content-Type", kind)
		w.Header().Set("Retry-After", wait)
		if status == 302 {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
		io.WriteString(w, answer)
	}))
	defer srv.Close()
	e := &Exporter{loopback: true}
	send := func() string {
		if err := e.Send(context.Background(), Metrics, srv.URL+"/v1/metrics", []Header{{"Authorization", "Bearer key-12345"}}, []byte("message")); err != nil {
			return err.Error()
		}
		return ""
	}
	if err := send(); err != "" || got.Method != "POST" || got.URL.Path != "/v1/metrics" || body != "message" ||
		got.Header.Get("Content-Type") != "application/x-protobuf" || got.Header.Get("Content-Encoding") != "gzip" || got.Header.Get("Authorization") != "Bearer key-12345" {
		t.Errorf("err %q, body %q, request %+v", err, body, got)
	}

	partial, _ := hex.DecodeString(partialAnswer)
	why := func(text string) string { return string(appendString(nil, 2, text)) }
	for _, c := range []struct {
		name         string
		status       int
		kind, answer string
		want         string // "" is success
	}{
		{"some numbers dropped", 200, contentType, string(partial), "3 numbers were not accepted: out of order"},
		{"only a warning", 200, contentType, string(appendBytes(nil, 1, []byte(why("old")))), ""},
		{"any page", 200, "text/html", string(partial), ""},
		{"broken answer", 200, contentType, "\x0a\xff\xff", ""},
		{"wrong key", 401, contentType, why("bad key-12345\n\x00given"), "refused (401): check the key in the headers: bad [key] given"},
		{"a page of someone else", 403, "text/html", why("internal"), "refused (403): check the key in the headers"},
		{"wrong path", 404, "text/plain", "internal", "nothing takes metrics at this address (404): check the address"},
		{"redirect", 302, "", "", "answered 302 Found"},
		{"down", 503, contentType, why(strings.Repeat("x", 300)), "answered 503 Service Unavailable: " + strings.Repeat("x", 200) + "…"},
	} {
		status, kind, answer = c.status, c.kind, c.answer
		if err := send(); err != c.want {
			t.Errorf("%s: %q, want %q", c.name, err, c.want)
		}
	}
	// What the sender of the log must know: whether the same lines may be
	// taken later, how many were not taken, and how long to wait.
	loki := func(text string) string { return "\x12" + string(rune(len(text))) + text }
	for _, c := range []struct {
		name         string
		status       int
		kind, answer string
		wait         string
		want         Refused
	}{
		{"some lines dropped", 200, contentType, string(partial), "", Refused{Final: true, Left: 3, text: "3 log lines were not accepted: out of order"}},
		{"Loki 3.7", 400, "application/octet-stream", loki("entry too far behind"), "", Refused{Final: true, text: "answered 400 Bad Request: entry too far behind"}},
		{"Loki 3.0", 400, "text/plain; charset=utf-8", "entry too far behind\nkey-12345\n", "", Refused{Final: true, text: "answered 400 Bad Request: entry too far behind [key]"}},
		{"too large", 413, "text/html", "internal", "", Refused{Final: true, text: "answered 413 Request Entity Too Large"}},
		{"too many", 429, "text/plain", "slow down", "120", Refused{After: 2 * time.Minute, text: "answered 429 Too Many Requests: slow down"}},
		{"too slow", 408, "", "", "soon", Refused{text: "answered 408 Request Timeout"}},
		{"Loki starts", 503, "application/octet-stream", loki("empty ring"), "-1", Refused{text: "answered 503 Service Unavailable: empty ring"}},
		{"Loki has no disk", 500, "text/plain", "", "", Refused{text: "answered 500 Internal Server Error"}},
		{"wrong key", 401, "text/plain", "no org id", "", Refused{text: "refused (401): check the key in the headers: no org id"}},
		{"wrong path", 404, "text/html", "internal", "", Refused{text: "nothing takes logs at this address (404): check the address; Loki takes them from version 3.0 on, at /otlp/v1/logs"}},
		{"redirect", 302, "", "", "", Refused{text: "answered 302 Found"}},
	} {
		status, kind, answer, wait = c.status, c.kind, c.answer, c.wait
		var got *Refused
		if err := e.Send(context.Background(), Logs, srv.URL+"/v1/logs", []Header{{"api-key", "key-12345"}}, nil); !errors.As(err, &got) || *got != c.want {
			t.Errorf("logs, %s: %+v, want %+v", c.name, err, c.want)
		}
	}
	status, kind, answer, wait = 204, "", "", ""
	if err := e.Send(context.Background(), Logs, srv.URL+"/v1/logs", nil, nil); err != nil {
		t.Errorf("an empty answer is a yes: %v", err)
	}
	status, kind, answer = 200, contentType, ""
	slow, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	silent := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-slow.Done(); time.Sleep(50 * time.Millisecond) }))
	defer silent.Close()
	if err := e.Send(slow, Metrics, silent.URL, nil, nil); err == nil || !strings.HasPrefix(err.Error(), "no answer in time") {
		t.Errorf("a silent service: %v", err)
	}
	// The port of a collector for gRPC greets with an HTTP/2 frame, which is
	// read before the request is written or after it.
	for _, before := range []bool{true, false} {
		grpc, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := grpc.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			if !before {
				io.CopyN(io.Discard, c, 10)
			}
			c.Write([]byte("\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x05\x00\x00\x40\x00"))
			io.CopyN(io.Discard, c, 10)
		}()
		ctx := context.Background()
		if before {
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { time.Sleep(50 * time.Millisecond) }})
		}
		if err := e.Send(ctx, Logs, "http://"+grpc.Addr().String(), nil, nil); err == nil || !strings.HasPrefix(err.Error(), "the address does not answer in HTTP") {
			t.Errorf("the gRPC port, greeting before the request %v: %v", before, err)
		}
		grpc.Close()
	}
	if err := (&Exporter{}).Send(context.Background(), Logs, srv.URL, nil, nil); err == nil {
		t.Error("sent to the server itself")
	}
	srv.Close()
	if err := send(); !strings.HasPrefix(err, "not reachable: ") || strings.Contains(err, "/v1/metrics") {
		t.Errorf("unreachable: %q", err)
	}
}
