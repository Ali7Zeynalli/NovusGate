package otlp

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/novusgate/novusgate/internal/controlplane/notify"
)

const (
	contentType = "application/x-protobuf"
	maxHeaders  = 10
)

// Signal is what a module sends: numbers, or lines of the log. Each has its
// own path at the service and its own words in an error.
type Signal struct{ path, name, unit string }

var (
	Metrics = Signal{"/v1/metrics", "metrics", "numbers"}
	Logs    = Signal{"/v1/logs", "logs", "log lines"}
)

// String is what is sent, in words.
func (s Signal) String() string { return s.unit }

// Endpoint checks the address a user enters and completes it: most services
// give the address without the path every program adds. It holds no secret
// (those belong into the headers), so the panel can show it.
func (s Signal) Endpoint(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if err := notify.ValidateURL(raw); err != nil {
		return "", err
	}
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("the address must have no ? and no #; keys belong into the headers")
	}
	path := strings.TrimRight(u.Path, "/")
	for _, other := range []Signal{Metrics, Logs} { // copied from the other module
		path = strings.TrimSuffix(path, other.path)
	}
	if s == Logs {
		// Loki takes OpenTelemetry below /otlp. Its users know the address
		// with nothing but the port, or the one for Loki's own protocol.
		if base, ok := strings.CutSuffix(path, "/loki/api/v1/push"); ok || path == "" && u.Port() == "3100" {
			path = base + "/otlp"
		}
	}
	u.Path, u.RawPath = path+s.path, ""
	return u.String(), nil
}

// Header is one header of the request, usually the key of the service.
type Header struct{ Name, Value string }

// ours are set by the request itself.
var ours = map[string]bool{"Host": true, "Content-Type": true, "Content-Length": true, "Content-Encoding": true,
	"Transfer-Encoding": true, "Connection": true, "Accept-Encoding": true}

// variable is the name services print in front of the headers, with whatever
// was copied before it ("export ", "- ").
var variable = regexp.MustCompile(`^.*\bOTEL_EXPORTER_OTLP_([A-Z]+_)?HEADERS\s*[=:]\s*`)

// ParseHeaders reads one header per line as "Name: value". A line may also be
// what services print for OTEL_EXPORTER_OTLP_HEADERS: "Name=value" with %20
// for a space, several of them separated by commas.
func ParseHeaders(text string) ([]Header, error) {
	var out []Header
	for i, line := range strings.Split(text, "\n") {
		line = unquote(strings.TrimSpace(variable.ReplaceAllString(line, "")))
		headers := []string{line}
		if at := strings.IndexAny(line, ":="); at >= 0 && line[at] == '=' {
			headers = strings.Split(line, ",")
		}
		for _, text := range headers {
			if text = strings.TrimSpace(text); text == "" {
				continue
			}
			h, err := parseHeader(text)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", i+1, err)
			}
			out = append(out, h)
		}
	}
	if len(out) > maxHeaders {
		return nil, fmt.Errorf("at most %d headers", maxHeaders)
	}
	return out, nil
}

func unquote(s string) string {
	if n := len(s); n > 1 && (s[0] == '"' || s[0] == '\'') && s[n-1] == s[0] {
		return s[1 : n-1]
	}
	return s
}

// parseHeader reads one header. An error never repeats the text: it may hold
// a key.
func parseHeader(text string) (Header, error) {
	wrong := errors.New("must be Name: value, without special characters")
	at := strings.IndexAny(text, ":=")
	if at < 1 {
		return Header{}, wrong
	}
	name, value := strings.TrimSpace(text[:at]), strings.TrimSpace(text[at+1:])
	if text[at] == '=' {
		v, err := url.PathUnescape(value)
		if err != nil {
			return Header{}, wrong
		}
		value = strings.TrimSpace(v)
	}
	if value == "" || len(value) > 4096 || strings.IndexFunc(value, func(r rune) bool { return r < ' ' || r > '~' }) >= 0 ||
		len(name) > 128 || strings.IndexFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	}) >= 0 {
		return Header{}, wrong
	}
	if ours[http.CanonicalHeaderKey(name)] {
		return Header{}, fmt.Errorf("NovusGate sets %s itself", http.CanonicalHeaderKey(name))
	}
	return Header{name, value}, nil
}

// Refused is an answer that takes a message not at all, or not all of it.
type Refused struct {
	Final bool          // the same message would be refused again
	Left  int           // what was not taken of a message that was
	After time.Duration // how long the service asks to wait, 0 if it does not
	text  string
}

func (r *Refused) Error() string { return r.text }

// Exporter sends encoded messages.
type Exporter struct {
	loopback bool // tests listen on 127.0.0.1
}

// Send posts one message, once.
func (e *Exporter) Send(ctx context.Context, s Signal, endpoint string, headers []Header, message []byte) error {
	u, client, err := notify.Outbound(endpoint, e.loopback)
	if err != nil {
		return err
	}
	var body bytes.Buffer
	z := gzip.NewWriter(&body)
	z.Write(message)
	z.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), &body)
	if err != nil {
		return errors.New("invalid address")
	}
	req.Header.Set("User-Agent", "NovusGate")
	for _, h := range headers {
		req.Header.Set(h.Name, h.Value)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := client.Do(req)
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("no answer in time: check the address and that a firewall lets the server out")
	}
	if err != nil {
		why := notify.WithoutURL(err)
		// The greeting of a gRPC port, read after the request was written or
		// before it; Go has no words of its own for the second.
		if strings.Contains(why, "malformed HTTP response") || strings.Contains(why, "readLoopPeekFailLocked: %!w(<nil>)") {
			return errors.New("the address does not answer in HTTP: a collector usually takes HTTP on port 4318, 4317 is for gRPC")
		}
		return fmt.Errorf("not reachable: %s", why)
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	numbers, texts := map[int]uint64{}, map[int][]byte{}
	// Only an answer in the protocol's own form is looked into; any other
	// page behind the address is nobody's business here. Loki 3.7 gives this
	// form no name of its own, Loki 3.0 answers in plain text.
	switch kind, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";"); {
	case kind == contentType, s == Logs && kind == "application/octet-stream":
		numbers, texts = fields(answer)
	case s == Logs && kind == "text/plain":
		texts[2] = answer
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		r := s.refusal(resp.StatusCode, reason(texts[2], headers)) // google.rpc.Status
		if after, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && after > 0 {
			r.After = time.Duration(after) * time.Second
		}
		return r
	}
	if texts[1] != nil { // partial_success: taken, but not all of it
		numbers, texts = fields(texts[1])
		if n := int(numbers[1]); n > 0 {
			return &Refused{Final: true, Left: n, text: fmt.Sprintf("%d %s were not accepted%s", n, s.unit, reason(texts[2], headers))}
		}
	}
	return nil
}

func (s Signal) refusal(status int, why string) *Refused {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return &Refused{text: fmt.Sprintf("refused (%d): check the key in the headers%s", status, why)}
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		check := "check the address"
		if s == Logs {
			check += "; Loki takes them from version 3.0 on, at /otlp/v1/logs"
		}
		return &Refused{text: fmt.Sprintf("nothing takes %s at this address (%d): %s%s", s.name, status, check, why)}
	}
	return &Refused{
		// Another 4xx is about the message; the rest is about the moment.
		Final: status >= 400 && status < 500 && status != http.StatusRequestTimeout && status != http.StatusTooManyRequests,
		text:  fmt.Sprintf("answered %d %s%s", status, http.StatusText(status), why),
	}
}

// reason is the service's own explanation, short, on one line and without
// the values of our headers.
func reason(text []byte, headers []Header) string {
	s := strings.ToValidUTF8(string(text), "")
	for _, h := range headers {
		s = strings.ReplaceAll(s, h.Value, "[key]")
		if _, key, ok := strings.Cut(h.Value, " "); ok && key != "" { // "Bearer <key>"
			s = strings.ReplaceAll(s, key, "[key]")
		}
	}
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
	if s == "" {
		return ""
	}
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "…"
	}
	return ": " + s
}
