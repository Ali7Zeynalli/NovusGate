package notify

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"math/big"
	"mime"
	"net"
	"net/mail"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/novusgate/novusgate/internal/shared/models"
)

// mailServer is a small SMTP server: enough of the protocol to see what a
// real one would get.
type mailServer struct {
	addr     *net.TCPAddr
	roots    *x509.CertPool
	starttls bool
	auth     string // offered methods
	refuse   string // a command prefix answered with 550

	mu       sync.Mutex
	commands []string
	data     string
	tls      bool
}

func startMailServer(t *testing.T, m *mailServer, direct bool) *mailServer {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	m.roots = x509.NewCertPool()
	m.roots.AddCert(cert)
	conf := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	m.addr = l.Addr().(*net.TCPAddr)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if direct {
				c = tls.Server(c, conf)
				m.tls = true
			}
			go m.serve(c, conf)
		}
	}()
	return m
}

func (m *mailServer) serve(c net.Conn, conf *tls.Config) {
	defer func() { c.Close() }()
	r := bufio.NewReader(c)
	say := func(s string) { io.WriteString(c, s+"\r\n") }
	ask := func(q string) string {
		say("334 " + base64.StdEncoding.EncodeToString([]byte(q)))
		line, _ := r.ReadString('\n')
		b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(line))
		return string(b)
	}
	say("220 test")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		m.mu.Lock()
		m.commands = append(m.commands, line)
		secure := m.tls
		m.mu.Unlock()
		switch {
		case m.refuse != "" && strings.HasPrefix(line, m.refuse):
			say("550 5.7.1 not here")
		case strings.HasPrefix(line, "EHLO"):
			say("250-test")
			if m.starttls && !secure {
				say("250-STARTTLS")
			}
			if m.auth != "" {
				say("250-AUTH " + m.auth)
			}
			say("250 8BITMIME")
		case line == "STARTTLS":
			say("220 go")
			c = tls.Server(c, conf)
			r = bufio.NewReader(c)
			m.mu.Lock()
			m.tls = true
			m.mu.Unlock()
		case line == "AUTH LOGIN":
			user, password := ask("Username:"), ask("Password:")
			m.mu.Lock()
			m.commands = append(m.commands, "LOGIN "+user+" "+password)
			m.mu.Unlock()
			say("235 ok")
		case strings.HasPrefix(line, "AUTH PLAIN "):
			say("235 ok")
		case line == "DATA":
			say("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			m.mu.Lock()
			m.data = b.String()
			m.mu.Unlock()
			say("250 queued")
		case line == "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func (m *mailServer) log() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.Join(m.commands, "\n")
}

func (m *mailServer) target(security, user string) Target {
	return Target{NotificationSettings: models.NotificationSettings{SMTPHost: "127.0.0.1", SMTPPort: m.addr.Port, SMTPSecurity: security,
		SMTPUsername: user, EmailFrom: "vpn@example.com", EmailTo: []string{"a@example.com", "b@example.com"}},
		Secrets: models.NotificationSecrets{SMTPPassword: "p4ss"}}
}

var mailMessage = Message{Kind: NodeOffline, Host: "vpn1.example.com", Time: time.Unix(1700000000, 0),
	Text: "⚠️ NovusGate: node Bakı\r\nBcc: evil@example.com\r\n.\r\n is offline"}

func sendMail(m *mailServer, t Target) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return (&Email{RootCAs: m.roots}).Send(ctx, t, mailMessage)
}

func TestEmailOverStartTLS(t *testing.T) {
	m := startMailServer(t, &mailServer{starttls: true, auth: "LOGIN PLAIN"}, false)
	if err := sendMail(m, m.target("starttls", "bot")); err != nil {
		t.Fatal(err)
	}
	log := m.log()
	plain := "AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00bot\x00p4ss"))
	for _, want := range []string{"EHLO vpn1.example.com", plain, "MAIL FROM:<vpn@example.com>", "RCPT TO:<a@example.com>", "RCPT TO:<b@example.com>"} {
		if !strings.Contains(log, want) {
			t.Errorf("missing %q in\n%s", want, log)
		}
	}
	if strings.Index(log, "STARTTLS") > strings.Index(log, "AUTH") {
		t.Error("the login must come after STARTTLS")
	}
	msg, err := mail.ReadMessage(strings.NewReader(m.data))
	if err != nil {
		t.Fatal(err)
	}
	subject, _ := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	if subject != "NovusGate: node Bakı" {
		t.Errorf("subject = %q", subject)
	}
	if msg.Header.Get("Bcc") != "" || msg.Header.Get("To") != "a@example.com, b@example.com" || msg.Header.Get("Date") == "" ||
		!strings.HasSuffix(msg.Header.Get("Message-Id"), "@example.com>") {
		t.Errorf("headers = %v", msg.Header)
	}
	raw, _ := io.ReadAll(msg.Body)
	body, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(raw), "\r\n", ""))
	if err != nil || !strings.HasPrefix(string(body), mailMessage.Text) || !strings.Contains(string(body), "Server: vpn1.example.com") {
		t.Errorf("body = %q %v", body, err)
	}
}

func TestEmailOverTLSWithLoginOnly(t *testing.T) {
	m := startMailServer(t, &mailServer{auth: "LOGIN XOAUTH2"}, true)
	if err := sendMail(m, m.target("tls", "bot")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(m.log(), "LOGIN bot p4ss") || m.data == "" {
		t.Fatalf("log = %s", m.log())
	}
}

func TestEmailWithoutLogin(t *testing.T) {
	m := startMailServer(t, &mailServer{}, false)
	if err := sendMail(m, m.target("none", "")); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(m.log(), "AUTH") || m.data == "" {
		t.Fatalf("log = %s", m.log())
	}
}

// The password never leaves over an unencrypted or unproven connection.
func TestEmailRefusals(t *testing.T) {
	plain := startMailServer(t, &mailServer{auth: "PLAIN"}, false)
	if err := sendMail(plain, plain.target("starttls", "bot")); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("no STARTTLS = %v", err)
	}
	if err := sendMail(plain, plain.target("none", "bot")); err == nil {
		t.Fatal("a login without encryption must fail")
	}
	if strings.Contains(plain.log(), "AUTH") {
		t.Fatalf("the password was sent: %s", plain.log())
	}

	unknown := startMailServer(t, &mailServer{starttls: true, auth: "PLAIN"}, false)
	unknown.roots = x509.NewCertPool() // a certificate nobody vouches for
	if err := sendMail(unknown, unknown.target("starttls", "bot")); err == nil || strings.Contains(unknown.log(), "AUTH") {
		t.Fatalf("unknown certificate = %v\n%s", err, unknown.log())
	}

	for command, want := range map[string]string{"AUTH": "login refused", "MAIL": "sender refused", "RCPT TO:<b": "recipient b@example.com refused"} {
		m := startMailServer(t, &mailServer{starttls: true, auth: "PLAIN", refuse: command}, false)
		err := sendMail(m, m.target("starttls", "bot"))
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "not here") || strings.Contains(err.Error(), "p4ss") {
			t.Errorf("%s = %v", command, err)
		}
	}
}

// A mail server that accepts and then says nothing ends with the timeout.
func TestEmailSilentServer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	m := &mailServer{addr: l.Addr().(*net.TCPAddr)}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := (&Email{}).Send(ctx, m.target("starttls", "bot"), mailMessage); err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("err = %v after %s", err, time.Since(start))
	}
}

func TestEmailLinkLocalServerIsRefused(t *testing.T) {
	m := &mailServer{addr: &net.TCPAddr{Port: 25}}
	target := m.target("none", "")
	target.SMTPHost = "169.254.169.254"
	if err := (&Email{}).Send(context.Background(), target, mailMessage); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("err = %v", err)
	}
}
