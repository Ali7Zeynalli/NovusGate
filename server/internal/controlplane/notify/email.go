package notify

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Email sends through the user's mail server (SMTP).
type Email struct {
	RootCAs *x509.CertPool // nil: the system's
}

// Send delivers one mail to every recipient. The login is sent only over an
// encrypted connection, and STARTTLS is required, not tried: a server that
// does not offer it is an error.
func (e *Email) Send(ctx context.Context, t Target, m Message) error {
	if err := e.send(ctx, t, m); err != nil {
		return fmt.Errorf("email: %w", err)
	}
	return nil
}

func (e *Email) send(ctx context.Context, t Target, m Message) error {
	if t.SMTPUsername != "" && t.SMTPSecurity == "none" {
		return errors.New("a login needs an encrypted connection")
	}
	raw, err := dialer(refuseAddr).DialContext(ctx, "tcp", net.JoinHostPort(t.SMTPHost, strconv.Itoa(t.SMTPPort)))
	if err != nil {
		return fmt.Errorf("mail server unreachable: %w", err)
	}
	defer raw.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()

	tlsConfig := &tls.Config{ServerName: t.SMTPHost, RootCAs: e.RootCAs, MinVersion: tls.VersionTLS12}
	conn := raw
	if t.SMTPSecurity == "tls" {
		conn = tls.Client(raw, tlsConfig)
	}
	c, err := smtp.NewClient(conn, t.SMTPHost)
	if err != nil {
		return fmt.Errorf("no mail server answered (is the port and the encryption right?): %w", err)
	}
	defer c.Close()
	if strings.Contains(m.Host, ".") { // a full name; otherwise "localhost"
		if err := c.Hello(m.Host); err != nil {
			return err
		}
	}
	if t.SMTPSecurity == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("the mail server does not offer STARTTLS; choose TLS (port 465) or another port")
		}
		if err := c.StartTLS(tlsConfig); err != nil {
			return fmt.Errorf("STARTTLS: %w", err)
		}
	}
	if t.SMTPUsername != "" {
		ok, methods := c.Extension("AUTH")
		if !ok {
			return errors.New("the mail server does not accept a login on this port")
		}
		if err := c.Auth(chooseAuth(methods, t)); err != nil {
			return fmt.Errorf("login refused: %w", err)
		}
	}
	if err := c.Mail(t.EmailFrom); err != nil {
		return fmt.Errorf("sender refused: %w", err)
	}
	for _, to := range t.EmailTo {
		if err := c.Rcpt(to); err != nil {
			return fmt.Errorf("recipient %s refused: %w", to, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(render(t, m)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("mail refused: %w", err)
	}
	// The server has the mail now; a failed goodbye changes nothing.
	_ = c.Quit()
	return nil
}

func chooseAuth(methods string, t Target) smtp.Auth {
	for _, m := range strings.Fields(methods) {
		if strings.EqualFold(m, "PLAIN") {
			return smtp.PlainAuth("", t.SMTPUsername, t.Secrets.SMTPPassword, t.SMTPHost)
		}
	}
	return &loginAuth{user: t.SMTPUsername, password: t.Secrets.SMTPPassword}
}

// loginAuth is AUTH LOGIN, the only method some servers (Microsoft 365)
// offer; net/smtp does not have it.
type loginAuth struct {
	user, password string
	step           int
}

func (a *loginAuth) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS {
		return "", nil, errors.New("unencrypted connection")
	}
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.step++
	switch a.step { // the server asks for the user name, then the password
	case 1:
		return []byte(a.user), nil
	case 2:
		return []byte(a.password), nil
	}
	return nil, errors.New("unexpected question from the mail server")
}

// subject is the message's first line without its leading sign.
func subject(text string) string {
	line := text
	if i := strings.IndexAny(text, "\r\n"); i >= 0 {
		line = text[:i]
	}
	line = strings.TrimLeftFunc(line, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	if r := []rune(line); len(r) > 150 {
		line = string(r[:149]) + "…"
	}
	return line
}

// render builds the mail. The body is base64 and the subject an encoded
// word, so a device name cannot add a header or end the mail.
func render(t Target, m Message) []byte {
	var id [12]byte
	_, _ = rand.Read(id[:])
	domain := t.EmailFrom[strings.LastIndex(t.EmailFrom, "@")+1:]
	body := m.Text + "\r\n\r\n--\r\nServer: " + m.Host + "\r\nTime: " + m.Time.UTC().Format("2006-01-02 15:04 UTC") +
		"\r\nSent by NovusGate. Change what is sent under Settings > System > Notifications.\r\n"
	var b strings.Builder
	for _, h := range [][2]string{
		{"From", "NovusGate <" + t.EmailFrom + ">"},
		{"To", strings.Join(t.EmailTo, ", ")},
		{"Subject", mime.BEncoding.Encode("utf-8", subject(m.Text))},
		{"Date", m.Time.Format(time.RFC1123Z)},
		{"Message-ID", "<" + hex.EncodeToString(id[:]) + "@" + domain + ">"},
		{"Auto-Submitted", "auto-generated"},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "base64"},
	} {
		b.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	b.WriteString("\r\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(body))
	for len(encoded) > 76 {
		b.WriteString(encoded[:76] + "\r\n")
		encoded = encoded[76:]
	}
	b.WriteString(encoded + "\r\n")
	return []byte(b.String())
}
