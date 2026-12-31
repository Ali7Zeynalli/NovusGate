// Package totp implements time-based one-time passwords (RFC 6238) the way
// authenticator apps use them (Google Authenticator, Microsoft
// Authenticator, Authy, 1Password ...): HMAC-SHA1, six digits, a new code
// every 30 seconds. Only the standard library is used.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// Period is how long one code is valid.
	Period = 30 * time.Second
	// Digits is the length of a code.
	Digits = 6
	// Skew is how many periods before and after now are accepted: clocks of
	// phones and servers differ by some seconds.
	Skew = 1
)

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a fresh 160-bit secret in base32, as apps expect it.
func NewSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return encoding.EncodeToString(b), nil
}

// decode reads a base32 secret; apps show it in groups and lower case.
func decode(secret string) ([]byte, error) {
	clean := strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(secret)))
	clean = strings.TrimRight(clean, "=")
	key, err := encoding.DecodeString(clean)
	if err != nil || len(key) == 0 {
		return nil, fmt.Errorf("the secret is not valid base32")
	}
	return key, nil
}

// Step is the number of the 30-second period t falls in.
func Step(t time.Time) int64 {
	return t.Unix() / int64(Period/time.Second)
}

// codeAt is the code of one period (RFC 4226 dynamic truncation).
func codeAt(key []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", Digits, value%1000000)
}

// Code returns the code for secret at time t.
func Code(secret string, t time.Time) (string, error) {
	key, err := decode(secret)
	if err != nil {
		return "", err
	}
	return codeAt(key, Step(t)), nil
}

// Verify checks code against secret around time t. It returns the period
// the code belongs to, so the caller can refuse a code that was used
// already (a period at or before the last accepted one).
func Verify(secret, code string, t time.Time) (step int64, ok bool) {
	key, err := decode(secret)
	if err != nil {
		return 0, false
	}
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != Digits {
		return 0, false
	}
	now := Step(t)
	for d := int64(-Skew); d <= Skew; d++ {
		if subtle.ConstantTimeCompare([]byte(codeAt(key, now+d)), []byte(code)) == 1 {
			return now + d, true
		}
	}
	return 0, false
}

// URL is the otpauth:// address an app reads from the QR code: which
// service (issuer) and account the secret belongs to.
func URL(issuer, account, secret string) string {
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(Digits))
	q.Set("period", fmt.Sprint(int(Period/time.Second)))
	label := url.PathEscape(issuer + ":" + account)
	return "otpauth://totp/" + label + "?" + q.Encode()
}
