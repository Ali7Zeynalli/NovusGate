package totp

import (
	"strings"
	"testing"
	"time"
)

// The secret of the RFC 6238 test vectors ("12345678901234567890") in base32.
const rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

func TestCodeMatchesRFC6238(t *testing.T) {
	// Appendix B, SHA1 column; the RFC prints eight digits, apps show the last six.
	for unix, want := range map[int64]string{
		59:          "287082",
		1111111109:  "081804",
		1111111111:  "050471",
		1234567890:  "005924",
		2000000000:  "279037",
		20000000000: "353130",
	} {
		got, err := Code(rfcSecret, time.Unix(unix, 0))
		if err != nil || got != want {
			t.Errorf("Code at %d = %q, %v; want %q", unix, got, err, want)
		}
	}
}

func TestVerifyAcceptsNeighbouringPeriodsOnly(t *testing.T) {
	now := time.Unix(1111111111, 0)
	for _, d := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		code, _ := Code(rfcSecret, now.Add(d))
		step, ok := Verify(rfcSecret, code, now)
		if !ok || step != Step(now.Add(d)) {
			t.Errorf("code of %v: ok=%v step=%d, want step %d", d, ok, step, Step(now.Add(d)))
		}
	}
	for _, d := range []time.Duration{-60 * time.Second, 60 * time.Second, 10 * time.Minute} {
		code, _ := Code(rfcSecret, now.Add(d))
		if _, ok := Verify(rfcSecret, code, now); ok {
			t.Errorf("a code %v away must be refused", d)
		}
	}
}

func TestVerifyReadsWhatPeopleType(t *testing.T) {
	now := time.Unix(1234567890, 0)
	if _, ok := Verify(rfcSecret, " 005 924 ", now); !ok {
		t.Error("spaces in a code must not matter")
	}
	if _, ok := Verify("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", "005924", now); !ok {
		t.Error("a secret typed in groups and lower case must work")
	}
	for _, bad := range []string{"", "00592", "0059240", "abcdef", "005925"} {
		if _, ok := Verify(rfcSecret, bad, now); ok {
			t.Errorf("code %q must be refused", bad)
		}
	}
	if _, ok := Verify("not base32 !", "005924", now); ok {
		t.Error("a broken secret must refuse every code")
	}
}

func TestNewSecretAndURL(t *testing.T) {
	a, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewSecret()
	if a == b || len(a) != 32 {
		t.Fatalf("secrets must be random 160-bit values in base32: %q %q", a, b)
	}
	if _, err := Code(a, time.Now()); err != nil {
		t.Fatalf("a new secret must give codes: %v", err)
	}
	u := URL("NovusGate", "ali admin", a)
	for _, part := range []string{"otpauth://totp/NovusGate:ali%20admin?", "secret=" + a, "issuer=NovusGate", "digits=6", "period=30", "algorithm=SHA1"} {
		if !strings.Contains(u, part) {
			t.Errorf("URL %q lacks %q", u, part)
		}
	}
}
