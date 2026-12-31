package rest

import (
	"strings"
	"testing"
)

func TestCleanName(t *testing.T) {
	for raw, want := range map[string]string{
		"Office":                 "Office",
		"  Branch Berlin ":       "Branch Berlin",
		"Büro Köln":              "Büro Köln",
		strings.Repeat("x", 100): strings.Repeat("x", 100),
	} {
		got, ok := cleanName(raw)
		if !ok || got != want {
			t.Errorf("cleanName(%q) = %q, %v; want %q, true", raw, got, ok, want)
		}
	}
	for _, raw := range []string{"", "   ", "\t\n", "a\nb", "a\x00b", strings.Repeat("x", 101), strings.Repeat("ə", 101)} {
		if got, ok := cleanName(raw); ok {
			t.Errorf("cleanName(%q) = %q, true; want refused", raw, got)
		}
	}
	// The limit counts characters, not bytes.
	if _, ok := cleanName(strings.Repeat("ə", 100)); !ok {
		t.Error("100 two-byte characters must be accepted")
	}
}

func TestPasswordProblem(t *testing.T) {
	for password, want := range map[string]string{
		"":                      "password_too_short",
		"123":                   "password_too_short",
		"1234567":               "password_too_short",
		"12345678":              "",
		"şifrəm12":              "",
		strings.Repeat("a", 72): "",
		strings.Repeat("a", 73): "password_too_long",
		strings.Repeat("ə", 37): "password_too_long", // 74 bytes
	} {
		if code, _ := passwordProblem(password); code != want {
			t.Errorf("passwordProblem(%d bytes) = %q, want %q", len(password), code, want)
		}
	}
}
