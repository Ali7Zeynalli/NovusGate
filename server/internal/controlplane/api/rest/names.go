package rest

import (
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Rules for the names and passwords people type into the panel. They are
// checked here, before the database is asked: a bad value gets a 400 that
// says what is wrong, not a database error.
const (
	maxNameLen     = 100 // networks, devices and user names, in characters
	minPasswordLen = 8   // characters
	maxPasswordLen = 72  // bytes: bcrypt reads no further
)

// cleanName trims a name and reports whether it can be used: one to
// maxNameLen characters, none of them a control character (a line break in a
// name breaks lists and logs).
func cleanName(raw string) (string, bool) {
	name := strings.TrimSpace(raw)
	if name == "" || utf8.RuneCountInString(name) > maxNameLen {
		return "", false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return name, true
}

// nameError answers 400 for a name cleanName refused; what is "network",
// "device" or "user".
func nameError(w http.ResponseWriter, what string) {
	errorWithCode(w, http.StatusBadRequest, "invalid_name",
		"the "+what+" name must be 1 to 100 characters, with no line breaks")
}

// passwordProblem returns the error code and message for a password that
// cannot be used, or two empty strings.
func passwordProblem(password string) (code, message string) {
	switch {
	case utf8.RuneCountInString(password) < minPasswordLen:
		return "password_too_short", "the password must be at least 8 characters"
	case len(password) > maxPasswordLen:
		return "password_too_long", "the password must be at most 72 bytes"
	}
	return "", ""
}
