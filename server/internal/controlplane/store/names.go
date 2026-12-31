package store

import (
	"errors"

	"github.com/lib/pq"
)

// The schema keeps these names unique. The store answers with one of these
// errors, so the API can say which name is taken (409) and never shows a
// database message.
var (
	// ErrNetworkNameTaken: another network has this name.
	ErrNetworkNameTaken = errors.New("a network with this name exists")
	// ErrNodeNameTaken: another device in the same network has this name.
	ErrNodeNameTaken = errors.New("a device with this name exists in this network")
	// ErrUsernameTaken: another panel user has this name.
	ErrUsernameTaken = errors.New("a user with this name exists")
)

// nameTaken turns a unique violation on the named constraint into taken;
// every other error passes unchanged (a clash of addresses or ports is not
// a name problem).
func nameTaken(err error, constraint string, taken error) error {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == "23505" && pqErr.Constraint == constraint {
		return taken
	}
	return err
}

// knownID reports whether id can name a row at all. A value that is no UUID
// names nothing: lookups answer "not found" for it and do not ask the
// database, which would refuse the value with an error.
func knownID(id string) bool {
	_, err := canonicalID(id)
	return err == nil
}
