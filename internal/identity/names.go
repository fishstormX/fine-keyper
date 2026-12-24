package identity

import (
	"errors"
	"os/user"
	"regexp"
	"strings"
	"unicode"
)

var ErrInvalidName = errors.New("invalid name: use letters, digits, dot, underscore or dash (1-64)")
var validName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
var fieldName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
var ErrForbidden = errors.New("permission denied")

// Resolve display names only after OS authentication. Authorization and
// audit records continue to use the authenticated UID or Windows SID.
func AccountName(id string) string {
	if id == "" {
		return ""
	}
	u, err := user.Current()
	if err != nil || u.Uid != id {
		u, err = user.LookupId(id)
	}
	if err != nil || u.Username == id || strings.IndexFunc(u.Username, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return ""
	}
	return u.Username
}

func ValidName(s string) bool  { return validName.MatchString(s) }
func ValidField(s string) bool { return fieldName.MatchString(s) }
