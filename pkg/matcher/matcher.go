package matcher

import (
	"fmt"
	"sync"
	"unicode/utf8"

	"github.com/Mattias-/vanity-ssh-keygen/pkg/keygen"
)

type Matcher interface {
	SetMatchString(string)
	Match(keygen.SSHKey) bool
}

type Factory func() Matcher

type namedMatcher struct {
	name    string
	factory Factory
}

var (
	matchersMu sync.RWMutex
	matchers   = []namedMatcher{}
)

func RegisterMatcher(name string, f Factory) {
	if f == nil {
		return
	}
	matchersMu.Lock()
	defer matchersMu.Unlock()
	matchers = append(matchers, namedMatcher{name: name, factory: f})
}

func Names() []string {
	matchersMu.RLock()
	defer matchersMu.RUnlock()
	names := make([]string, 0, len(matchers))
	for _, k := range matchers {
		names = append(names, k.name)
	}
	return names
}

func Get(name string) (Matcher, bool) {
	matchersMu.RLock()
	var f Factory
	for _, m := range matchers {
		if m.name == name {
			f = m.factory
			break
		}
	}
	matchersMu.RUnlock()
	if f == nil {
		return nil, false
	}
	return f(), true
}

func isValidBase64Byte(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '+' || b == '/' || b == '='
}

// ValidateMatchString verifies that every byte of s is a valid standard Base64
// character (A-Z, a-z, 0-9, +, /, =).
func ValidateMatchString(s string) error {
	for i := 0; i < len(s); i++ {
		if !isValidBase64Byte(s[i]) {
			r, _ := utf8.DecodeRuneInString(s[i:])
			return fmt.Errorf("invalid character %q at byte %d in match string: only standard Base64 characters (A-Z, a-z, 0-9, +, /, =) are allowed", r, i)
		}
	}
	return nil
}
