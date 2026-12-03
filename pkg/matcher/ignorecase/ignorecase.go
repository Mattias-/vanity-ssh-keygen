package ignorecase

import (
	"bytes"

	"github.com/Mattias-/vanity-ssh-keygen/pkg/keygen"
	"github.com/Mattias-/vanity-ssh-keygen/pkg/matcher/internal/casefold"
)

type matchableKey interface {
	MatchablePubkey() []byte
}

type ignorecaseMatcher struct {
	pattern casefold.Pattern
}

func New() *ignorecaseMatcher {
	return &ignorecaseMatcher{}
}

func (m *ignorecaseMatcher) SetMatchString(matchString string) {
	m.pattern.Set(matchString)
}

func (m *ignorecaseMatcher) Match(s keygen.SSHKey) bool {
	if mk, ok := s.(matchableKey); ok {
		return m.pattern.Contains(mk.MatchablePubkey())
	}
	pubK := s.SSHPubkey()
	if idx := bytes.IndexByte(pubK, ' '); idx >= 0 {
		pubK = pubK[idx+1:]
	}
	if len(pubK) > 0 && pubK[len(pubK)-1] == '\n' {
		pubK = pubK[:len(pubK)-1]
	}
	return m.pattern.Contains(pubK)
}
