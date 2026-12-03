package ignorecase

import (
	"github.com/Mattias-/vanity-ssh-keygen/pkg/keygen"
	"github.com/Mattias-/vanity-ssh-keygen/pkg/matcher/internal/casefold"
)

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
	return m.pattern.Contains(s.SSHPubkey())
}
