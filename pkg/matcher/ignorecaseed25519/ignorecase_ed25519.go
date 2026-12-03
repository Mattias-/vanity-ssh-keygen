package ignorecaseed25519

import (
	"bytes"

	"github.com/Mattias-/vanity-ssh-keygen/pkg/keygen"
	"github.com/Mattias-/vanity-ssh-keygen/pkg/matcher/internal/casefold"
)

// ed25519VariableStart is the index where the variable key bytes begin in an
// OpenSSH ed25519 public key ("ssh-ed25519 " + 25 constant base64 header chars).
const ed25519VariableStart = 37

var ed25519KeyPrefix = []byte("ssh-ed25519 ")

type ignorecaseEd25519Matcher struct {
	pattern casefold.Pattern
}

func New() *ignorecaseEd25519Matcher {
	return &ignorecaseEd25519Matcher{}
}

func (m *ignorecaseEd25519Matcher) SetMatchString(matchString string) {
	m.pattern.Set(matchString)
}

func (m *ignorecaseEd25519Matcher) Match(s keygen.SSHKey) bool {
	pubK := s.SSHPubkey()
	if len(pubK) < ed25519VariableStart || !bytes.HasPrefix(pubK, ed25519KeyPrefix) {
		return false
	}
	end := len(pubK)
	if end > ed25519VariableStart && pubK[end-1] == '\n' {
		end--
	}
	// The public key is 81 bytes long ("ssh-ed25519 " + 68 base64 bytes + "\n").
	// The variable base64 part starts at index 37; trailing '\n' is excluded.
	return m.pattern.Contains(pubK[ed25519VariableStart:end])
}
