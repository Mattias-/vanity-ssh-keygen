package ignorecase

import (
	"testing"
)

type mockSSHKey struct {
	pubkey []byte
}

func (m *mockSSHKey) SSHPubkey() []byte {
	return m.pubkey
}

func (m *mockSSHKey) SSHPrivkey() []byte {
	return nil
}

func (m *mockSSHKey) Generate() {}

func TestIgnoreCaseMatcher(t *testing.T) {
	testCases := []struct {
		name        string
		matchString string
		pubkey      string
		want        bool
	}{
		{
			name:        "uppercase match in pubkey",
			matchString: "abc",
			pubkey:      "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQABC",
			want:        true,
		},
		{
			name:        "lowercase match in pubkey",
			matchString: "abc",
			pubkey:      "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQabc",
			want:        true,
		},
		{
			name:        "no match",
			matchString: "abc",
			pubkey:      "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQXYZ",
			want:        false,
		},
		{
			name:        "mixed-case match string",
			matchString: "VaNiTy",
			pubkey:      "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQvAnItY",
			want:        true,
		},
		{
			name:        "empty pattern matches non-empty pubkey",
			matchString: "",
			pubkey:      "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQXYZ",
			want:        true,
		},
		{
			name:        "empty pattern matches empty pubkey",
			matchString: "",
			pubkey:      "",
			want:        true,
		},
		{
			name:        "oversized pattern",
			matchString: "this-pattern-is-longer-than-pubkey",
			pubkey:      "ssh-rsa AAAA",
			want:        false,
		},
		{
			name:        "partial prefix backtracking",
			matchString: "AbAbC",
			pubkey:      "ssh-rsa aBaBaBc",
			want:        true,
		},
		{
			name:        "partial prefix backtracking no match",
			matchString: "AbAbC",
			pubkey:      "ssh-rsa aBaBaBd",
			want:        false,
		},
		{
			name:        "repeated prefix backtracking",
			matchString: "aaB",
			pubkey:      "ssh-rsa AAAab",
			want:        true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			m := New()
			m.SetMatchString(tc.matchString)
			key := &mockSSHKey{pubkey: []byte(tc.pubkey)}
			if got := m.Match(key); got != tc.want {
				t.Errorf("Match(%q) with pattern %q = %v, want %v", tc.pubkey, tc.matchString, got, tc.want)
			}
		})
	}
}
