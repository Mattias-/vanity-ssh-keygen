package ignorecaseed25519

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

const ed25519Prefix = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" // 37 bytes (indices 0..36)

func TestIgnoreCaseEd25519Matcher(t *testing.T) {
	if len(ed25519Prefix) != ed25519VariableStart {
		t.Fatalf("expected prefix length %d, got %d", ed25519VariableStart, len(ed25519Prefix))
	}

	testCases := []struct {
		name        string
		matchString string
		pubkey      string
		want        bool
	}{
		{
			name:        "uppercase match at index 37",
			matchString: "abc",
			pubkey:      ed25519Prefix + "ABC",
			want:        true,
		},
		{
			name:        "lowercase match at index 37",
			matchString: "abc",
			pubkey:      ed25519Prefix + "abc",
			want:        true,
		},
		{
			name:        "no match",
			matchString: "abc",
			pubkey:      ed25519Prefix + "XYZ",
			want:        false,
		},
		{
			name:        "mixed-case match string",
			matchString: "VaNiTy",
			pubkey:      ed25519Prefix + "0123vAnItY4567\n",
			want:        true,
		},
		{
			name:        "boundary index 36 not matched",
			matchString: "Iabc",
			pubkey:      ed25519Prefix + "abc", // index 36 is 'I', index 37..39 is "abc"
			want:        false,
		},
		{
			name:        "boundary index 37 matched",
			matchString: "abc",
			pubkey:      ed25519Prefix + "abc", // index 37..39 is "abc"
			want:        true,
		},
		{
			name:        "pattern only in fixed header ignored",
			matchString: "AAAAI",
			pubkey:      ed25519Prefix + "XYZ123\n",
			want:        false,
		},
		{
			name:        "pubkey shorter than 37 bytes",
			matchString: "a",
			pubkey:      ed25519Prefix[:36],
			want:        false,
		},
		{
			name:        "pubkey shorter than 37 bytes with empty pattern",
			matchString: "",
			pubkey:      ed25519Prefix[:36],
			want:        false,
		},
		{
			name:        "pubkey exactly 37 bytes with empty pattern",
			matchString: "",
			pubkey:      ed25519Prefix,
			want:        true,
		},
		{
			name:        "pubkey exactly 37 bytes with non-empty pattern",
			matchString: "a",
			pubkey:      ed25519Prefix,
			want:        false,
		},
		{
			name:        "empty pattern on full key",
			matchString: "",
			pubkey:      ed25519Prefix + "XYZ123\n",
			want:        true,
		},
		{
			name:        "oversized pattern longer than variable section",
			matchString: "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH",
			pubkey:      ed25519Prefix + "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG\n", // 43 variable bytes + \n = 81 bytes
			want:        false,
		},
		{
			name:        "trailing newline excluded from scan",
			matchString: "xyz\n",
			pubkey:      ed25519Prefix + "xyz\n",
			want:        false,
		},
		{
			name:        "match right before trailing newline",
			matchString: "XyZ",
			pubkey:      ed25519Prefix + "123xYz\n",
			want:        true,
		},
		{
			name:        "partial prefix backtracking",
			matchString: "AbAbC",
			pubkey:      ed25519Prefix + "aBaBaBc\n",
			want:        true,
		},
		{
			name:        "partial prefix backtracking repeated char",
			matchString: "aaB",
			pubkey:      ed25519Prefix + "AAAab\n",
			want:        true,
		},
		{
			name:        "non-ed25519 RSA key returns false",
			matchString: "abc",
			pubkey:      "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQABC1234567890\n",
			want:        false,
		},
		{
			name:        "non-ed25519 ML-DSA key returns false",
			matchString: "abc",
			pubkey:      "ssh-mldsa65 AAAAC3NzaC1tbGRzYTY1AAAAIABC1234567890\n",
			want:        false,
		},
		{
			name:        "non-ed25519 key returns false even with empty pattern",
			matchString: "",
			pubkey:      "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQABC1234567890\n",
			want:        false,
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

func BenchmarkMatcherMatch(b *testing.B) {
	m := New()
	m.SetMatchString("abcdef")
	key := &mockSSHKey{pubkey: []byte(ed25519Prefix + "0123456789zyxwvutsrqponmlkjihgfedcba0123456\n")}
	b.ReportAllocs()
	for b.Loop() {
		_ = m.Match(key)
	}
}
