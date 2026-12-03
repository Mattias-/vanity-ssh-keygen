package rsa

import (
	"bytes"
	"crypto/rsa"
	"fmt"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestRSA(t *testing.T) {
	for _, bits := range []int{2048, 4096} {
		t.Run(fmt.Sprintf("%d-bit", bits), func(t *testing.T) {
			r := New(bits)
			r.Generate()

			pub := r.SSHPubkey()
			if len(pub) == 0 {
				t.Fatal("SSHPubkey() returned empty result")
			}

			parsedPub, _, _, _, err := ssh.ParseAuthorizedKey(pub)
			if err != nil {
				t.Fatalf("Failed to parse authorized key: %v", err)
			}
			if parsedPub.Type() != ssh.KeyAlgoRSA {
				t.Errorf("Expected key type %q, got %q", ssh.KeyAlgoRSA, parsedPub.Type())
			}

			priv := r.SSHPrivkey()
			if len(priv) == 0 {
				t.Fatal("SSHPrivkey() returned empty result")
			}

			rawKey, err := ssh.ParseRawPrivateKey(priv)
			if err != nil {
				t.Fatalf("Failed to parse private key: %v", err)
			}

			rsaPriv, ok := rawKey.(*rsa.PrivateKey)
			if !ok {
				t.Fatalf("Expected *rsa.PrivateKey, got %T", rawKey)
			}
			if rsaPriv.N.BitLen() != bits {
				t.Errorf("Expected %d-bit modulus, got %d-bit", bits, rsaPriv.N.BitLen())
			}

			derivedSSHPub, err := ssh.NewPublicKey(&rsaPriv.PublicKey)
			if err != nil {
				t.Fatalf("Failed to create SSH public key from parsed private key: %v", err)
			}
			derivedAuthorized := ssh.MarshalAuthorizedKey(derivedSSHPub)
			if !bytes.Equal(pub, derivedAuthorized) {
				t.Errorf("SSHPubkey() does not match public key derived from SSHPrivkey():\ngot:  %q\nwant: %q", pub, derivedAuthorized)
			}
		})
	}
}

func TestNewInvalidBitsPanics(t *testing.T) {
	for _, bits := range []int{-1, 0, 512, 1024, 2047} {
		t.Run(fmt.Sprintf("%d-bit", bits), func(t *testing.T) {
			defer func() {
				if r := recover(); r == nil {
					t.Errorf("New(%d) did not panic", bits)
				}
			}()
			_ = New(bits)
		})
	}
}

func TestMatchablePubkey(t *testing.T) {
	r := New(2048)
	if got := r.MatchablePubkey(); got != nil {
		t.Errorf("MatchablePubkey() before Generate() = %q, want nil", got)
	}

	r.Generate()
	pub := r.SSHPubkey()
	m := r.MatchablePubkey()

	if len(m) == 0 {
		t.Fatal("MatchablePubkey() returned empty slice")
	}
	if bytes.Contains(m, []byte("ssh-rsa")) {
		t.Errorf("MatchablePubkey() should not contain algorithm prefix: %q", m)
	}
	if bytes.HasPrefix(m, []byte("AAAA")) {
		t.Errorf("MatchablePubkey() should not start with fixed AAAA header: %q", m)
	}
	if bytes.ContainsAny(m, " \n") {
		t.Errorf("MatchablePubkey() should not contain space or newline: %q", m)
	}
	trimmed := bytes.TrimSuffix(pub, []byte("\n"))
	if !bytes.HasSuffix(trimmed, m) {
		t.Errorf("MatchablePubkey() is not a suffix of trimmed SSHPubkey()")
	}
	if len(trimmed)-len(m) != rsaMatchableOffset {
		t.Errorf("Expected skipped prefix length %d, got %d", rsaMatchableOffset, len(trimmed)-len(m))
	}

	// Verify skipped prefix is constant across generated keys.
	prefix1 := append([]byte(nil), trimmed[:rsaMatchableOffset]...)
	r.Generate()
	prefix2 := bytes.TrimSuffix(r.SSHPubkey(), []byte("\n"))[:rsaMatchableOffset]
	if !bytes.Equal(prefix1, prefix2) {
		t.Errorf("Skipped prefix was not constant across keys: %q != %q", prefix1, prefix2)
	}
}
