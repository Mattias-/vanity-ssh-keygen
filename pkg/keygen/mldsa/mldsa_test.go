package mldsa

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestMLDSA(t *testing.T) {
	tests := []struct {
		name     string
		params   mldsa.Parameters
		wantAlgo string
	}{
		{
			name:     "ML-DSA-44",
			params:   mldsa.MLDSA44(),
			wantAlgo: ssh.KeyAlgoMLDSA44,
		},
		{
			name:     "ML-DSA-65",
			params:   mldsa.MLDSA65(),
			wantAlgo: ssh.KeyAlgoMLDSA65,
		},
		{
			name:     "ML-DSA-87",
			params:   mldsa.MLDSA87(),
			wantAlgo: ssh.KeyAlgoMLDSA87,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := New(tt.params)
			m.Generate()

			pub := m.SSHPubkey()
			if len(pub) == 0 {
				t.Fatal("SSHPubkey() returned empty result")
			}

			// Verify exact match with golang.org/x/crypto/ssh marshaling.
			expectedSSHPub, err := ssh.NewPublicKey(m.privateKey.PublicKey())
			if err != nil {
				t.Fatalf("ssh.NewPublicKey failed: %v", err)
			}
			expectedAuthorized := ssh.MarshalAuthorizedKey(expectedSSHPub)
			if !bytes.Equal(pub, expectedAuthorized) {
				t.Errorf("SSHPubkey() mismatch:\ngot:  %q\nwant: %q", pub, expectedAuthorized)
			}

			parsedPub, _, _, _, err := ssh.ParseAuthorizedKey(pub)
			if err != nil {
				t.Fatalf("Failed to parse authorized key: %v", err)
			}
			if parsedPub.Type() != tt.wantAlgo {
				t.Errorf("Expected key type %q, got %q", tt.wantAlgo, parsedPub.Type())
			}

			priv := m.SSHPrivkey()
			if len(priv) == 0 {
				t.Fatal("SSHPrivkey() returned empty result")
			}

			block, _ := pem.Decode(priv)
			if block == nil {
				t.Fatal("Failed to decode private key PEM block")
			}
			if block.Type != "PRIVATE KEY" {
				t.Errorf("Expected PEM type %q, got %q", "PRIVATE KEY", block.Type)
			}

			parsedKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				t.Fatalf("Failed to parse PKCS#8 private key: %v", err)
			}
			mldsaPriv, ok := parsedKey.(*mldsa.PrivateKey)
			if !ok {
				t.Fatalf("Expected *mldsa.PrivateKey, got %T", parsedKey)
			}
			if !mldsaPriv.Equal(m.privateKey) {
				t.Error("Parsed private key does not match generated private key")
			}

			rawKey, err := ssh.ParseRawPrivateKey(priv)
			if err != nil {
				t.Fatalf("ssh.ParseRawPrivateKey failed: %v", err)
			}
			if !m.privateKey.Equal(rawKey) {
				t.Error("ssh.ParseRawPrivateKey key does not match generated private key")
			}

			matchable := m.MatchablePubkey()
			if len(matchable) == 0 {
				t.Fatal("MatchablePubkey() returned empty slice")
			}
			if bytes.Contains(matchable, []byte(tt.wantAlgo)) {
				t.Errorf("MatchablePubkey() should not contain algorithm prefix %q", tt.wantAlgo)
			}
			if bytes.HasPrefix(matchable, []byte("AAAA")) {
				t.Errorf("MatchablePubkey() should not start with fixed AAAA header: %q", matchable[:min(len(matchable), 16)])
			}
			if bytes.ContainsAny(matchable, " \n") {
				t.Errorf("MatchablePubkey() should not contain space or newline")
			}
			trimmed := bytes.TrimSuffix(pub, []byte("\n"))
			if !bytes.HasSuffix(trimmed, matchable) {
				t.Error("MatchablePubkey() is not a suffix of trimmed SSHPubkey()")
			}

			skippedLen := len(trimmed) - len(matchable)
			prefix1 := append([]byte(nil), trimmed[:skippedLen]...)
			m.Generate()
			prefix2 := bytes.TrimSuffix(m.SSHPubkey(), []byte("\n"))[:skippedLen]
			if !bytes.Equal(prefix1, prefix2) {
				t.Errorf("Skipped prefix was not constant across keys: %q != %q", prefix1, prefix2)
			}
		})
	}
}

func BenchmarkGenerate(b *testing.B) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		b.Run(params.String(), func(b *testing.B) {
			m := New(params)
			for b.Loop() {
				m.Generate()
			}
		})
	}
}

func BenchmarkSSHPubkey(b *testing.B) {
	m := New(mldsa.MLDSA44())
	m.Generate()
	for b.Loop() {
		_ = m.SSHPubkey()
	}
}
