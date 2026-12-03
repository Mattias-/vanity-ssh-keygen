package ed25519

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestEd25519(t *testing.T) {
	e := New()
	e.Generate()

	pub := e.SSHPubkey()
	if len(pub) == 0 {
		t.Fatal("SSHPubkey() returned empty result")
	}

	parsedPub, _, _, _, err := ssh.ParseAuthorizedKey(pub)
	if err != nil {
		t.Fatalf("Failed to parse authorized key: %v", err)
	}
	if parsedPub.Type() != ssh.KeyAlgoED25519 {
		t.Errorf("Expected key type %q, got %q", ssh.KeyAlgoED25519, parsedPub.Type())
	}

	priv := e.SSHPrivkey()
	if len(priv) == 0 {
		t.Fatal("SSHPrivkey() returned empty result")
	}

	rawKey, err := ssh.ParseRawPrivateKey(priv)
	if err != nil {
		t.Fatalf("Failed to parse private key: %v", err)
	}

	parsedPriv, ok := rawKey.(*ed25519.PrivateKey)
	if !ok {
		t.Fatalf("Expected *ed25519.PrivateKey, got %T", rawKey)
	}
	if !e.privateKey.Equal(*parsedPriv) {
		t.Error("Parsed private key does not match generated private key")
	}

	derivedSSHPub, err := ssh.NewPublicKey(parsedPriv.Public())
	if err != nil {
		t.Fatalf("Failed to create SSH public key from parsed private key: %v", err)
	}
	derivedAuthorized := ssh.MarshalAuthorizedKey(derivedSSHPub)
	if !bytes.Equal(pub, derivedAuthorized) {
		t.Errorf("SSHPubkey() does not match public key derived from SSHPrivkey():\ngot:  %q\nwant: %q", pub, derivedAuthorized)
	}

	signer, err := ssh.ParsePrivateKey(priv)
	if err != nil {
		t.Fatalf("ssh.ParsePrivateKey failed: %v", err)
	}
	if !bytes.Equal(parsedPub.Marshal(), signer.PublicKey().Marshal()) {
		t.Error("Parsed SSHPubkey() does not match signer public key from SSHPrivkey()")
	}
}

func BenchmarkSSHPubkey(b *testing.B) {
	e := New()
	e.Generate()
	for i := 0; i < b.N; i++ {
		_ = e.SSHPubkey()
	}
}

func BenchmarkGenerate(b *testing.B) {
	e := New()
	for i := 0; i < b.N; i++ {
		e.Generate()
	}
}
