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

func TestMatchablePubkey(t *testing.T) {
	e := New()
	e.Generate()

	pub := e.SSHPubkey()
	m := e.MatchablePubkey()
	if len(m) != 43 {
		t.Fatalf("MatchablePubkey() length = %d, want 43", len(m))
	}
	if bytes.Contains(m, []byte("ssh-ed25519")) {
		t.Errorf("MatchablePubkey() should not contain algorithm prefix: %q", m)
	}
	if bytes.HasPrefix(m, []byte("AAAA")) {
		t.Errorf("MatchablePubkey() should not start with fixed AAAA header: %q", m)
	}
	if bytes.ContainsAny(m, " \n") {
		t.Errorf("MatchablePubkey() should not contain space or newline: %q", m)
	}
	trimmed := bytes.TrimSuffix(pub, []byte("\n"))
	if !bytes.Equal(m, trimmed[37:]) {
		t.Errorf("MatchablePubkey() = %q, want %q", m, trimmed[37:])
	}

	prefix1 := append([]byte(nil), trimmed[:37]...)
	e.Generate()
	prefix2 := bytes.TrimSuffix(e.SSHPubkey(), []byte("\n"))[:37]
	if !bytes.Equal(prefix1, prefix2) {
		t.Errorf("Skipped prefix was not constant across keys: %q != %q", prefix1, prefix2)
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
