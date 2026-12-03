package mldsa44ed25519

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestMLDSA44ED25519(t *testing.T) {
	k := New()
	k.Generate()

	pub := k.SSHPubkey()
	if len(pub) == 0 {
		t.Fatal("SSHPubkey() returned empty result")
	}

	if !strings.HasPrefix(string(pub), keyAlgo+" ") {
		t.Fatalf("SSHPubkey() missing expected prefix %q: %q", keyAlgo+" ", pub[:min(len(pub), 40)])
	}
	if pub[len(pub)-1] != '\n' {
		t.Fatal("SSHPubkey() missing trailing newline")
	}

	b64Part := strings.TrimSuffix(strings.TrimPrefix(string(pub), keyAlgo+" "), "\n")
	rawPub, err := base64.StdEncoding.DecodeString(b64Part)
	if err != nil {
		t.Fatalf("Failed to base64 decode public key: %v", err)
	}

	var parsedPub struct {
		Algo string
		Key  []byte
	}
	if err := ssh.Unmarshal(rawPub, &parsedPub); err != nil {
		t.Fatalf("Failed to unmarshal public key wire format: %v", err)
	}
	if parsedPub.Algo != keyAlgo {
		t.Errorf("Expected algo %q, got %q", keyAlgo, parsedPub.Algo)
	}
	if len(parsedPub.Key) != pubKeySize {
		t.Errorf("Expected composite public key length %d, got %d", pubKeySize, len(parsedPub.Key))
	}
	if !bytes.Equal(parsedPub.Key[:mldsaPubSize], k.mldsaPriv.PublicKey().Bytes()) {
		t.Error("ML-DSA-44 public key bytes mismatch")
	}
	if !bytes.Equal(parsedPub.Key[mldsaPubSize:], k.edPub) {
		t.Error("Ed25519 public key bytes mismatch")
	}

	priv := k.SSHPrivkey()
	if len(priv) == 0 {
		t.Fatal("SSHPrivkey() returned empty result")
	}

	block, _ := pem.Decode(priv)
	if block == nil {
		t.Fatal("Failed to decode OPENSSH PRIVATE KEY PEM block")
	}
	if block.Type != "OPENSSH PRIVATE KEY" {
		t.Errorf("Expected PEM type %q, got %q", "OPENSSH PRIVATE KEY", block.Type)
	}

	magic := append([]byte("openssh-key-v1"), 0)
	if !bytes.HasPrefix(block.Bytes, magic) {
		t.Fatal("Private key missing openssh-key-v1 magic header")
	}

	var outer struct {
		CipherName   string
		KdfName      string
		KdfOpts      string
		NumKeys      uint32
		PubKey       []byte
		PrivKeyBlock []byte
	}
	if err := ssh.Unmarshal(block.Bytes[len(magic):], &outer); err != nil {
		t.Fatalf("Failed to unmarshal outer private key structure: %v", err)
	}
	if !bytes.Equal(outer.PubKey, rawPub) {
		t.Error("Outer public key blob does not match SSHPubkey() blob")
	}
	if len(outer.PrivKeyBlock)%8 != 0 {
		t.Errorf("PrivKeyBlock length %d is not a multiple of 8", len(outer.PrivKeyBlock))
	}

	var inner struct {
		Check1  uint32
		Check2  uint32
		Keytype string
		Pub     []byte
		Priv    []byte
		Comment string
		Pad     []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(outer.PrivKeyBlock, &inner); err != nil {
		t.Fatalf("Failed to unmarshal inner private key block: %v", err)
	}
	if inner.Check1 != inner.Check2 {
		t.Errorf("Check ints do not match: %d != %d", inner.Check1, inner.Check2)
	}
	if inner.Keytype != keyAlgo {
		t.Errorf("Expected inner keytype %q, got %q", keyAlgo, inner.Keytype)
	}
	if !bytes.Equal(inner.Pub, parsedPub.Key) {
		t.Error("Inner public key does not match composite public key")
	}
	expectedSeed := append(append([]byte(nil), k.mldsaPriv.Bytes()...), k.edPriv.Seed()...)
	if !bytes.Equal(inner.Priv, expectedSeed) {
		t.Error("Inner private seed does not match expected ML-DSA-44 || Ed25519 seed")
	}
}

func TestMatchablePubkey(t *testing.T) {
	k := New()
	k.Generate()

	pub := k.SSHPubkey()
	m := k.MatchablePubkey()
	if len(m) == 0 {
		t.Fatal("MatchablePubkey() returned empty slice")
	}
	if bytes.Contains(m, []byte(keyAlgo)) {
		t.Errorf("MatchablePubkey() should not contain algorithm prefix %q", keyAlgo)
	}
	if bytes.HasPrefix(m, []byte("AAAA")) {
		t.Errorf("MatchablePubkey() should not start with fixed AAAA header: %q", m[:min(len(m), 16)])
	}
	if bytes.ContainsAny(m, " \n") {
		t.Errorf("MatchablePubkey() should not contain space or newline")
	}
	trimmed := bytes.TrimSuffix(pub, []byte("\n"))
	if !bytes.Equal(m, trimmed[84:]) {
		t.Errorf("MatchablePubkey() does not match trimmed[84:] (got len %d, want len %d)", len(m), len(trimmed[84:]))
	}

	prefix1 := append([]byte(nil), trimmed[:84]...)
	k.Generate()
	prefix2 := bytes.TrimSuffix(k.SSHPubkey(), []byte("\n"))[:84]
	if !bytes.Equal(prefix1, prefix2) {
		t.Errorf("Skipped prefix was not constant across keys: %q != %q", prefix1, prefix2)
	}
}

func TestMLDSA44ED25519_SSHKeygenVerify(t *testing.T) {
	if os.Getenv("CI") != "" {
		t.Skip("Skipping ssh-keygen compatibility test in CI environment")
	}

	k := New()
	k.Generate()

	keyFile := filepath.Join(t.TempDir(), "id_mldsa44_ed25519")
	if err := os.WriteFile(keyFile, k.SSHPrivkey(), 0o600); err != nil {
		t.Fatal(err)
	}

	// #nosec G204
	out, err := exec.Command("ssh-keygen", "-y", "-f", keyFile).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -y failed: %v\noutput: %s", err, out)
	}

	if !bytes.Equal(out, k.SSHPubkey()) {
		t.Errorf("ssh-keygen -y output does not match SSHPubkey():\ngot:  %q\nwant: %q", out, k.SSHPubkey())
	}
}

func BenchmarkGenerate(b *testing.B) {
	k := New()
	for b.Loop() {
		k.Generate()
	}
}

func BenchmarkSSHPubkey(b *testing.B) {
	k := New()
	k.Generate()
	for b.Loop() {
		_ = k.SSHPubkey()
	}
}
