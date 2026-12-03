package rsa

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"

	"golang.org/x/crypto/ssh"
)

const (
	minRSABits         = 2048
	rsaMatchableOffset = 37 // len("ssh-rsa ") (8) + 29 fixed base64 chars from 22-byte wire header
)

type localRsa struct {
	privateKey *rsa.PrivateKey
	pubKey     []byte
	bitSize    int
}

func New(bits int) *localRsa {
	if bits < minRSABits {
		panic(fmt.Sprintf("rsa: invalid key size %d (must be >= %d)", bits, minRSABits))
	}
	return &localRsa{bitSize: bits}
}

func (s *localRsa) Generate() {
	priv, err := rsa.GenerateKey(rand.Reader, s.bitSize)
	if err != nil {
		panic("rsa: failed to generate key: " + err.Error())
	}
	pub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		panic("rsa: failed to create SSH public key: " + err.Error())
	}
	s.privateKey = priv
	s.pubKey = ssh.MarshalAuthorizedKey(pub)
}

func (s *localRsa) SSHPubkey() []byte {
	return s.pubKey
}

func (s *localRsa) MatchablePubkey() []byte {
	end := len(s.pubKey)
	if end > 0 && s.pubKey[end-1] == '\n' {
		end--
	}
	if end <= rsaMatchableOffset {
		return nil
	}
	return s.pubKey[rsaMatchableOffset:end]
}

func (s *localRsa) SSHPrivkey() []byte {
	privDER := x509.MarshalPKCS1PrivateKey(s.privateKey)
	privBlock := pem.Block{
		Type:    "RSA PRIVATE KEY",
		Headers: nil,
		Bytes:   privDER,
	}
	// Private key in PEM format
	privatePEM := pem.EncodeToMemory(&privBlock)
	return privatePEM
}
