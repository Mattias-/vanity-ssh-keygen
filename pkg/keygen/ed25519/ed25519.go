package ed25519

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"

	"golang.org/x/crypto/ssh"
)

var ed25519BinaryHeader = []byte{0, 0, 0, 11, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9', 0, 0, 0, 32}

type ed struct {
	publicKey  ed25519.PublicKey
	privateKey ed25519.PrivateKey
	binBuf     [51]byte
	pubKeyBuf  [81]byte
}

func New() *ed {
	e := &ed{}
	copy(e.binBuf[0:19], ed25519BinaryHeader)
	copy(e.pubKeyBuf[0:12], "ssh-ed25519 ")
	e.pubKeyBuf[80] = '\n'
	return e
}

func (s *ed) Generate() {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic("ed25519: failed to generate key: " + err.Error())
	}
	s.publicKey = pub
	s.privateKey = priv
	s.updatePubkey()
}

func (s *ed) updatePubkey() {
	copy(s.binBuf[19:51], s.publicKey)
	base64.StdEncoding.Encode(s.pubKeyBuf[12:80], s.binBuf[:])
}

func (s *ed) SSHPubkey() []byte {
	return s.pubKeyBuf[:]
}

func (s *ed) MatchablePubkey() []byte {
	return s.pubKeyBuf[37:80]
}

func (s *ed) SSHPrivkey() []byte {
	b, err := ssh.MarshalPrivateKey(s.privateKey, "")
	if err != nil {
		panic("ed25519: failed to marshal private key: " + err.Error())
	}
	return pem.EncodeToMemory(b)
}
