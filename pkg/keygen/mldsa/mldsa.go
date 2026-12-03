package mldsa

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"

	"golang.org/x/crypto/ssh"
)

type localMLDSA struct {
	params     mldsa.Parameters
	privateKey *mldsa.PrivateKey
	binBuf     []byte
	pubKeyBuf  []byte
	headerLen  int
	prefixLen  int
}

func algoName(params mldsa.Parameters) string {
	switch params {
	case mldsa.MLDSA44():
		return ssh.KeyAlgoMLDSA44
	case mldsa.MLDSA65():
		return ssh.KeyAlgoMLDSA65
	case mldsa.MLDSA87():
		return ssh.KeyAlgoMLDSA87
	default:
		panic("mldsa: unsupported parameter set: " + params.String())
	}
}

func New(params mldsa.Parameters) *localMLDSA {
	algo := algoName(params)
	pubKeySize := params.PublicKeySize()
	headerLen := 4 + len(algo) + 4

	binBuf := make([]byte, headerLen+pubKeySize)
	binary.BigEndian.PutUint32(binBuf[0:4], uint32(len(algo))) //nolint:gosec // algo length is a fixed small constant
	copy(binBuf[4:4+len(algo)], algo)
	binary.BigEndian.PutUint32(binBuf[4+len(algo):headerLen], uint32(pubKeySize)) //nolint:gosec // pubKeySize is a fixed FIPS 204 constant

	prefixLen := len(algo) + 1
	encodedLen := base64.StdEncoding.EncodedLen(len(binBuf))
	pubKeyBuf := make([]byte, prefixLen+encodedLen+1)
	copy(pubKeyBuf, algo)
	pubKeyBuf[len(algo)] = ' '
	pubKeyBuf[len(pubKeyBuf)-1] = '\n'

	return &localMLDSA{
		params:    params,
		binBuf:    binBuf,
		pubKeyBuf: pubKeyBuf,
		headerLen: headerLen,
		prefixLen: prefixLen,
	}
}

func (s *localMLDSA) Generate() {
	s.privateKey, _ = mldsa.GenerateKey(s.params)
	s.updatePubkey()
}

func (s *localMLDSA) updatePubkey() {
	copy(s.binBuf[s.headerLen:], s.privateKey.PublicKey().Bytes())
	base64.StdEncoding.Encode(s.pubKeyBuf[s.prefixLen:len(s.pubKeyBuf)-1], s.binBuf)
}

func (s *localMLDSA) SSHPubkey() []byte {
	return s.pubKeyBuf
}

func (s *localMLDSA) SSHPrivkey() []byte {
	privDER, _ := x509.MarshalPKCS8PrivateKey(s.privateKey)
	privBlock := pem.Block{
		Type:    "PRIVATE KEY",
		Headers: nil,
		Bytes:   privDER,
	}
	return pem.EncodeToMemory(&privBlock)
}
