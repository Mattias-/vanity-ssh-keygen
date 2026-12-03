package mldsa44ed25519

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"

	"golang.org/x/crypto/ssh"
)

const (
	keyAlgo       = "ssh-mldsa44-ed25519@openssh.com"
	mldsaPubSize  = 1312
	edPubSize     = ed25519.PublicKeySize
	pubKeySize    = mldsaPubSize + edPubSize
	headerLen     = 4 + len(keyAlgo) + 4
	binBufLen     = headerLen + pubKeySize
	prefixLen     = len(keyAlgo) + 1
	pubKeyBufLen  = prefixLen + (binBufLen+2)/3*4 + 1
	mldsaSeedSize = mldsa.PrivateKeySize
	edSeedSize    = ed25519.SeedSize
)

type key struct {
	mldsaPriv *mldsa.PrivateKey
	edPub     ed25519.PublicKey
	edPriv    ed25519.PrivateKey
	binBuf    [binBufLen]byte
	pubKeyBuf [pubKeyBufLen]byte
}

func New() *key {
	k := &key{}
	binary.BigEndian.PutUint32(k.binBuf[0:4], uint32(len(keyAlgo)))
	copy(k.binBuf[4:4+len(keyAlgo)], keyAlgo)
	binary.BigEndian.PutUint32(k.binBuf[4+len(keyAlgo):headerLen], uint32(pubKeySize))

	copy(k.pubKeyBuf[0:len(keyAlgo)], keyAlgo)
	k.pubKeyBuf[len(keyAlgo)] = ' '
	k.pubKeyBuf[pubKeyBufLen-1] = '\n'
	return k
}

func (k *key) Generate() {
	mldsaPriv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		panic("mldsa44ed25519: failed to generate ML-DSA-44 key: " + err.Error())
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic("mldsa44ed25519: failed to generate Ed25519 key: " + err.Error())
	}
	k.mldsaPriv = mldsaPriv
	k.edPub = edPub
	k.edPriv = edPriv
	k.updatePubkey()
}

func (k *key) updatePubkey() {
	copy(k.binBuf[headerLen:headerLen+mldsaPubSize], k.mldsaPriv.PublicKey().Bytes())
	copy(k.binBuf[headerLen+mldsaPubSize:binBufLen], k.edPub)
	base64.StdEncoding.Encode(k.pubKeyBuf[prefixLen:pubKeyBufLen-1], k.binBuf[:])
}

func (k *key) SSHPubkey() []byte {
	return k.pubKeyBuf[:]
}

func (k *key) MatchablePubkey() []byte {
	return k.pubKeyBuf[prefixLen+(headerLen*4)/3 : pubKeyBufLen-1]
}

func (k *key) SSHPrivkey() []byte {
	privDER := marshalOpenSSHPrivateKey(k.binBuf[:], k.binBuf[headerLen:], k.mldsaPriv.Bytes(), k.edPriv.Seed())
	b := pem.Block{
		Type:    "OPENSSH PRIVATE KEY",
		Headers: nil,
		Bytes:   privDER,
	}
	return pem.EncodeToMemory(&b)
}

func marshalOpenSSHPrivateKey(pubBlob, compositePub, mldsaSeed, edSeed []byte) []byte {
	magic := append([]byte("openssh-key-v1"), 0)

	var w struct {
		CipherName   string
		KdfName      string
		KdfOpts      string
		NumKeys      uint32
		PubKey       []byte
		PrivKeyBlock []byte
	}

	var checkBytes [4]byte
	if _, err := rand.Read(checkBytes[:]); err != nil {
		panic("mldsa44ed25519: failed to read random bytes: " + err.Error())
	}
	ci := binary.BigEndian.Uint32(checkBytes[:])

	priv := make([]byte, 0, mldsaSeedSize+edSeedSize)
	priv = append(priv, mldsaSeed...)
	priv = append(priv, edSeed...)

	pk1 := struct {
		Check1  uint32
		Check2  uint32
		Keytype string
		Pub     []byte
		Priv    []byte
		Comment string
		Pad     []byte `ssh:"rest"`
	}{
		Check1:  ci,
		Check2:  ci,
		Keytype: keyAlgo,
		Pub:     compositePub,
		Priv:    priv,
		Comment: "",
	}

	const bs = 8
	blockLen := len(ssh.Marshal(pk1))
	padLen := (bs - (blockLen % bs)) % bs
	pk1.Pad = make([]byte, padLen)
	for i := range padLen {
		pk1.Pad[i] = byte(i + 1)
	}

	w.CipherName = "none"
	w.KdfName = "none"
	w.KdfOpts = ""
	w.NumKeys = 1
	w.PubKey = pubBlob
	w.PrivKeyBlock = ssh.Marshal(pk1)

	return append(magic, ssh.Marshal(w)...)
}
