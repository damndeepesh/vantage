package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
)

const signingBits = 3072

// NewSigner creates the token signing key.
func NewSigner() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, signingBits)
}

func newDeviceKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func legacyChecksum(data []byte) [16]byte {
	return md5.Sum(data)
}

func postQuantum() error {
	_, err := mlkem.GenerateKey768()
	return err
}

func tlsConfig() *tls.Config {
	return &tls.Config{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
}
