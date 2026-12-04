package synthetic

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

const keyBits = 3072

func literal() {
	rsa.GenerateKey(rand.Reader, 2048) // want: go.rsa.GenerateKey key_bits=2048
}

func constant() {
	rsa.GenerateKey(rand.Reader, keyBits) // want: go.rsa.GenerateKey key_bits=3072
}

func hex() {
	rsa.GenerateKey(rand.Reader, 0x1000) // want: go.rsa.GenerateKey key_bits=4096
}

func parameter(n int) {
	rsa.GenerateKey(rand.Reader, n) // want: go.rsa.GenerateKey key_bits=unknown
}

func localVariable() {
	bits := 2048
	rsa.GenerateKey(rand.Reader, bits) // want: go.rsa.GenerateKey key_bits=unknown
}

func multiPrime() {
	rsa.GenerateMultiPrimeKey(rand.Reader, 3, 4096) // want: go.rsa.GenerateMultiPrimeKey
}

func multiLine() {
	// want: go.rsa.GenerateKey key_bits=2048
	rsa.GenerateKey(
		rand.Reader,
		2048,
	)
}

func encryption(pub *rsa.PublicKey, priv *rsa.PrivateKey, msg, ct []byte) {
	rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)    // want: go.rsa.EncryptOAEP
	rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, ct, nil)    // want: go.rsa.DecryptOAEP
	rsa.EncryptPKCS1v15(rand.Reader, pub, msg)                   // want: go.rsa.EncryptPKCS1v15
	rsa.DecryptPKCS1v15(rand.Reader, priv, ct)                   // want: go.rsa.DecryptPKCS1v15
}

func signatures(priv *rsa.PrivateKey, pub *rsa.PublicKey, digest, sig []byte) {
	rsa.SignPSS(rand.Reader, priv, 0, digest, nil)   // want: go.rsa.SignPSS
	rsa.VerifyPSS(pub, 0, digest, sig, nil)          // want: go.rsa.VerifyPSS
	rsa.SignPKCS1v15(rand.Reader, priv, 0, digest)   // want: go.rsa.SignPKCS1v15
	rsa.VerifyPKCS1v15(pub, 0, digest, sig)          // want: go.rsa.VerifyPKCS1v15
}
