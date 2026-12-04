package synthetic

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
)

func curves(c elliptic.Curve) {
	ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // want: go.ecdsa.GenerateKey curve=P-256
	ecdsa.GenerateKey(elliptic.P384(), rand.Reader) // want: go.ecdsa.GenerateKey curve=P-384
	ecdsa.GenerateKey(elliptic.P521(), rand.Reader) // want: go.ecdsa.GenerateKey curve=P-521
	ecdsa.GenerateKey(c, rand.Reader)               // want: go.ecdsa.GenerateKey curve=unknown
}

func sign(priv *ecdsa.PrivateKey, pub *ecdsa.PublicKey, hash, sig []byte) {
	ecdsa.Sign(rand.Reader, priv, hash)  // want: go.ecdsa.Sign
	ecdsa.SignASN1(rand.Reader, priv, hash) // want: go.ecdsa.SignASN1
	ecdsa.Verify(pub, hash, nil, nil)    // want: go.ecdsa.Verify
	ecdsa.VerifyASN1(pub, hash, sig)     // want: go.ecdsa.VerifyASN1
}
