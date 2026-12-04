package synthetic

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"

	"golang.org/x/crypto/curve25519"
)

func ecdhCurves() {
	ecdh.P256()   // want: go.ecdh.P256 curve=P-256
	ecdh.P384()   // want: go.ecdh.P384 curve=P-384
	ecdh.P521()   // want: go.ecdh.P521 curve=P-521
	ecdh.X25519() // want: go.ecdh.X25519 curve=X25519
}

func curve25519Calls(dst, scalar, point *[32]byte) {
	curve25519.ScalarMult(dst, scalar, point)  // want: go.curve25519.ScalarMult curve=X25519
	curve25519.ScalarBaseMult(dst, scalar)     // want: go.curve25519.ScalarBaseMult curve=X25519
}

func edwards(priv ed25519.PrivateKey, pub ed25519.PublicKey, msg, sig []byte) {
	ed25519.GenerateKey(rand.Reader)     // want: go.ed25519.GenerateKey
	ed25519.NewKeyFromSeed(msg)          // want: go.ed25519.NewKeyFromSeed
	ed25519.Sign(priv, msg)              // want: go.ed25519.Sign
	ed25519.Verify(pub, msg, sig)        // want: go.ed25519.Verify
}
