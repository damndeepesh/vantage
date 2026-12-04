package synthetic

import (
	"crypto/ecdsa"
	"crypto/elliptic"
)

func curveValues(r reader) {
	ecdsa.GenerateKey(elliptic.P256(), r) // want: go.ecdsa.GenerateKey curve=P-256
	_ = ecdsa.PublicKey{Curve: elliptic.P384()} // want: go.elliptic.P384 curve=P-384
	c := elliptic.P521() // want: go.elliptic.P521 curve=P-521
	_ = c
}

func shadowedCurve(elliptic curves) {
	_ = elliptic.P256()
}
