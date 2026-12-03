package synthetic

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
)

func postQuantumSignatures(params mldsa.Parameters, pub *mldsa.PublicKey, msg, sig, seed []byte) {
	mldsa.GenerateKey(mldsa.MLDSA65())        // want: go.mldsa.GenerateKey parameter_set=ML-DSA-65
	mldsa.GenerateKey(mldsa.MLDSA44())        // want: go.mldsa.GenerateKey parameter_set=ML-DSA-44
	mldsa.GenerateKey(params)                 // want: go.mldsa.GenerateKey parameter_set=unknown
	mldsa.NewPrivateKey(mldsa.MLDSA87(), seed) // want: go.mldsa.NewPrivateKey parameter_set=ML-DSA-87
	mldsa.NewPublicKey(mldsa.MLDSA65(), msg)  // want: go.mldsa.NewPublicKey parameter_set=ML-DSA-65
	mldsa.Verify(pub, msg, sig, nil)          // want: go.mldsa.Verify
}

func curveHelpers(b []byte) {
	ecdsa.ParseUncompressedPublicKey(elliptic.P256(), b) // want: go.ecdsa.ParseUncompressedPublicKey curve=P-256
	elliptic.GenerateKey(elliptic.P384(), nil)           // want: go.elliptic.GenerateKey curve=P-384
}
