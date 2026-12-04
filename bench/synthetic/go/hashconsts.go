package synthetic

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
)

func hashConstants(key *mldsa.PublicKey, got mldsa.Parameters) {
	_ = crypto.SHA1 // want: go.crypto.SHA1
	_ = crypto.MD5  // want: go.crypto.MD5
	var opts crypto.Hash = crypto.SHA1 // want: go.crypto.SHA1
	_ = opts
	_ = crypto.SHA256 // SHA-2 is out of scope: no finding
	_ = crypto.SHA3_256

	switch got {
	case mldsa.MLDSA44(): // want: go.mldsa.MLDSA44 parameter_set=ML-DSA-44
	case mldsa.MLDSA87(): // want: go.mldsa.MLDSA87 parameter_set=ML-DSA-87
	}
	_ = x509.MLDSA65 // want: go.x509.MLDSA65 parameter_set=ML-DSA-65
	_ = x509.MLDSA   // want: go.x509.MLDSA
}

type crypto2 struct{ SHA1 int }

func shadowedCrypto() {
	crypto := crypto2{}
	_ = crypto.SHA1 // a local variable, not the crypto package
}
