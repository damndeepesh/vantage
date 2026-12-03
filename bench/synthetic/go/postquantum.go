package synthetic

import (
	"crypto/mlkem"
	"crypto/tls"
)

func kem() {
	mlkem.GenerateKey768()  // want: go.mlkem.GenerateKey768 parameter_set=ML-KEM-768
	mlkem.GenerateKey1024() // want: go.mlkem.GenerateKey1024 parameter_set=ML-KEM-1024
}

func groups() *tls.Config {
	return &tls.Config{
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768, // want: go.tls.X25519MLKEM768
			tls.CurveP256,      // want: go.tls.CurveP256 curve=P-256
			tls.X25519,         // want: go.tls.X25519 curve=X25519
		},
	}
}
