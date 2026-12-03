package testdata

import "crypto/rsa"

func fixture() {
	rsa.GenerateKey(nil, 2048) // want: go.rsa.GenerateKey key_bits=2048
}
