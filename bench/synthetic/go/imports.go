package synthetic

import (
	r "crypto/rsa"
	rsa "example.com/notcrypto/rsa"
	_ "crypto/ecdsa"
)

func aliased() {
	r.GenerateKey(nil, 4096) // want: go.rsa.GenerateKey key_bits=4096
}

func lookAlikePackage() {
	rsa.GenerateKey(nil, 2048)
}
