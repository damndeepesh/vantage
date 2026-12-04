package synthetic

import "crypto/rsa"

func asValue() {
	generate := rsa.GenerateKey // want: go.rsa.GenerateKey
	_ = generate
}
