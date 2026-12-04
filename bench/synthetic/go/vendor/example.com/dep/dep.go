package dep

import "crypto/rsa"

func vendored() {
	rsa.GenerateKey(nil, 1024)
}
