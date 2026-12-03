package synthetic

import . "crypto/rsa"

func dotImported() {
	GenerateKey(nil, 2048)
}
