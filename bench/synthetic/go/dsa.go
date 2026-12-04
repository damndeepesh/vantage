package synthetic

import (
	"crypto/dsa"
	"crypto/rand"
)

func dsaUse(params *dsa.Parameters, priv *dsa.PrivateKey) {
	dsa.GenerateParameters(params, rand.Reader, dsa.L2048N256) // want: go.dsa.GenerateParameters key_bits=2048
	dsa.GenerateKey(priv, rand.Reader)                         // want: go.dsa.GenerateKey
}
