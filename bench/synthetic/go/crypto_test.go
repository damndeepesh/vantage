package synthetic

import (
	"crypto/rsa"
	"testing"
)

func TestKey(t *testing.T) {
	rsa.GenerateKey(nil, 2048) // want: go.rsa.GenerateKey key_bits=2048
}
