package synthetic

import (
	"crypto/md5"
	"crypto/rsa"
	"fmt"
)

// Comments mention rsa.GenerateKey(rand.Reader, 2048) and md5.Sum but call nothing.
/*
	rsa.SignPSS(...) in a block comment
*/

func strings() {
	fmt.Println("rsa.GenerateKey(rand.Reader, 2048)")
	fmt.Println(`ecdsa.Sign and md5.Sum in a raw string`)
}

type keyring struct{}

func (keyring) GenerateKey() {}

func methodWithTheSameName(k keyring) {
	k.GenerateKey()
}

type holder struct{ rsa keyring }

func fieldNamedLikeAPackage(h holder) {
	h.rsa.GenerateKey()
}

func shadowedImport() {
	rsa := keyring{}
	rsa.GenerateKey()
}

func unusedImports() {
	_ = md5.Size
	_ = rsa.PublicKey{}
}
