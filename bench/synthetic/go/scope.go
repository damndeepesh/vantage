package synthetic

import (
	"crypto/rsa"
	"crypto/sha1"
)

type ring struct{}

func (ring) Noop() {}

func siblingClosureParameterDoesNotHide() {
	helper := func(rsa ring) { rsa.Noop() }
	_ = helper
	rsa.GenerateKey(nil, 1024) // want: go.rsa.GenerateKey key_bits=1024
}

func laterDeclarationDoesNotHide() {
	rsa.GenerateKey(nil, 2048) // want: go.rsa.GenerateKey key_bits=2048
	rsa := ring{}
	_ = rsa
}

func otherBranchDoesNotHide(c bool) {
	if c {
		rsa := ring{}
		_ = rsa
	}
	rsa.GenerateKey(nil, 4096) // want: go.rsa.GenerateKey key_bits=4096
}

func selfReferentialDeclarationUsesThePackage() {
	sha1 := sha1.New() // want: go.sha1.New
	_ = sha1
}

func enclosingBlockBindingHides() {
	var rsa ring
	if true {
		rsa.GenerateKey()
	}
}

func ifInitializerHides() {
	if rsa := (ring{}); true {
		rsa.GenerateKey()
	}
}
