package synthetic

import "fmt"

var hostKeyAlgorithms = []string{
	"ssh-ed25519",         // want: go.string.ssh.ssh-ed25519
	"ecdsa-sha2-nistp384", // want: go.string.ssh.ecdsa-sha2-nistp384 curve=P-384
	"rsa-sha2-512",        // want: go.string.ssh.rsa-sha2-512
}

var kex = "curve25519-sha256" // want: go.string.ssh.curve25519-sha256 curve=X25519

var jwtAlg = "ES256" // want: go.string.jose.ES256 curve=P-256

func messages() {
	fmt.Println("generating an ssh-rsa key is slow") // prose: not a whole-literal match
	fmt.Println("RS256 is mentioned in this sentence")
	_ = "HS256" // HMAC is out of scope
	_ = "rsa"   // too generic to be a finding
}

var pasted = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample user@host" // a pasted key line: not a whole-literal name
