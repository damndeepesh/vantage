package synthetic

import (
	"crypto/x509"
	stdx509 "crypto/x509"
)

func signatureAlgorithms() {
	_ = x509.SHA256WithRSA     // want: go.x509.SHA256WithRSA
	_ = x509.ECDSAWithSHA384   // want: go.x509.ECDSAWithSHA384
	_ = x509.PureEd25519       // want: go.x509.PureEd25519
	_ = x509.SHA256WithRSAPSS  // want: go.x509.SHA256WithRSAPSS
	_ = x509.MD5WithRSA        // want: go.x509.MD5WithRSA
	_ = stdx509.DSAWithSHA256  // want: go.x509.DSAWithSHA256
}

func publicKeyAlgorithms() {
	var a x509.PublicKeyAlgorithm = x509.RSA // want: go.x509.RSA
	_ = a
	_ = x509.Ed25519 // want: go.x509.Ed25519
}

func keyHelpers(der []byte) {
	x509.ParsePKCS1PrivateKey(der) // want: go.x509.ParsePKCS1PrivateKey
	x509.ParseECPrivateKey(der)    // want: go.x509.ParseECPrivateKey
}

func typesAndUnrelatedCalls(c *x509.Certificate, der []byte) {
	x509.ParseCertificate(der)
	_ = c.SignatureAlgorithm
	_ = x509.NewCertPool()
}
