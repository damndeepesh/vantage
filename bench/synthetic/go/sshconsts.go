package synthetic

import "golang.org/x/crypto/ssh"

func sshAlgorithms() {
	_ = ssh.KeyAlgoRSA       // want: go.ssh.KeyAlgoRSA
	_ = ssh.KeyAlgoED25519   // want: go.ssh.KeyAlgoED25519
	_ = ssh.KeyAlgoECDSA384  // want: go.ssh.KeyAlgoECDSA384 curve=P-384
	_ = ssh.InsecureKeyAlgoDSA // want: go.ssh.InsecureKeyAlgoDSA
	_ = ssh.CertAlgoRSAv01   // want: go.ssh.CertAlgoRSAv01
	_ = ssh.CertAlgoECDSA256v01 // want: go.ssh.CertAlgoECDSA256v01 curve=P-256
	_ = ssh.SigAlgoRSASHA2512 // want: go.ssh.SigAlgoRSASHA2512
	_ = []string{ssh.KeyAlgoRSASHA256} // want: go.ssh.KeyAlgoRSASHA256
	_ = ssh.Dial        // dialing names no algorithm: no finding
	_ = ssh.Password("x")
}
