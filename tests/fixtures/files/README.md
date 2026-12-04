Public material only: a certificate, a DER certificate, a public key, DH parameters, a certificate
request and an `authorized_keys` line. The private keys these tests need are generated at test time
with `openssl` and `ssh-keygen` (see `tests/certfile.rs`), so no private key is ever committed.
