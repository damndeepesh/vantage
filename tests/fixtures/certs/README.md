Throwaway test certificates and private keys, generated with `openssl req -x509` and valid for
100 years. They protect nothing and exist only so the certificate-reading tests have real inputs
(RSA 2048, RSA 1024 with SHA-1, P-256, P-384). Never use them for anything else.
