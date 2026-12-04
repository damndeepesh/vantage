package synthetic

import "crypto/tls"

func suites() []uint16 {
	return []uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, // want: go.tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256; go.tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
		tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, // want: go.tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA; go.tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA
	}
}

func shadowed(tls struct{ TLS_RSA_WITH_RC4_128_SHA int }) int {
	return tls.TLS_RSA_WITH_RC4_128_SHA
}
