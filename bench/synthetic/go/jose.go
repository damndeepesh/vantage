package synthetic

import (
	jose "github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

func joseAlgorithms() {
	_ = jose.RS256 // want: go.go-jose.RS256
	_ = jose.ES384 // want: go.go-jose.ES384 curve=P-384
	_ = jose.EdDSA // want: go.go-jose.EdDSA
	_ = jose.RSA_OAEP_256 // want: go.go-jose.RSA_OAEP_256
	_ = jose.ECDH_ES // want: go.go-jose.ECDH_ES
	_ = jose.HS256 // HMAC is out of scope: no finding
	_ = jwt.SigningMethodRS256 // want: go.golang-jwt.SigningMethodRS256
	_ = jwt.SigningMethodES512 // want: go.golang-jwt.SigningMethodES512 curve=P-521
	_ = jwt.SigningMethodHS256
	_ = jwt.New
}
