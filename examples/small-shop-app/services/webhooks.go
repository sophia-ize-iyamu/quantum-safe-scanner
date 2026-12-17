// Signs webhook calls to the shop's delivery partner and sets TLS options (example code for the scanner).
package services

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
)

func SignWebhook(body []byte) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(body)
	return ecdsa.SignASN1(rand.Reader, key, digest[:])
}

// The client prefers the hybrid post-quantum key exchange (Go 1.24 or later), then falls back.
var TLSConfig = &tls.Config{
	CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
}
