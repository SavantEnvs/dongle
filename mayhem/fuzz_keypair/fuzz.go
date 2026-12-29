// Package fuzz_keypair fuzzes key-material parsing (PEM/DER/base64/hex) for RSA, Ed25519 and SM2.
package fuzz_keypair

import "github.com/dromara/dongle/crypto/keypair"

// Fuzz is the go-fuzz entry point.
func Fuzz(input []byte) int {
	// libFuzzer hands over a read-only buffer; some dongle paths decrypt/decode in place, so own a copy.
	data := append([]byte(nil), input...)
	if len(data) < 1 {
		return -1
	}
	sel, key := data[0]%3, data[1:]
	switch sel {
	case 0:
		for _, f := range []keypair.RsaKeyFormat{keypair.PKCS1, keypair.PKCS8} {
			kp := keypair.NewRsaKeyPair()
			kp.SetFormat(f)
			_ = kp.SetPublicKey(key)
			_ = kp.SetPrivateKey(key)
			_, _ = kp.ParsePublicKey()
			_, _ = kp.ParsePrivateKey()
			_, _ = kp.FormatPublicKey(key)
			_, _ = kp.FormatPrivateKey(key)
			_ = kp.CompressPublicKey(key)
			_ = kp.CompressPrivateKey(key)
		}
	case 1:
		kp := keypair.NewEd25519KeyPair()
		_ = kp.SetPublicKey(key)
		_ = kp.SetPrivateKey(key)
		_, _ = kp.ParsePublicKey()
		_, _ = kp.ParsePrivateKey()
		_, _ = kp.FormatPublicKey(key)
		_, _ = kp.FormatPrivateKey(key)
		_ = kp.CompressPublicKey(key)
		_ = kp.CompressPrivateKey(key)
	default:
		kp := keypair.NewSm2KeyPair()
		_ = kp.SetPublicKey(key)
		_ = kp.SetPrivateKey(key)
		_, _ = kp.ParsePublicKey()
		_, _ = kp.ParsePrivateKey()
		_, _ = kp.FormatPublicKey(key)
		_, _ = kp.FormatPrivateKey(key)
		_ = kp.CompressPublicKey(key)
		_ = kp.CompressPrivateKey(key)
	}
	return 0
}
