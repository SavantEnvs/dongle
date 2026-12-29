// Package fuzz_asym fuzzes asymmetric decryption and signature verification (RSA, Ed25519, SM2)
// with attacker-controlled ciphertext / message / signature under valid, generated keys.
//
// Input layout: [algo][op][variant][split] body. For decrypt the body is the ciphertext; for verify
// the body is split at `split` into message and signature.
package fuzz_asym

import (
	"crypto"

	"github.com/dromara/dongle"
	"github.com/dromara/dongle/crypto/keypair"
)

var (
	rsaPub, rsaPriv []byte
	edPub, edPriv   []byte
	smPub, smPriv   []byte
)

func init() {
	r := keypair.NewRsaKeyPair()
	if err := r.GenKeyPair(2048); err != nil {
		panic(err)
	}
	rsaPub, rsaPriv = r.PublicKey, r.PrivateKey
	e := keypair.NewEd25519KeyPair()
	if err := e.GenKeyPair(); err != nil {
		panic(err)
	}
	edPub, edPriv = e.PublicKey, e.PrivateKey
	s := keypair.NewSm2KeyPair()
	if err := s.GenKeyPair(); err != nil {
		panic(err)
	}
	smPub, smPriv = s.PublicKey, s.PrivateKey
}

var rsaPads = []keypair.RsaPaddingScheme{keypair.PKCS1v15, keypair.OAEP, keypair.PSS}
var rsaHashes = []crypto.Hash{crypto.SHA1, crypto.SHA256, crypto.SHA512}
var smModes = []keypair.Sm2CipherMode{keypair.C1C2C3, keypair.C1C3C2, keypair.ASN1C1C2C3, keypair.ASN1C1C3C2}

// Fuzz is the go-fuzz entry point.
func Fuzz(input []byte) int {
	// libFuzzer hands over a read-only buffer; some dongle paths decrypt/decode in place, so own a copy.
	data := append([]byte(nil), input...)
	if len(data) < 5 {
		return -1
	}
	algo, op, variant := data[0]%3, data[1]%2, int(data[2])
	body := data[4:]
	split := int(data[3]) % (len(body) + 1)
	msg, sig := body[:split], body[split:]

	switch algo {
	case 0:
		kp := keypair.NewRsaKeyPair()
		kp.SetPadding(rsaPads[variant%len(rsaPads)])
		kp.SetHash(rsaHashes[(variant/4)%len(rsaHashes)])
		if op == 0 {
			if err := kp.SetPrivateKey(rsaPriv); err != nil {
				panic(err)
			}
			_ = dongle.Decrypt.FromRawBytes(body).ByRsa(kp).ToBytes()
		} else {
			if err := kp.SetPublicKey(rsaPub); err != nil {
				panic(err)
			}
			_ = dongle.Verify.FromBytes(msg).ByRsa(kp).WithRawSign(sig).ToBool()
		}
	case 1:
		kp := keypair.NewEd25519KeyPair()
		if err := kp.SetPublicKey(edPub); err != nil {
			panic(err)
		}
		_ = dongle.Verify.FromBytes(msg).ByEd25519(kp).WithRawSign(sig).ToBool()
	default:
		kp := keypair.NewSm2KeyPair()
		kp.SetOrder(smModes[variant%len(smModes)])
		if variant&4 != 0 {
			kp.SetSingMode(keypair.Bytes)
		}
		if op == 0 {
			if err := kp.SetPrivateKey(smPriv); err != nil {
				panic(err)
			}
			_ = dongle.Decrypt.FromRawBytes(body).BySm2(kp).ToBytes()
		} else {
			if err := kp.SetPublicKey(smPub); err != nil {
				panic(err)
			}
			_ = dongle.Verify.FromBytes(msg).BySm2(kp).WithRawSign(sig).ToBool()
		}
	}
	return 0
}
