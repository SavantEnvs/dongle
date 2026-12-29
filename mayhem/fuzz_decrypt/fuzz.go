// Package fuzz_decrypt fuzzes symmetric decryption across algorithms, block modes and paddings.
//
// Input layout: [algo][mode][padding][keyLen][ivLen] key iv ciphertext. The selector bytes pick
// the configuration, the key/iv lengths are taken modulo a small range so that valid sizes are
// reachable; everything else is attacker-controlled ciphertext.
package fuzz_decrypt

import (
	"github.com/dromara/dongle"
	"github.com/dromara/dongle/crypto/cipher"
)

var modes = []cipher.BlockMode{cipher.CBC, cipher.ECB, cipher.CTR, cipher.GCM, cipher.CFB, cipher.OFB}
var paddings = []cipher.PaddingMode{cipher.No, cipher.Zero, cipher.PKCS5, cipher.PKCS7, cipher.AnsiX923,
	cipher.ISO97971, cipher.ISO10126, cipher.ISO78164, cipher.Bit, cipher.TBC}

// Fuzz is the go-fuzz entry point.
func Fuzz(input []byte) int {
	// libFuzzer hands over a read-only buffer; some dongle paths decrypt/decode in place, so own a copy.
	data := append([]byte(nil), input...)
	if len(data) < 5 {
		return -1
	}
	algo := data[0] % 12
	mode := modes[int(data[1])%len(modes)]
	pad := paddings[int(data[2])%len(paddings)]
	klen := int(data[3]) % 33
	ivlen := int(data[4]) % 33
	rest := data[5:]
	if len(rest) < klen+ivlen {
		return -1
	}
	key, iv, ct := rest[:klen], rest[klen:klen+ivlen], rest[klen+ivlen:]
	d := dongle.Decrypt.FromRawBytes(ct)
	switch algo {
	case 0:
		c := cipher.NewAesCipher(mode)
		c.SetKey(key)
		c.SetIV(iv)
		c.SetNonce(iv)
		c.SetAAD(key)
		c.SetPadding(pad)
		d = d.ByAes(c)
	case 1:
		c := cipher.NewDesCipher(mode)
		c.SetKey(key)
		c.SetIV(iv)
		c.SetPadding(pad)
		d = d.ByDes(c)
	case 2:
		c := cipher.New3DesCipher(mode)
		c.SetKey(key)
		c.SetIV(iv)
		c.SetPadding(pad)
		d = d.By3Des(c)
	case 3:
		c := cipher.NewBlowfishCipher(mode)
		c.SetKey(key)
		c.SetIV(iv)
		c.SetPadding(pad)
		d = d.ByBlowfish(c)
	case 4:
		c := cipher.NewTwofishCipher(mode)
		c.SetKey(key)
		c.SetIV(iv)
		c.SetPadding(pad)
		d = d.ByTwofish(c)
	case 5:
		c := cipher.NewTeaCipher(mode)
		c.SetKey(key)
		c.SetIV(iv)
		c.SetPadding(pad)
		d = d.ByTea(c)
	case 6:
		c := cipher.NewXteaCipher(mode)
		c.SetKey(key)
		c.SetIV(iv)
		c.SetPadding(pad)
		d = d.ByXtea(c)
	case 7:
		c := cipher.NewSm4Cipher(mode)
		c.SetKey(key)
		c.SetIV(iv)
		c.SetNonce(iv)
		c.SetAAD(key)
		c.SetPadding(pad)
		d = d.BySm4(c)
	case 8:
		c := cipher.NewRc4Cipher()
		c.SetKey(key)
		d = d.ByRc4(c)
	case 9:
		c := cipher.NewSalsa20Cipher()
		c.SetKey(key)
		c.SetNonce(iv)
		d = d.BySalsa20(c)
	case 10:
		c := cipher.NewChaCha20Cipher()
		c.SetKey(key)
		c.SetNonce(iv)
		d = d.ByChaCha20(c)
	default:
		c := cipher.NewChaCha20Poly1305Cipher()
		c.SetKey(key)
		c.SetNonce(iv)
		c.SetAAD(key)
		d = d.ByChaCha20Poly1305(c)
	}
	_ = d.ToBytes()
	return 0
}
