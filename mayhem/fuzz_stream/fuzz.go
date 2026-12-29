// Package fuzz_stream fuzzes the streaming (io.Reader / fs.File) decode and decrypt paths, which
// have their own chunk-boundary handling separate from the in-memory paths.
//
// Input layout: [kind] ... . kind<14 selects a decoder, else a cipher (key/nonce taken from the input).
package fuzz_stream

import (
	"bytes"
	"io/fs"
	"time"

	"github.com/dromara/dongle"
	"github.com/dromara/dongle/crypto/cipher"
)

type memFile struct {
	*bytes.Reader
	size int64
}

type memInfo struct{ size int64 }

func (i memInfo) Name() string       { return "fuzz" }
func (i memInfo) Size() int64        { return i.size }
func (i memInfo) Mode() fs.FileMode  { return 0o444 }
func (i memInfo) ModTime() time.Time { return time.Time{} }
func (i memInfo) IsDir() bool        { return false }
func (i memInfo) Sys() any           { return nil }

func (f memFile) Stat() (fs.FileInfo, error) { return memInfo{f.size}, nil }
func (f memFile) Close() error               { return nil }

func newFile(b []byte) fs.File { return memFile{bytes.NewReader(b), int64(len(b))} }

// Fuzz is the go-fuzz entry point.
func Fuzz(input []byte) int {
	// libFuzzer hands over a read-only buffer; some dongle paths decrypt/decode in place, so own a copy.
	data := append([]byte(nil), input...)
	if len(data) < 1 {
		return -1
	}
	sel, in := int(data[0])%19, data[1:]
	if sel < 14 {
		d := dongle.Decode.FromFile(newFile(in))
		switch sel {
		case 0:
			d = d.ByHex()
		case 1:
			d = d.ByBase32()
		case 2:
			d = d.ByBase32Hex()
		case 3:
			d = d.ByBase45()
		case 4:
			d = d.ByBase58()
		case 5:
			d = d.ByBase62()
		case 6:
			d = d.ByBase64()
		case 7:
			d = d.ByBase64Url()
		case 8:
			d = d.ByBase85()
		case 9:
			d = d.ByBase91()
		case 10:
			d = d.ByBase100()
		case 11:
			d = d.ByMorse()
		default:
			d = d.ByUnicode()
		}
		_ = d.ToBytes()
		return 0
	}
	if len(in) < 32 {
		return -1
	}
	key, nonce, ct := in[:16], in[16:28], in[28:]
	d := dongle.Decrypt.FromRawFile(newFile(ct))
	switch sel {
	case 14:
		c := cipher.NewAesCipher(cipher.CBC)
		c.SetKey(key)
		c.SetIV(in[16:32])
		c.SetPadding(cipher.PKCS7)
		d = d.ByAes(c)
	case 15:
		c := cipher.NewAesCipher(cipher.CTR)
		c.SetKey(key)
		c.SetIV(in[16:32])
		d = d.ByAes(c)
	case 16:
		c := cipher.NewRc4Cipher()
		c.SetKey(key)
		d = d.ByRc4(c)
	case 17:
		c := cipher.NewAesCipher(cipher.GCM)
		c.SetKey(key)
		c.SetNonce(nonce)
		d = d.ByAes(c)
	default:
		c := cipher.NewChaCha20Cipher()
		c.SetKey(append(append([]byte{}, key...), in[:16]...))
		c.SetNonce(nonce)
		d = d.ByChaCha20(c)
	}
	_ = d.ToBytes()
	return 0
}
