// Package fuzz_decode fuzzes every dongle decoder: the first byte selects the codec.
package fuzz_decode

import "github.com/dromara/dongle"

// Fuzz is the go-fuzz entry point (LLVMFuzzerTestOneInput after go-fuzz-build -libfuzzer).
func Fuzz(input []byte) int {
	// libFuzzer hands over a read-only buffer; some dongle paths decrypt/decode in place, so own a copy.
	data := append([]byte(nil), input...)
	if len(data) < 1 {
		return -1
	}
	sel, in := data[0]%14, data[1:]
	d := dongle.Decode.FromBytes(in)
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
		d = d.ByHex()
	case 12:
		d = d.ByMorse()
	default:
		d = d.ByUnicode()
	}
	_ = d.ToBytes()
	return 0
}
