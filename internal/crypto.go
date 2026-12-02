package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
)

type Cipher struct {
	dataKey  cipher.Block
	tweakKey cipher.Block
}

func NewCipher(key []byte) (*Cipher, error) {
	if len(key) != 32 && len(key) != 64 {
		return nil, errors.New("XTS key must be 32 or 64 bytes")
	}

	half := len(key) / 2

	dataKey, err := aes.NewCipher(key[:half])
	if err != nil {
		return nil, err
	}

	tweakKey, err := aes.NewCipher(key[half:])
	if err != nil {
		return nil, err
	}

	return &Cipher{
		dataKey:  dataKey,
		tweakKey: tweakKey,
	}, nil
}

// mulX multiplies a tweak by x in GF(2^128).
func mulX(t *[16]byte) {
	var carry byte

	for i := range 16 {
		next := t[i] >> 7
		t[i] = (t[i] << 1) | carry
		carry = next
	}

	if carry != 0 {
		t[0] ^= 0x87
	}
}

func (c *Cipher) crypt(dst, src []byte, rawTweak [16]byte, decrypt bool) error {
	if len(src) == 0 || len(src)%aes.BlockSize != 0 {
		return fmt.Errorf("data length must be a nonzero multiple of 16")
	}
	if len(dst) < len(src) {
		return fmt.Errorf("destination buffer too short")
	}

	// Encrypt the raw tweak with the second AES key.
	var tweak [16]byte
	c.tweakKey.Encrypt(tweak[:], rawTweak[:])

	var block [16]byte

	for off := 0; off < len(src); off += 16 {
		for j := range 16 {
			block[j] = src[off+j] ^ tweak[j]
		}

		if decrypt {
			c.dataKey.Decrypt(block[:], block[:])
		} else {
			c.dataKey.Encrypt(block[:], block[:])
		}

		for j := range 16 {
			dst[off+j] = block[j] ^ tweak[j]
		}

		mulX(&tweak)
	}

	return nil
}

func (c *Cipher) Encrypt(dst, src []byte, tweak [16]byte) error {
	return c.crypt(dst, src, tweak, false)
}

func (c *Cipher) Decrypt(dst, src []byte, tweak [16]byte) error {
	return c.crypt(dst, src, tweak, true)
}
