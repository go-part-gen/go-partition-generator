package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"testing"
)

// referenceXTS is an independent AES-XTS implementation used to cross-check the
// hand-rolled Cipher against a straightforward construction of the same
// primitive. It follows the standard NIST SP 800-38E description.
func referenceXTS(t *testing.T, key []byte, rawTweak [16]byte, data []byte, encrypt bool) []byte {
	t.Helper()
	half := len(key) / 2
	dk, err := aes.NewCipher(key[:half])
	if err != nil {
		t.Fatalf("data key: %v", err)
	}
	tk, err := aes.NewCipher(key[half:])
	if err != nil {
		t.Fatalf("tweak key: %v", err)
	}

	var tweak [16]byte
	tk.Encrypt(tweak[:], rawTweak[:])

	out := make([]byte, len(data))
	for off := 0; off < len(data); off += aes.BlockSize {
		var block [16]byte
		for j := range 16 {
			block[j] = data[off+j] ^ tweak[j]
		}
		if encrypt {
			dk.Encrypt(block[:], block[:])
		} else {
			dk.Decrypt(block[:], block[:])
		}
		for j := range 16 {
			out[off+j] = block[j] ^ tweak[j]
		}

		var carry byte
		for i := range 16 {
			next := tweak[i] >> 7
			tweak[i] = (tweak[i] << 1) | carry
			carry = next
		}
		if carry != 0 {
			tweak[0] ^= 0x87
		}
	}
	return out
}

func TestNewCipher_KeyLengths(t *testing.T) {
	cases := []struct {
		name    string
		keyLen  int
		wantErr bool
	}{
		{"32 bytes", 32, false},
		{"64 bytes", 64, false},
		{"16 bytes too short", 16, true},
		{"48 bytes invalid", 48, true},
		{"0 bytes invalid", 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key := make([]byte, tc.keyLen)
			if _, err := NewCipher(key); (err != nil) != tc.wantErr {
				t.Fatalf("NewCipher len=%d err=%v, wantErr=%v", tc.keyLen, err, tc.wantErr)
			}
		})
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key := make([]byte, 64)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	plaintext := make([]byte, 160) // 10 blocks
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	c, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}

	var tweak [16]byte
	copy(tweak[:], []byte{0x01, 0x02, 0x03})

	ciphertext := make([]byte, len(plaintext))
	if err := c.Encrypt(ciphertext, plaintext, tweak); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	if bytes.Equal(ciphertext, plaintext) {
		t.Fatal("ciphertext equals plaintext; encryption is a no-op")
	}

	decrypted := make([]byte, len(plaintext))
	if err := c.Decrypt(decrypted, ciphertext, tweak); err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Fatal("round trip mismatch")
	}
}

func TestEncrypt_MatchesReference(t *testing.T) {
	key := make([]byte, 64)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 16*5)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	var tweak [16]byte
	copy(tweak[:], []byte{0xaa, 0xbb, 0x11, 0x22})

	c, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}

	got := make([]byte, len(data))
	if err := c.Encrypt(got, data, tweak); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	want := referenceXTS(t, key, tweak, data, true)
	if !bytes.Equal(got, want) {
		t.Fatal("Encrypt output does not match reference XTS implementation")
	}
}

func TestDecrypt_MatchesReference(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 16*3)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	var tweak [16]byte
	copy(tweak[:], []byte{0x5a, 0x5a, 0xbe, 0xae})

	c, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}

	got := make([]byte, len(data))
	if err := c.Decrypt(got, data, tweak); err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	want := referenceXTS(t, key, tweak, data, false)
	if !bytes.Equal(got, want) {
		t.Fatal("Decrypt output does not match reference XTS implementation")
	}
}

func TestDifferentTweaksProduceDifferentCiphertext(t *testing.T) {
	key := make([]byte, 64)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 16)
	c, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}

	var tweakA, tweakB [16]byte
	tweakA[0] = 1
	tweakB[0] = 2

	outA := make([]byte, 16)
	outB := make([]byte, 16)
	if err := c.Encrypt(outA, data, tweakA); err != nil {
		t.Fatal(err)
	}
	if err := c.Encrypt(outB, data, tweakB); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(outA, outB) {
		t.Fatal("different tweaks should yield different ciphertext")
	}
}

func TestEncrypt_ErrorCases(t *testing.T) {
	key := make([]byte, 64)
	c, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	var tweak [16]byte

	t.Run("empty src", func(t *testing.T) {
		dst := make([]byte, 16)
		if err := c.Encrypt(dst, nil, tweak); err == nil {
			t.Fatal("expected error for empty src")
		}
	})

	t.Run("src not multiple of 16", func(t *testing.T) {
		dst := make([]byte, 16)
		if err := c.Encrypt(dst, make([]byte, 15), tweak); err == nil {
			t.Fatal("expected error for non-block-aligned src")
		}
	})

	t.Run("dst too short", func(t *testing.T) {
		if err := c.Encrypt(make([]byte, 8), make([]byte, 16), tweak); err == nil {
			t.Fatal("expected error for short dst")
		}
	})
}

func TestMulX(t *testing.T) {
	// GF(2^128) multiply by x: the all-zero vector stays zero.
	var zero [16]byte
	mulX(&zero)
	for i := range zero {
		if zero[i] != 0 {
			t.Fatal("mulX(zero) should remain zero")
		}
	}

	// A known transition: 0x01...00 -> 0x02...00
	var in [16]byte
	in[0] = 0x01
	mulX(&in)
	if in[0] != 0x02 {
		t.Fatalf("mulX(0x01) = 0x%02x, want 0x02", in[0])
	}

	// Reducibility check: the top bit set (0x80) wraps with the 0x87 constant.
	var top [16]byte
	top[15] = 0x80
	mulX(&top)
	if top[0] != 0x87 {
		t.Fatalf("mulX top-bit reduction = 0x%02x, want 0x87", top[0])
	}
	for i := 1; i < 16; i++ {
		if top[i] != 0 {
			t.Fatalf("unexpected byte %d = 0x%02x after reduction", i, top[i])
		}
	}
}
