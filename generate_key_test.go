package gopartgen

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"
)

func TestGenerateKey_Random_BufferShape(t *testing.T) {
	key, _, err := GenerateKey(NvsKeyConfig{ProtectHmac: false})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	// 64-byte key + CRC32 + padding to one full page.
	wantLen := PageMaxSize
	if len(key) != wantLen {
		t.Fatalf("buffer length = %d, want %d", len(key), wantLen)
	}

	// Bytes 64..4095 are 0xff padding (CRC sits at 64..68).
	for i := 68; i < PageMaxSize; i++ {
		if key[i] != 0xff {
			t.Fatalf("expected 0xff padding at %d, got 0x%02x", i, key[i])
		}
	}

	// Stored CRC uses init 0xFFFFFFFF over the 64-byte key (see GenerateKey).
	stored := binary.LittleEndian.Uint32(key[64:68])
	want := crc32.Update(0xFFFFFFFF, crc32.IEEETable, key[:64])
	if stored != want {
		t.Fatalf("stored CRC = %08x, want %08x", stored, want)
	}
}

func TestGenerateKey_Random_IsRandom(t *testing.T) {
	a, _, err := GenerateKey(NvsKeyConfig{ProtectHmac: false})
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := GenerateKey(NvsKeyConfig{ProtectHmac: false})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a[:64], b[:64]) {
		t.Fatal("two random keys are identical; not actually random")
	}
}

func TestGenerateKey_ProtectHmac_Deterministic(t *testing.T) {
	hmacKey := make([]byte, KeyLength)
	for i := range hmacKey {
		hmacKey[i] = byte(i)
	}

	a, _, err := GenerateKey(NvsKeyConfig{
		ProtectHmac:  true,
		GenerateHmac: false,
		HmacKey:      hmacKey,
	})
	if err != nil {
		t.Fatal(err)
	}

	b, _, err := GenerateKey(NvsKeyConfig{
		ProtectHmac:  true,
		GenerateHmac: false,
		HmacKey:      hmacKey,
	})
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(a, b) {
		t.Fatal("HMAC-derived keys are not deterministic for the same HMAC key")
	}
}

func TestGenerateKey_ProtectHmac_DifferentHmacKey(t *testing.T) {
	mk := func(seed byte) []byte {
		k := make([]byte, KeyLength)
		for i := range k {
			k[i] = seed
		}
		return k
	}

	a, _, err := GenerateKey(NvsKeyConfig{ProtectHmac: true, HmacKey: mk(0x00)})
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := GenerateKey(NvsKeyConfig{ProtectHmac: true, HmacKey: mk(0x01)})
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Equal(a[:64], b[:64]) {
		t.Fatal("different HMAC keys should derive different encryption keys")
	}
}

func TestGenerateKey_ProtectHmac_CRCValid(t *testing.T) {
	hmacKey := make([]byte, KeyLength)
	for i := range hmacKey {
		hmacKey[i] = 0x42
	}
	key, _, err := GenerateKey(NvsKeyConfig{ProtectHmac: true, HmacKey: hmacKey})
	if err != nil {
		t.Fatal(err)
	}

	stored := binary.LittleEndian.Uint32(key[64:68])
	want := crc32.Update(0xFFFFFFFF, crc32.IEEETable, key[:64])
	if stored != want {
		t.Fatalf("stored CRC = %08x, want %08x", stored, want)
	}
}

func TestGenerateKey_ProtectAndGenerateHmac_HmacIsAvailable(t *testing.T) {
	keyConfig := NvsKeyConfig{
		ProtectHmac:  true,
		GenerateHmac: true,
	}
	key, hmac, err := GenerateKey(keyConfig)
	if err != nil {
		t.Fatal(err)
	}

	if len(key) == 0 {
		t.Fatal("Encryption key was empty")
	}

	if len(hmac) == 0 {
		t.Fatal("HMAC key was empty")
	}
}

func TestFillWith(t *testing.T) {
	// src of length 4 repeated into a 32-byte dst.
	dst := make([]byte, 32)
	src := []byte{0xaa, 0xbb, 0xcc, 0xdd}
	fillWith(dst, src)

	for i := range dst {
		if dst[i] != src[i%4] {
			t.Fatalf("dst[%d]=0x%02x, want 0x%02x", i, dst[i], src[i%4])
		}
	}
}
