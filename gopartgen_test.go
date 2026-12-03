package gopartgen

import (
	"bytes"
	"strings"
	"testing"
)

// sampleEntries builds a minimal, valid input slice. Index 0 is intentionally
// provided because Generate() skips the first entry (i==0) by design, so the
// first slot is a throwaway and the namespace is created by entry index 1.
func sampleEntries() []InputEntry {
	return []InputEntry{
		{Type: Data, Key: "ns", Value: "0", Encoding: CsvEncodingU8Label}, // index 0: skipped by Generate
		{Type: Namespace, Key: "testns"},                                  // index 1: creates the namespace
		{Type: Data, Key: "counter", Value: "42", Encoding: CsvEncodingU16Label},
		{Type: Data, Key: "counter2", Value: "1234", Encoding: CsvEncodingU32Label},
		{Type: Data, Key: "greeting", Value: "hi", Encoding: CsvEncodingStringLabel},
	}
}

func fixedKey() []byte {
	key := make([]byte, KeyLength*2)
	for i := range key {
		key[i] = byte(i * 7)
	}
	return key
}

func TestGenerate_BufferSizeEqualsConfigSize(t *testing.T) {
	out, err := Generate(sampleEntries(), NvsGenConfig{Version: Version2, Size: PageMaxSize}, NvsEncryptionKey{Encrypt: false})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(out) != PageMaxSize {
		t.Fatalf("buffer size = %d, want %d", len(out), PageMaxSize)
	}
}

func TestGenerate_MultiPagePadding(t *testing.T) {
	size := PageMaxSize * 2
	out, err := Generate(sampleEntries(), NvsGenConfig{Version: Version2, Size: size}, NvsEncryptionKey{Encrypt: false})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(out) != size {
		t.Fatalf("buffer size = %d, want %d", len(out), size)
	}
	// Trailing bytes past the used pages must be 0xff padding.
	tail := out[PageMaxSize:]
	for i, b := range tail {
		if b != 0xff {
			t.Fatalf("tail[%d]=0x%02x, want 0xff", i, b)
		}
	}
}

func TestGenerate_SizeMustBeMultipleOfPageMaxSize(t *testing.T) {
	_, err := Generate(sampleEntries(), NvsGenConfig{Version: Version2, Size: 1000}, NvsEncryptionKey{Encrypt: false})
	if err == nil {
		t.Fatal("expected error for size not a multiple of 4096")
	}
	if !strings.Contains(err.Error(), "multiple of 4096") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestGenerate_VersionMustBe1Or2(t *testing.T) {
	_, err := Generate(sampleEntries(), NvsGenConfig{Version: 3, Size: PageMaxSize}, NvsEncryptionKey{Encrypt: false})
	if err == nil {
		t.Fatal("expected error for invalid version")
	}
	if !strings.Contains(err.Error(), "version") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestGenerate_SkipsFirstEntry(t *testing.T) {
	// If the only "content" is in index 0, it is dropped and no namespace is
	// created, so any subsequent data entry would fail. A lone namespace at
	// index 0 therefore produces an otherwise empty (but valid) partition.
	entries := []InputEntry{
		{Type: Namespace, Key: "only"},
	}
	out, err := Generate(entries, NvsGenConfig{Version: Version2, Size: PageMaxSize}, NvsEncryptionKey{Encrypt: false})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(out) != PageMaxSize {
		t.Fatalf("buffer size = %d, want %d", len(out), PageMaxSize)
	}
}

func TestValidateEntry_KeyLengthLimit(t *testing.T) {
	long := strings.Repeat("k", CsvKeyMaxLength+1)
	if err := validateEntry(InputEntry{Type: Data, Key: long, Encoding: CsvEncodingU8Label, Value: "1"}, Version2); err == nil {
		t.Fatalf("expected error for key of length %d", len(long))
	}
	ok := strings.Repeat("k", CsvKeyMaxLength)
	if err := validateEntry(InputEntry{Type: Data, Key: ok, Encoding: CsvEncodingU8Label, Value: "1"}, Version2); err != nil {
		t.Fatalf("key of max length should be valid, got %v", err)
	}
}

func TestValidateEntry_StringMaxSize(t *testing.T) {
	// string length counts the null terminator: value of PageMaxBlobSizeV1+1
	// chars means len+1 > PageMaxBlobSizeV1 -> error under V1.
	big := strings.Repeat("a", PageMaxBlobSizeV1+1)
	if err := validateEntry(InputEntry{Type: Data, Key: "k", Encoding: CsvEncodingStringLabel, Value: big}, Version1); err == nil {
		t.Fatal("expected string size overflow error under V1")
	}

	// The same value fits under V2 (larger blob limit).
	if err := validateEntry(InputEntry{Type: Data, Key: "k", Encoding: CsvEncodingStringLabel, Value: big}, Version2); err != nil {
		t.Fatalf("value should fit under V2, got %v", err)
	}
}

func TestValidateEntry_NonStringMaxSize(t *testing.T) {
	// Non-string encodings do not add the null terminator.
	big := strings.Repeat("a", PageMaxBlobSizeV1+1)
	if err := validateEntry(InputEntry{Type: Data, Key: "k", Encoding: CsvEncodingBinaryLabel, Value: big}, Version1); err == nil {
		t.Fatal("expected size overflow error for binary encoding under V1")
	}
}

func TestEncrypt_BufferSizeEqualsConfigSize(t *testing.T) {
	out, err := Encrypt(sampleEntries(), NvsGenConfig{Version: Version2, Size: PageMaxSize}, NvsKeyConfig{}, fixedKey(), false)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if len(out) != PageMaxSize {
		t.Fatalf("encrypted buffer size = %d, want %d", len(out), PageMaxSize)
	}
}

func TestEncrypt_ChangesPlaintext(t *testing.T) {
	plaintext, err := Generate(sampleEntries(), NvsGenConfig{Version: Version2, Size: PageMaxSize}, NvsEncryptionKey{Encrypt: false})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	encrypted, err := Encrypt(sampleEntries(), NvsGenConfig{Version: Version2, Size: PageMaxSize}, NvsKeyConfig{}, fixedKey(), false)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Equal(plaintext, encrypted) {
		t.Fatal("encrypted buffer is identical to plaintext")
	}
}

func TestEncrypt_DeterministicWithSameKey(t *testing.T) {
	cfg := NvsGenConfig{Version: Version2, Size: PageMaxSize}
	a, err := Encrypt(sampleEntries(), cfg, NvsKeyConfig{}, fixedKey(), false)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Encrypt(sampleEntries(), cfg, NvsKeyConfig{}, fixedKey(), false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("same key should produce identical encrypted output")
	}
}

func TestEncrypt_DifferentKeysDiffer(t *testing.T) {
	cfg := NvsGenConfig{Version: Version2, Size: PageMaxSize}
	keyA := fixedKey()
	keyB := fixedKey()
	for i := range keyB {
		keyB[i] ^= 0xFF
	}
	a, err := Encrypt(sampleEntries(), cfg, NvsKeyConfig{}, keyA, false)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Encrypt(sampleEntries(), cfg, NvsKeyConfig{}, keyB, false)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("different keys should produce different encrypted output")
	}
}

func TestEncrypt_AutoGeneratesKeyWhenEmpty(t *testing.T) {
	// No explicit key supplied: Encrypt/Generate should auto-generate one and
	// still produce a full-size partition.
	out, err := Encrypt(sampleEntries(), NvsGenConfig{Version: Version2, Size: PageMaxSize}, NvsKeyConfig{}, nil, false)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if len(out) != PageMaxSize {
		t.Fatalf("buffer size = %d, want %d", len(out), PageMaxSize)
	}
}

func TestDecrypt_PreservesLength(t *testing.T) {
	encrypted, err := Encrypt(sampleEntries(), NvsGenConfig{Version: Version2, Size: PageMaxSize}, NvsKeyConfig{}, fixedKey(), false)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	out, err := Decrypt(NvsDecryptConfig{Input: encrypted, Key: fixedKey()})
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if len(out) != len(encrypted) {
		t.Fatalf("decrypted length = %d, want %d", len(out), len(encrypted))
	}
}

// TestDecrypt_RoundTripFull verifies that Decrypt(Encrypt(x)) recovers the exact
// plaintext produced by an unencrypted Generate of the same entries. The page
// layout is [header:32][bitmap:32][entries:4032]; Decrypt leaves the header and
// bitmap (fileEntryCount 0 and 1) untouched and decrypts every real data entry,
// so the whole buffer must match.
func TestDecrypt_RoundTripFull(t *testing.T) {
	cfg := NvsGenConfig{Version: Version2, Size: PageMaxSize}
	key := fixedKey()

	plaintext, err := Generate(sampleEntries(), cfg, NvsEncryptionKey{Encrypt: false})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	encrypted, err := Encrypt(sampleEntries(), cfg, NvsKeyConfig{}, key, false)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	decrypted, err := Decrypt(NvsDecryptConfig{Input: encrypted, Key: key})
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		// Locate the first mismatch to aid debugging.
		for i := range plaintext {
			if decrypted[i] != plaintext[i] {
				t.Fatalf("round-trip mismatch at offset %d: got 0x%02x, want 0x%02x", i, decrypted[i], plaintext[i])
			}
		}
		t.Fatal("round-trip mismatch (lengths differ)")
	}
}

func TestGenerate_V2MultiChunkBinary(t *testing.T) {
	// A binary value that passes validation (<= PageMaxBlobSizeV2 = 4000) yet
	// exceeds a single page's writable tailroom (3968), forcing the
	// writeMultiEntry / chunk-indexing path (V2 only).
	value := strings.Repeat("a", PageMaxBlobSizeV2)
	entries := []InputEntry{
		{Type: Data, Key: "ns", Value: "0", Encoding: CsvEncodingU8Label}, // index 0: skipped
		{Type: Namespace, Key: "bin"},
		{Type: Data, Key: "blob", Value: value, Encoding: CsvEncodingBinaryLabel},
	}

	out, err := Generate(entries, NvsGenConfig{Version: Version2, Size: PageMaxSize * 4}, NvsEncryptionKey{Encrypt: false})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(out) != PageMaxSize*4 {
		t.Fatalf("buffer size = %d, want %d", len(out), PageMaxSize*4)
	}
}

func TestGenerate_V2MultiChunkBinaryEncryptedRoundTrip(t *testing.T) {
	value := strings.Repeat("a", PageMaxBlobSizeV2)
	entries := []InputEntry{
		{Type: Data, Key: "ns", Value: "0", Encoding: CsvEncodingU8Label}, // index 0: skipped
		{Type: Namespace, Key: "bin"},
		{Type: Data, Key: "blob", Value: value, Encoding: CsvEncodingBinaryLabel},
	}
	cfg := NvsGenConfig{Version: Version2, Size: PageMaxSize * 4}
	key := fixedKey()

	plaintext, err := Generate(entries, cfg, NvsEncryptionKey{Encrypt: false})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	encrypted, err := Encrypt(entries, cfg, NvsKeyConfig{}, key, false)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	decrypted, err := Decrypt(NvsDecryptConfig{Input: encrypted, Key: key})
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Fatal("multi-chunk encrypted partition did not round-trip")
	}
}

func TestDecrypt_AllEmptyPartitionIsIdentity(t *testing.T) {
	// A partition filled entirely with 0xff has no non-empty data entries, so
	// Decrypt must return it unchanged.
	buf := make([]byte, PageMaxSize)
	for i := range buf {
		buf[i] = 0xff
	}
	out, err := Decrypt(NvsDecryptConfig{Input: buf, Key: fixedKey()})
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(out, buf) {
		t.Fatal("all-empty partition should round-trip unchanged")
	}
}
