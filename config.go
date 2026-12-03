package gopartgen

// NvsKeyConfig configures encryption key generation and the HMAC-based
// key-protection scheme.
type NvsKeyConfig struct {
	// ProtectHmac selects the HMAC-based key-protection scheme instead of a plain
	// random key.
	ProtectHmac bool
	// GenerateHmac, when ProtectHmac is set, generates a fresh HMAC key and writes
	// it to OutputHmacFileName.
	GenerateHmac bool
	// HmacKeyFile holding the 32-byte HMAC key, used when ProtectHmac is set and
	// GenerateHmac is not.
	HmacKeyFile []byte
}

// NvsGenConfig describes the partition to generate from a CSV input file.
type NvsGenConfig struct {
	// NVS version
	Version Version
	// Size is the total partition size in bytes; it must be a multiple of 4096.
	Size int
}

// NvsEncryptionKey carries the encryption state and options used during generation.
type NvsEncryptionKey struct {
	// Encrypt enables entry encryption during generation.
	Encrypt bool
	// Key is the 64-byte AES-XTS key. If empty and Encrypt is set, a key is
	// auto-generated using Config.
	Key []byte
	// Config holds key-generation options used when auto-generating a key.
	Config NvsKeyConfig
}

// NvsDecryptConfig describes an encrypted partition to decrypt.
type NvsDecryptConfig struct {
	// Buffer of an encrypted partition file.
	Input []byte
	// Key is the 64-byte AES-XTS key.
	Key []byte
}
