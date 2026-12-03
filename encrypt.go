package gopartgen

import (
	"log/slog"
)

// Encrypt generates an encrypted NVS partition from fileConfig and writes it to
// fileConfig.OutputDir/fileConfig.OutputFilename.
//
// Exactly one of keygen or inputKeyFile must be set: keygen generates a new key
// (options in keyConfig), while inputKeyFile (a ".bin" file) supplies the 64-byte
// AES-XTS key. Setting both returns an error; setting neither returns an error.
// If both keyFile and inputKeyFile are set, inputKeyFile wins and keyFile is
// ignored.
func Encrypt(entries []InputEntry, inputConfig NvsGenConfig, keyConfig NvsKeyConfig, key []byte, keygen bool) ([]byte, error) {
	slog.Info("Generating encrypted partition...")

	encryption := NvsEncryptionKey{
		Encrypt: true,
		Config:  keyConfig,
	}

	if len(key) != 0 {
		encryption.Key = key[:64]
	}

	buffer, err := Generate(entries, inputConfig, encryption)
	if err != nil {
		return nil, err
	}

	slog.Info("...Done")
	return buffer, nil
}
