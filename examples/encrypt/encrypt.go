package main

import (
	"log/slog"
	"os"

	gopartgen "github.com/go-part-gen/go-partition-generator"
)

func main() {

	// Create a few entries
	entries := []gopartgen.InputEntry{

		{
			Type: gopartgen.Namespace, // First entry should always be a Namespace
			Key:  "namespace1",
		},
		{
			Type:     gopartgen.Data,
			Key:      "intValue",
			Value:    "10",
			Encoding: "i16",
		},
		{
			Type:     gopartgen.Data,
			Key:      "moreIntValue",
			Value:    "320",
			Encoding: "i16",
		},

		{
			Type: gopartgen.Namespace,
			Key:  "namespace2",
		},
		{
			Type:     gopartgen.Data,
			Key:      "someText",
			Value:    "Lorem ipsum dolor sit amet, consectetur adipiscing elit. Vivamus vitae.",
			Encoding: "i16",
		},
	}

	keyConfig := gopartgen.NvsKeyConfig{
		ProtectHmac: false, // Generate a random key
	}

	key, _, err := gopartgen.GenerateKey(keyConfig)
	if err != nil {
		slog.Error("Error while generating encryption key", "error", err)
		return
	}
	err = os.WriteFile("key.bin", key, 0644) // Write the resulting file to disk
	if err != nil {
		slog.Error("Error while writing key.bin file", "error", err)
		return
	}

	nvsConfig := gopartgen.NvsGenConfig{
		Version: gopartgen.Version2,
		Size:    0x2000, // Size should always be a multiple of 0x1000 (4096)
	}

	encryptConfig := gopartgen.NvsEncryptionKey{
		Encrypt: true,
		Config:  keyConfig,
		Key:     key[:64], // Trim off the key file CRC and Padding
	}

	buffer, err := gopartgen.Generate(entries, nvsConfig, encryptConfig)
	if err != nil {
		slog.Error("Error while generating partition file", "error", err)
		return
	}

	err = os.WriteFile("encrypted.bin", buffer, 0644) // Write the resulting file to disk
	if err != nil {
		slog.Error("Error while writing encrypted.bin file", "error", err)
		return
	}
}
