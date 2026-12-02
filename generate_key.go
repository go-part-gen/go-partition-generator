package gopartgen

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"log/slog"
	"math/rand"
	"os"
	"path/filepath"
)

func GenerateKey(keyConfig NvsKeyConfig, outputPath string) ([]byte, error) {
	slog.Info("Generating key partition...")

	encryptionKey := make([]byte, KeyLength*2)
	crc := uint32(0)
	if keyConfig.ProtectHmac {
		slog.Debug("generate-key with protect HMAC flag")
		hmacKey := make([]byte, KeyLength)
		if keyConfig.GenerateHmac {
			slog.Debug("generating HMAC")
			for i := range KeyLength {
				hmacKey[i] = byte(rand.Intn(256))
			}
			outputKeyfilePath := filepath.Join(outputPath, keyConfig.OutputHmacFileName)
			slog.Debug("writing HMAC to file", "outputKeyfilePath", outputKeyfilePath)
			err := os.WriteFile(outputKeyfilePath, hmacKey, 0644)
			if err != nil {
				return nil, err
			}
		} else {
			if len(keyConfig.InputHmacKeyFile) == 0 {
				return nil, fmt.Errorf("HMAC Key input file (HMAC-based encryption scheme) missing!")
			}
			slog.Debug("reading HMAC from file", "inputHmacKeyFile", keyConfig.InputHmacKeyFile)
			buffer, err := os.ReadFile(keyConfig.InputHmacKeyFile)
			if err != nil {
				return nil, err
			}
			copy(hmacKey, buffer[:KeyLength])
		}
		slog.Debug("generating e-key")
		ekey := make([]byte, 0)
		ekeySeed := make([]byte, KeyLength)
		fillWith(ekeySeed, HmacEkeySeed[:])
		eHash := hmac.New(sha256.New, hmacKey)
		eHash.Write(ekeySeed)
		ekey = eHash.Sum(ekey)

		slog.Debug("generating t-key")
		tkey := make([]byte, 0)
		tkeySeed := make([]byte, KeyLength)
		fillWith(tkeySeed, HmacTkeySeed[:])
		tHash := hmac.New(sha256.New, hmacKey)
		tHash.Write(tkeySeed)
		tkey = tHash.Sum(tkey)

		copy(encryptionKey, ekey)
		copy(encryptionKey[32:], tkey)

		crc = crc32.Update(0xFFFFFFFF, crc32.IEEETable, encryptionKey)
	} else {
		slog.Debug("generating random keys")
		for i := range KeyLength * 2 {
			encryptionKey[i] = byte(rand.Intn(256))
		}

		crc = crc32.Update(0xFFFFFFFF, crc32.IEEETable, encryptionKey)
	}

	buffer := []byte{}
	buffer = append(buffer, encryptionKey[:]...)
	for range PageMaxSize - KeyLength*2 {
		buffer = append(buffer, 0xff)
	}
	binary.LittleEndian.PutUint32(buffer[KeyLength*2:], crc)

	slog.Info("...Done")
	return buffer, nil
}

func fillWith(dst, src []byte) {
	from := len(src)
	to := len(dst)
	repeat := to / from
	for i := range repeat {
		copy(dst[i*from:], src)
	}
}
