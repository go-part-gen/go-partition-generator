package gopartgen

import (
	"encoding/binary"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	crypto "github.com/go-part-gen/go-partition-generator/internal"
)

func Decrypt(fileConfig NvsDecryptConfig) ([]byte, error) {
	slog.Info("Decrypting partition...")

	ext := filepath.Ext(fileConfig.InputFilename)
	if ext != ".bin" {
		slog.Error("Only `.bin` extension allowed in input", "input", fileConfig.InputFilename)
		return nil, nil
	}

	fileBuffer, err := os.ReadFile(fileConfig.InputFilename)
	if err != nil {
		slog.Error("Error while reading input file", "input", fileConfig.InputFilename)
		return nil, err
	}

	keyBuffer, err := os.ReadFile(fileConfig.InputKeyFile)
	if err != nil {
		slog.Error("Error while reading key file", "key", fileConfig.InputKeyFile)
		return nil, err
	}

	data, err := decryptInputWithKey(fileBuffer, keyBuffer[:KeyLength*2])

	slog.Info("...Done")
	return data, err
}

func decryptInputWithKey(input []byte, key []byte) ([]byte, error) {
	decryptedEntryCount := 0
	fileEntryCount := 0
	pageCount := 0
	startEntryOffset := 0
	emptyEntry := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	output := make([]byte, 0)

	for {
		if startEntryOffset >= len(input) {
			break
		}
		if fileEntryCount == 128 {
			decryptedEntryCount = 0
			fileEntryCount = 0
			pageCount++
		}
		buffer := input[startEntryOffset : startEntryOffset+PageEntrySize]

		if !slices.Equal(buffer, emptyEntry) && fileEntryCount >= 2 {
			slog.Debug("Decrypting entry...", "fileEntryCount", fileEntryCount)
			relAddr := pageCount*PageMaxSize + PageFirstEntryOffset
			offset := decryptedEntryCount * PageEntrySize
			address := relAddr + offset
			data, err := decryptData(buffer, uint64(address), key)
			if err != nil {
				slog.Error("Error while decrypting input", "entryNumber", fileEntryCount, "page", pageCount)
				return nil, err
			}
			buffer = data
			decryptedEntryCount++
		}
		//writeEntryCount := pageCount*PageMaxSize + fileEntryCount
		//start := startEntryOffset + writeEntryCount*PageEntrySize
		//end := PageEntrySize
		output = append(output, buffer...)
		slog.Debug("Decrypted data appended", "newLength", len(output))
		fileEntryCount++
		startEntryOffset += PageEntrySize
	}
	return output, nil
}

func decryptData(data []byte, tweak uint64, key []byte) ([]byte, error) {
	c, err := crypto.NewCipher(key)
	if err != nil {
		return nil, err
	}
	output := make([]byte, len(data))

	var tmp [16]byte
	binary.LittleEndian.PutUint64(tmp[:], tweak)

	slog.Debug("Decrypt params", "tweak", tmp)
	c.Decrypt(output, data, tmp) // one 512/4096-byte sector

	return output, nil
}
