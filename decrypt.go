package gopartgen

import (
	"encoding/binary"
	"log/slog"
	"slices"

	crypto "github.com/go-part-gen/go-partition-generator/internal"
)

// Decrypt reads the encrypted ".bin" partition at fileConfig.InputFilename,
// decrypts it using the first 64 bytes of fileConfig.InputKeyFile as the AES-XTS
// key, and returns the decrypted bytes. It does not write an output file; the
// OutputFilename and OutputDir fields of NvsDecryptConfig are reserved for API
// symmetry.
func Decrypt(fileConfig NvsDecryptConfig) ([]byte, error) {
	slog.Info("Decrypting partition...")

	data, err := decryptInputWithKey(fileConfig.Input, fileConfig.Key[:KeyLength*2])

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

	for startEntryOffset < len(input) {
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
	err = c.Decrypt(output, data, tmp) // one 512/4096-byte sector
	if err != nil {
		return nil, err
	}
	return output, nil
}
