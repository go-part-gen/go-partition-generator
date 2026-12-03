package gopartgen

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
)

// Generate builds an NVS partition from the CSV described by inputConfig and
// returns the complete, padded partition image as a byte slice.
func Generate(entries []InputEntry, inputConfig NvsGenConfig, encryption NvsEncryptionKey) ([]byte, error) {
	slog.Info("Generating partition...")
	if inputConfig.Size%PageMaxSize != 0 {
		return nil, fmt.Errorf("Size must be a multiple of 4096. size=%d", inputConfig.Size)
	}

	if inputConfig.Version != Version1 && inputConfig.Version != Version2 {
		return nil, fmt.Errorf("Only `1` and `2` is allowed in version. version=%d", inputConfig.Version)
	}

	if encryption.Encrypt {
		if len(encryption.Key) == 0 {
			keyBuffer, _ := GenerateKey(encryption.Config, ".")
			encryption.Key = keyBuffer[:64]
		}
		slog.Debug("Encryption key generated")
	}

	nvs := Nvs{
		Version:    inputConfig.Version,
		Size:       inputConfig.Size,
		Encryption: encryption,
	}
	for i := range entries {
		// key,type,encoding,value
		entry := entries[i]
		slog.Debug("entry", "entry", entry)
		if err := validateEntry(entry, inputConfig.Version); err != nil {
			slog.Error("Error while validating input.", "entry", entry, "error", err)
			continue
		}
		if i != 0 {
			err := writeEntry(&nvs, entry)
			if err != nil {
				return nil, err
			}
		}
	}
	slog.Info("...Done")
	return nvs.WriteToBuffer()
}

func validateEntry(entry InputEntry, version Version) error {
	if len(entry.Key) > CsvKeyMaxLength {
		return fmt.Errorf("KEY length cannot exceed %d chars. actual=%s, length=%d", CsvKeyMaxLength, entry.Key, len(entry.Key))
	}

	maxLen := 0
	if version == Version1 {
		maxLen = PageMaxBlobSizeV1
	} else {
		maxLen = PageMaxBlobSizeV2
	}

	if entry.Encoding == CsvEncodingStringLabel {
		if len(entry.Value)+1 > maxLen { // len()+1 for null terminator
			return fmt.Errorf("Value exceed max size for encoding. encoding=%s, version=%d, maxLen=%d, len=%d", entry.Encoding, version, maxLen, len(entry.Value)+1)
		}
	} else {
		if len(entry.Value) > maxLen {
			return fmt.Errorf("Value exceed max size for encoding. encoding=%s, version=%d, maxLen=%d, len=%d", entry.Encoding, version, maxLen, len(entry.Value))
		}
	}

	return nil
}

func writeEntry(nvs *Nvs, entry InputEntry) error {
	if entry.Type == Namespace {
		slog.Debug("Adding namespace", "key", entry.Key)
		nvs.AddNamespace(entry.Key)
		return nil
	} else {
		slog.Debug("Adding data", "key", entry.Key)
		return writeDataEntry(nvs, entry.Key, entry.Encoding, entry.Value)
	}
}

func writeDataEntry(nvs *Nvs, key string, encoding string, value string) error {
	parsed := ""
	switch encoding {
	case CsvEncodingU8Label:
		fallthrough
	case CsvEncodingI8Label:
		fallthrough
	case CsvEncodingU16Label:
		fallthrough
	case CsvEncodingI16Label:
		fallthrough
	case CsvEncodingU32Label:
		fallthrough
	case CsvEncodingI32Label:
		fallthrough
	case CsvEncodingI64Label:
		fallthrough
	case CsvEncodingU64Label:
		parsed = value
	case CsvEncodingBase64Label: // base64
		tmp, err := base64.StdEncoding.DecodeString(string(value))
		if err != nil {
			return err
		}
		parsed = string(tmp)
	case CsvEncodingHex2BinLabel: // hex2bin
		tmp, err := hex.DecodeString(value)
		if err != nil {
			return err
		}
		parsed = string(tmp)
	default: // string, binary
		parsed = string(value)
	}
	namespace, err := nvs.GetLastNamespace()
	if err != nil {
		return err
	}
	namespace.AddEntry(key, parsed, encoding)
	slog.Debug("Add NVS entry", "key", key, "value", parsed, "namespace", namespace.Name)
	return nil
}
