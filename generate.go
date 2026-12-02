package gopartgen

import (
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
)

func Generate(fileConfig NvsGenConfig, encryption NvsEncryptionKey) ([]byte, error) {
	slog.Info("Generating partition...")
	if fileConfig.Size%PageMaxSize != 0 {

		return nil, fmt.Errorf("Size must be a multiple of 4096. size=%d", fileConfig.Size)
	}

	ext := filepath.Ext(fileConfig.OutputFilename)
	if ext != ".bin" {
		slog.Error("Only `.bin` extension allowed in output", "outputFilename", fileConfig.OutputFilename)
		return nil, fmt.Errorf("Only `.bin` extension allowed in output. outputFilename=%s", fileConfig.OutputFilename)
	}

	if fileConfig.Version != 1 && fileConfig.Version != 2 {
		return nil, fmt.Errorf("Only `1` and `2` is allowed in version. version=%d", fileConfig.Version)
	}

	if encryption.Encrypt {
		if len(encryption.Key) == 0 {
			keyBuffer, _ := GenerateKey(encryption.Config, ".")
			encryption.Key = keyBuffer[:64]
		}
		slog.Debug("Encryption key generated")
	}

	entries, err := readCsvFile(fileConfig.InputFilename)
	if err != nil {
		return nil, fmt.Errorf("Error while reading CSV file. InputFilename=%s, error=%w", fileConfig.InputFilename, err)
	}

	nvs := Nvs{
		Version:    fileConfig.Version,
		Size:       fileConfig.Size,
		Encryption: encryption,
	}
	for i := range entries {
		// key,type,encoding,value
		row := entries[i]
		if row[0][0] == '#' {
			continue // Skip comments
		}
		slog.Debug("csv row", "row", row)
		if err := validateEntry(row, i, fileConfig.Version); err != nil {
			slog.Error("Error while validating input.", "row", row, "error", err)
			continue
		}
		if i != 0 {
			err := writeEntry(&nvs, row)
			if err != nil {
				return nil, err
			}
		}
	}
	slog.Info("...Done")
	return nvs.WriteToBuffer()
}

func readCsvFile(inputFile string) ([][]string, error) {
	file, err := os.Open(inputFile)
	if err != nil {
		slog.Error("Unable to open input file", "inputFile", inputFile, "error", err)
		return [][]string{}, err
	}
	defer file.Close()

	csvReader := csv.NewReader(file)
	entries, err := csvReader.ReadAll()
	if err != nil {
		slog.Error("Unable to parse input file as CSV", "inputFile", inputFile, "error", err)
		return [][]string{}, err
	}

	return entries, nil
}

func validateEntry(row []string, index int, version int) error {
	// key,type,encoding,value
	key := row[0]
	dataType := row[1]
	encoding := row[2]
	value := row[3]

	if index == 0 {
		if key != CsvHeaderKey && dataType != CsvHeaderType && encoding != CsvHeaderEncoding && value != CsvHeaderValue {
			return fmt.Errorf("first line MUST be column header. expected=key,type,encoding,value actual=%s", row)
		} else {
			return nil
		}
	}

	if index == 1 && dataType != CsvTypeNamespaceLabel {
		return fmt.Errorf("first entry MUST be of type namespace. actual=%s", row)
	}

	if len(key) > CsvKeyMaxLength {
		return fmt.Errorf("KEY length cannot exceed %d chars. actual=%s, length=%d", CsvKeyMaxLength, key, len(key))
	}

	if !slices.Contains(CsvSupportedType[:], dataType) {
		return fmt.Errorf("TYPE not supported. actual=%s, supported=%s", key, CsvSupportedType)
	}

	switch dataType {
	case CsvTypeNamespaceLabel:
		if len(encoding) != 0 || len(value) != 0 {
			return fmt.Errorf("NAMESPACE entry must have `encoding` and `value` empty. actual=%s", row)
		}
	case CsvTypeFileLabel:
		if !slices.Contains(CsvSupportedFileEncoding[:], encoding) {
			return fmt.Errorf("ENCODING not supported for TYPE=file. encoding=%s, supported=%s", encoding, CsvSupportedFileEncoding)
		}
	default:
		if !slices.Contains(CsvSupportedEncoding[:], encoding) {
			return fmt.Errorf("ENCODING not supported. encoding=%s, supported=%s", encoding, CsvSupportedEncoding)
		}
	}

	actualLen, err := extractValueLength(dataType, value, encoding)
	slog.Debug("Validating data length...", "actualLen", actualLen)
	if err != nil {
		return err
	}

	maxLen := 0
	if version == 1 {
		maxLen = PageMaxBlobSizeV1
	} else {
		maxLen = PageMaxBlobSizeV2
	}

	if encoding == CsvEncodingStringLabel {
		if actualLen+1 > maxLen { // len()+1 for null terminator
			return fmt.Errorf("Value exceed max size for encoding. encoding=%s, version=%d, maxLen=%d, len=%d", encoding, version, maxLen, actualLen+1)
		}
	} else {
		if actualLen > maxLen {
			return fmt.Errorf("Value exceed max size for encoding. encoding=%s, version=%d, maxLen=%d, len=%d", encoding, version, maxLen, actualLen)
		}
	}

	return nil
}

func extractValueLength(dataType string, value string, encoding string) (int, error) {
	switch dataType {
	case CsvTypeFileLabel:
		buffer, err := os.ReadFile(value)
		if err != nil {
			return 0, err
		}
		value = string(buffer)
		fallthrough // Let the value being handle as a `data` once read
	case CsvTypeDataLabel:
		switch encoding {
		case CsvEncodingBase64Label:
			tmp, err := base64.StdEncoding.DecodeString(value)
			if err != nil {
				return 0, err
			}
			return len(tmp), nil
		case CsvEncodingHex2BinLabel: // hex2bin
			tmp, err := hex.DecodeString(value)
			if err != nil {
				return 0, err
			}
			return len(tmp), nil
		default: // string, binary
			return len(value), nil
		}
	case CsvTypeNamespaceLabel:
		return 0, nil
	default:
		return 0, fmt.Errorf("Unknown `type`. type=%s", dataType)
	}
}

func writeEntry(nvs *Nvs, row []string) error {
	// key,type,encoding,value
	key := row[0]
	dataType := row[1]
	encoding := row[2]
	value := row[3]

	switch dataType {
	case CsvTypeFileLabel:
		buffer, err := os.ReadFile(value)
		if err != nil {
			return err
		}
		writeDataEntry(nvs, key, encoding, string(buffer))
	case CsvTypeNamespaceLabel:
		nvs.AddNamespace(key)
		slog.Debug("Namespace added", "key", key)
	default:
		return writeDataEntry(nvs, key, encoding, value)
	}
	return nil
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
