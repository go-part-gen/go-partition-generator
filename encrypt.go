package gopartgen

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
)

func Encrypt(fileConfig NvsGenConfig, keyConfig NvsKeyConfig, inputKeyFile string, keyFile string, keygen bool) error {
	slog.Info("Generating encrypted partition...")

	ext := filepath.Ext(inputKeyFile)
	if ext != ".bin" {
		slog.Error("Only `.bin` extension allowed in input", "inputKeyFile", inputKeyFile)
		return nil
	}

	if !keygen && len(inputKeyFile) == 0 {
		return fmt.Errorf("--keygen or --inputkey argument needed.")
	} else if keygen && len(inputKeyFile) != 0 {
		return fmt.Errorf("--keygen and --inputkey not allowed simultaneously.")
	} else if len(keyFile) != 0 && len(inputKeyFile) != 0 {
		slog.Warn("--inputkey argument is given. --keyfile argument will be ignored...")
	}

	encryption := NvsEncryptionKey{
		Encrypt: true,
		Config:  keyConfig,
	}

	if len(inputKeyFile) != 0 {
		ext := filepath.Ext(inputKeyFile)
		if ext != ".bin" {
			return fmt.Errorf("Only `.bin` extension allowed in inputKey. inputKeyFile=%s", inputKeyFile)
		}
		key, err := os.ReadFile(inputKeyFile)
		if err != nil {
			return err
		}
		encryption.Key = key[:64]
	}

	buffer, err := Generate(fileConfig, encryption)
	if err != nil {
		return err
	}

	outputFile, err := os.OpenFile(filepath.Join(fileConfig.OutputDir, fileConfig.OutputFilename), os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		slog.Error("Error while opening output file", "outputFile", outputFile, "error", err)
		return err
	}
	defer outputFile.Close()

	slog.Debug("Writing to disk...", "filename", outputFile.Name())
	outputFile.Write(buffer)

	slog.Info("...Done")
	return nil
}
