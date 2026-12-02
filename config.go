package gopartgen

type NvsKeyConfig struct {
	ProtectHmac        bool
	GenerateHmac       bool
	InputHmacKeyFile   string
	OutputHmacFileName string
}

type NvsGenConfig struct {
	Version        int
	InputFilename  string
	OutputFilename string
	OutputDir      string
	Size           int
}

type NvsEncryptionKey struct {
	Encrypt bool
	Key     []byte
	Config  NvsKeyConfig
}

type NvsDecryptConfig struct {
	InputFilename  string
	InputKeyFile   string
	OutputFilename string
	OutputDir      string
}
