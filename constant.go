package gopartgen

const FlagVersionLabel = "version"
const FlagOutDirLabel = "outdir"
const FlagKeyfileLabel = "keyfile"
const FlagKeygenLabel = "keygen"
const FlagInputKeyLabel = "inputkey"
const FlagKeyProtectHMAC = "key_protect_hmac"
const FlagKpHmacKeygen = "kp_hmac_keygen"
const FlagKpHmacKeyfile = "kp_hmac_keyfile"
const FlagKpHmacInputkey = "kp_hmac_inputkey"

const GlobalFlagLogDebug = "debug"
const GlobalFlagLogInfo = "info"
const GlobalFlagLogWarn = "warn"
const GlobalFlagLogError = "error"
const GlobalFlagLogSilent = "silent"

const ArgInputLabel = "input"
const ArgOutputLabel = "output"
const ArgSizeLabel = "size"
const ArgKeyLabel = "key"

const CsvHeaderKey = "key"
const CsvHeaderType = "type"
const CsvHeaderEncoding = "encoding"
const CsvHeaderValue = "value"

const CsvTypeFileLabel = "file"
const CsvTypeDataLabel = "data"
const CsvTypeNamespaceLabel = "namespace"

const CsvKeyMaxLength = 15

const CsvEncodingU8Label = "u8"
const CsvEncodingI8Label = "i8"
const CsvEncodingU16Label = "u16"
const CsvEncodingI16Label = "i16"
const CsvEncodingU32Label = "u32"
const CsvEncodingI32Label = "i32"
const CsvEncodingU64Label = "u64"
const CsvEncodingI64Label = "i64"
const CsvEncodingStringLabel = "string"
const CsvEncodingHex2BinLabel = "hex2bin"
const CsvEncodingBase64Label = "base64"
const CsvEncodingBinaryLabel = "binary"

var CsvSupportedType = [...]string{CsvTypeFileLabel, CsvTypeDataLabel, CsvTypeNamespaceLabel}
var CsvSupportedEncoding = [...]string{CsvEncodingU8Label, CsvEncodingI8Label, CsvEncodingU16Label, CsvEncodingI16Label, CsvEncodingU32Label, CsvEncodingI32Label, CsvEncodingU64Label, CsvEncodingI64Label, CsvEncodingStringLabel, CsvEncodingHex2BinLabel, CsvEncodingBase64Label, CsvEncodingBinaryLabel}
var CsvPrimitiveEncoding = [...]string{CsvEncodingU8Label, CsvEncodingI8Label, CsvEncodingU16Label, CsvEncodingI16Label, CsvEncodingU32Label, CsvEncodingI32Label, CsvEncodingU64Label, CsvEncodingI64Label}
var CsvSupportedFileEncoding = [...]string{CsvEncodingStringLabel, CsvEncodingHex2BinLabel, CsvEncodingBase64Label, CsvEncodingBinaryLabel}

var EncodingToByteValue = map[string]byte{
	CsvEncodingU8Label:     0x01,
	CsvEncodingI8Label:     0x11,
	CsvEncodingU16Label:    0x02,
	CsvEncodingI16Label:    0x12,
	CsvEncodingU32Label:    0x04,
	CsvEncodingI32Label:    0x14,
	CsvEncodingU64Label:    0x08,
	CsvEncodingI64Label:    0x18,
	CsvEncodingStringLabel: 0x21,

	CsvEncodingBinaryLabel:  0x41, // V1 binary
	CsvEncodingHex2BinLabel: 0x41, // V1 binary
	CsvEncodingBase64Label:  0x41, // V1 binary

	// BLOB_DATA : 0x42, // V2 binary
	// BLOB_INDEX : 0x48,
}

var HmacEkeySeed = [4]byte{0x5a, 0x5a, 0xbe, 0xae}
var HmacTkeySeed = [4]byte{0xa5, 0xa5, 0xde, 0xce}

const KeyLength = 32
