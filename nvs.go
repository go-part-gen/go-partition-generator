package gopartgen

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"log/slog"
	"slices"
	"strconv"

	crypto "github.com/go-part-gen/go-partition-generator/internal"
)

const PageMaxSize = 4096
const PageMaxEntries = 126
const PageMaxBlobSizeV1 = 1984
const PageMaxBlobSizeV2 = 4000

const PageEntrySize = 32

const PageHeaderSize = 32
const PageBitmapArraySizeInBytes = 32

const PageBitmaparrayOffset = 32
const PageFirstEntryOffset = 64

const PageChunkAny = 0xFF
const PageActive = 0xFFFFFFFE
const PageFull = 0xFFFFFFFC
const PageV1 = byte(0xFF)
const PageV2 = byte(0xFE)

type Nvs struct {
	Encryption NvsEncryptionKey
	Namespaces []NvsNamespace
	Version    int
	Pages      []NvsPage
	Size       int
}

type NvsNamespace struct {
	Name   string
	Values []NvsEntry
}

type NvsEntry struct {
	Key      string
	Value    string
	Encoding string
}

type NvsPage struct {
	// 00-31
	// 00-03 PageFull or PageActive
	// 04-07 Page index 0 based
	// 08    Version V1 or V2
	// 09-27 Padding 0xFF
	// 28-31 CRC [4:28]
	header [PageHeaderSize]byte

	// 32-63
	// bitnum = self.entry_num * 2
	// byte_idx = bitnum / 8
	// bit_offset = bitnum & 7
	// mask = ^(1 << bit_offset)
	// bitmap[byte_idx] &= mask
	//
	// To be applied after each entry in page
	bitmap [PageBitmapArraySizeInBytes]byte

	buffer     [PageMaxSize - PageHeaderSize - PageBitmapArraySizeInBytes]byte
	values     []NvsEntry
	offset     int
	version    int
	entryCount int
}

func (nvs *Nvs) AddNamespace(key string) {
	ns := NvsNamespace{Name: key}
	ns.AddEntry(key, strconv.Itoa((len(nvs.Namespaces) + 1)), CsvEncodingU8Label)
	nvs.Namespaces = append(nvs.Namespaces, ns)
}

func (nvs *Nvs) GetLastNamespace() (*NvsNamespace, error) {
	if len(nvs.Namespaces) == 0 {
		return nil, fmt.Errorf("No namespace in NVS")
	}
	return &nvs.Namespaces[len(nvs.Namespaces)-1], nil
}

func (n *NvsNamespace) AddEntry(key string, value string, encoding string) {
	n.Values = append(n.Values, NvsEntry{Key: key, Value: value, Encoding: encoding})
}

func (nvs *Nvs) getLastPage() (*NvsPage, error) {
	if len(nvs.Pages) == 0 {
		return nil, fmt.Errorf("No pages in NVS")
	}
	return &nvs.Pages[len(nvs.Pages)-1], nil
}

func preFill(buffer []byte, size int) {
	for i := range size {
		buffer[i] = 0xFF
	}
}
func preClear(buffer []byte, size int) {
	for i := range size {
		buffer[i] = 0x00
	}
}

func (nvs *Nvs) AddNewPage() (*NvsPage, error) {
	page, err := nvs.getLastPage()
	if err == nil {
		if page.entryCount >= PageMaxEntries || nvs.Version == 1 {
			binary.LittleEndian.PutUint32(page.header[:], PageFull)
		}
		page.writeBitmap()
	}
	newPage := NvsPage{}
	preFill(newPage.header[:], len(newPage.header))
	preFill(newPage.bitmap[:], len(newPage.bitmap))
	preFill(newPage.buffer[:], len(newPage.buffer))
	newPage.version = nvs.Version
	binary.LittleEndian.PutUint32(newPage.header[:], PageActive)
	binary.LittleEndian.PutUint32(newPage.header[4:], uint32(len(nvs.Pages)))
	switch nvs.Version {
	case 1:
		newPage.header[8] = PageV1
	case 2:
		newPage.header[8] = PageV2
	}
	for i := range 19 {
		newPage.header[9+i] = 0xff // from idx 9 to 27
	}
	for i := range PageBitmapArraySizeInBytes {
		newPage.bitmap[i] = 0xff
	}
	result := crc32.Update(0xFFFFFFFF, crc32.IEEETable, newPage.header[4:28])
	binary.LittleEndian.PutUint32(newPage.header[28:], result)
	nvs.Pages = append(nvs.Pages, newPage)
	return &nvs.Pages[len(nvs.Pages)-1], err
}

// Namespace type
// 00     0x00
// 01     0x01
// 02     0x01 Span ????
// 03	  0xFF chunk index -> Any Chunk ?
// 04-07  CRC32 -> [0,3]+[8,31]
// 08-23  entry Key (rpad 0x00)
// 24-31  ns index (1 based ?) (rpad 0xFF)

// Primitive type
// 00     NS index (1 based ?)
// 01     Datatype
// 02     0x01 Span ????
// 03	  0xFF chunk index -> Any Chunk ?
// 04-07  CRC32 -> [0,3]+[8,31]
// 08-23  entry Key (rpad 0x00)
// 24-31  value (rpad 0xFF)

// Varlength type
// 00     NS index (1 based ?)
// 01     Datatype (string 0x21) IF V2 + bin/b64/hex -> 0x42 BLOB DATA
// 02     0x?? (datalen + 31) / 32 + 1 (as integer, /32 need ot be floor division)
// 03	  0x?? IF V2 + bin/b64/hex -> chunk index ELSE 0xFF
// 04-07  CRC32 -> [0,3]+[8,31]
// 08-23  entry Key (rpad 0x00)
// 24-25  data length
// 26-27  ???? 0xFF 0xFF ?
// 28-31  CRC32 again ?
// 32-    Data

// To be written after all chunk ? (V2 only !, chunk across pages, v1 skip to new page)
// Varlength index
// 00     NS index (1 based ?)
// 01     0x48 BLOB IDX
// 02     0x01 Span ?
// 03	  0xFF Chunk ANY
// 04-07  CRC32 -> [0,3]+[8,31]
// 08-23  entry Key (rpad 0x00)
// 24-25  data length
// 26-27  ???? 0xFF 0xFF ?
// 28     chunk count
// 29     chunk start
// 30-31  0xFF 0xFF empty padding

func (nvs *Nvs) WriteToBuffer() ([]byte, error) {
	slog.Debug("Building pages...")
	page, _ := nvs.AddNewPage()
	for i := range nvs.Namespaces {
		ns := nvs.Namespaces[i]
		slog.Debug("processing namespace", "namespace", ns.Name)
		for j := range ns.Values {
			// check page limit
			if page.entryCount >= PageMaxEntries {
				slog.Debug("Page full, adding new one")
				page, _ = nvs.AddNewPage()
			}
			value := ns.Values[j]
			page.values = append(page.values, value)
			if slices.Contains(CsvPrimitiveEncoding[:], value.Encoding) {
				slog.Debug("primitive value", "value", value.Key)
				nvs.writePrimitive(page, value, i+1, j == 0)
			} else {
				slog.Debug("sized value", "value", value.Key)
				tmpPage, err := nvs.writeLarge(page, value, i+1)
				if err != nil {
					return nil, err
				}
				page = tmpPage
			}
		}
	}

	page.writeBitmap()
	requiredSize := len(nvs.Pages) * PageMaxSize
	if requiredSize > nvs.Size {
		return nil, fmt.Errorf("Specified size is too small for resulting file. requiredSize=%d, size=%d", requiredSize, nvs.Size)
	}

	buffer := []byte{}
	for i := range nvs.Pages {
		page := nvs.Pages[i]
		buffer = append(buffer, page.header[:]...)
		buffer = append(buffer, page.bitmap[:]...)
		buffer = append(buffer, page.buffer[:]...)
	}

	return padOutputFile(nvs, buffer), nil
}

func padOutputFile(nvs *Nvs, buffer []byte) []byte {
	remaining := nvs.Size - len(nvs.Pages)*PageMaxSize
	for range remaining {
		buffer = append(buffer, 0xFF)
	}
	return buffer
}

func (page *NvsPage) writeBitmap() {
	for i := range page.entryCount {
		base := i * 2
		index := base / 8
		offset := base & 7
		mask := ^(1 << offset)

		page.bitmap[index] &= byte(mask)
	}
}

func (nvs *Nvs) writeLarge(page *NvsPage, value NvsEntry, nsIndex int) (*NvsPage, error) {
	maxSize := 0
	switch nvs.Version {
	case 1:
		maxSize = PageMaxBlobSizeV1
	case 2:
		maxSize = PageMaxBlobSizeV2
	}
	sizeMatter := nvs.Version == 1 || value.Encoding == CsvEncodingStringLabel

	size := len(value.Value)
	if value.Encoding == CsvEncodingStringLabel {
		size += 1
	}

	if sizeMatter && size > maxSize {
		return nil, fmt.Errorf("Max size exceeded. max=%d, size=%d, value=%s", maxSize, size, value.Key)
	}

	entryCount := ((size + 31) & ^31) / 32
	totalEntryCount := entryCount + 1

	if page.entryCount+totalEntryCount >= PageMaxEntries {
		if !(nvs.Version == 2 && slices.Contains([]string{CsvEncodingHex2BinLabel, CsvEncodingBase64Label, CsvEncodingBinaryLabel}, value.Encoding)) {
			page, _ = nvs.AddNewPage()
		}
	}

	offset := page.offset
	buffer := &page.buffer

	buffer[offset+0] = byte(nsIndex)

	switch nvs.Version {
	case 1:
		buffer[offset+2] = byte(entryCount + 1) // Span
	case 2:
		if value.Encoding == CsvEncodingStringLabel {
			buffer[offset+2] = byte(entryCount + 1) // Span
		}
		buffer[offset+3] = 0xFF // Chunk
	}
	preClear(buffer[offset+8:], 16)
	copy(buffer[offset+8:], []byte(value.Key)) // Key

	switch value.Encoding {
	case CsvEncodingStringLabel:
		buffer[offset+1] = 0x21 // String
	case CsvEncodingHex2BinLabel:
		fallthrough
	case CsvEncodingBase64Label:
		fallthrough
	case CsvEncodingBinaryLabel:
		buffer[offset+1] = 0x41 // Blob
	}

	if nvs.Version == 2 && slices.Contains([]string{CsvEncodingHex2BinLabel, CsvEncodingBase64Label, CsvEncodingBinaryLabel}, value.Encoding) {
		page, _ = nvs.writeMultiEntry(value, page, nsIndex)
	} else {
		nvs.writeSingleEntry(value, page, offset, size, entryCount)
	}
	return page, nil
}

func (nvs *Nvs) writeSingleEntry(entry NvsEntry, page *NvsPage, offset int, size int, entryCount int) {
	buffer := &page.buffer
	binary.LittleEndian.PutUint16(buffer[offset+24:], uint16(size)) // Data length

	data := make([]byte, size)
	copy(data, []byte(entry.Value))
	result := crc32.Update(0xFFFFFFFF, crc32.IEEETable, data)

	binary.LittleEndian.PutUint32(buffer[offset+28:], result)

	writeCrcHeader(page, offset)

	copy(buffer[offset+PageEntrySize:], data)

	if nvs.Encryption.Encrypt {
		// Header
		newData, err := nvs.encryptData(1, buffer[offset:offset+PageEntrySize], page)
		if err != nil {
			slog.Error("error while encrypting block", "offset", offset, "error", err)
		}
		copy(buffer[offset:], newData)
	}
	page.offset += PageEntrySize
	page.entryCount++
	if nvs.Encryption.Encrypt {
		// Data
		newData, err := nvs.encryptData(entryCount, buffer[offset+PageEntrySize:offset+PageEntrySize+entryCount*PageEntrySize], page)
		if err != nil {
			slog.Error("error while encrypting block", "offset", offset+PageEntrySize, "error", err)
		}
		copy(buffer[offset+PageEntrySize:], newData)
	}
	datachunkRoundedSize := (len(data) + 31) & ^31
	datachunkEntryCount := datachunkRoundedSize / 32

	page.offset += datachunkRoundedSize
	page.entryCount += datachunkEntryCount
}

func (nvs *Nvs) writeMultiEntry(entry NvsEntry, page *NvsPage, nsIndex int) (*NvsPage, error) {
	buffer := &page.buffer

	chunkStart := 0
	chunkCount := 0
	chunkIndex := 0xff
	dataOffset := 0
	indexChunkOffset := 0
	remaining := len(entry.Value)
	tailroom := 0
	for {
		offset := page.offset
		chunkSize := 0
		tailroom = (PageMaxEntries - page.entryCount - 1) * PageEntrySize
		if tailroom < 0 {
			return nil, fmt.Errorf("Page overflow. entry=%s", entry)
		}

		chunkSize = min(tailroom, remaining)
		remaining -= chunkSize

		buffer[offset+0] = byte(nsIndex)
		buffer[offset+1] = 0x42 // Blob data

		datachunkRoundedSize := (chunkSize + 31) & ^31
		datachunkEntryCount := datachunkRoundedSize / 32
		datachunkTotalEntryCount := datachunkEntryCount + 1
		buffer[offset+2] = byte(datachunkTotalEntryCount) // Span

		chunkIndex = chunkStart + chunkCount
		buffer[offset+3] = byte(chunkIndex) // Chunk index

		preClear(buffer[offset+8:], 16)
		copy(buffer[offset+8:], []byte(entry.Key)) // Key

		data := []byte(entry.Value)
		dataChunk := data[dataOffset : dataOffset+chunkSize]
		binary.LittleEndian.PutUint16(buffer[offset+24:], uint16(chunkSize))
		result := crc32.Update(0xFFFFFFFF, crc32.IEEETable, dataChunk)
		binary.LittleEndian.PutUint32(buffer[offset+28:], result)
		writeCrcHeader(page, offset)

		if nvs.Encryption.Encrypt {
			// Header
			newData, err := nvs.encryptData(1, buffer[offset:offset+PageEntrySize], page)
			if err != nil {
				slog.Error("error while encrypting block", "offset", offset, "error", err)
			}
			copy(buffer[offset:], newData)
		}

		page.entryCount++
		indexChunkOffset += PageEntrySize
		page.offset += PageEntrySize

		copy(buffer[offset+32:], dataChunk) // Key

		if nvs.Encryption.Encrypt {
			// Data
			newData, err := nvs.encryptData(datachunkEntryCount, buffer[offset+PageEntrySize:offset+PageEntrySize+datachunkEntryCount*PageEntrySize], page)
			if err != nil {
				slog.Error("error while encrypting block", "offset", offset+PageEntrySize, "error", err)
			}
			copy(buffer[offset+PageEntrySize:], newData)
		}

		page.entryCount += datachunkEntryCount
		chunkCount++
		indexChunkOffset += datachunkRoundedSize
		dataOffset += datachunkRoundedSize
		page.offset += datachunkRoundedSize

		if remaining != 0 || (tailroom-chunkSize) < PageEntrySize {
			page, _ = nvs.AddNewPage()
			buffer = &page.buffer
			indexChunkOffset = 0
			offset = page.offset
		}

		if remaining == 0 {
			buffer[offset+indexChunkOffset] = byte(nsIndex)
			buffer[offset+indexChunkOffset+1] = 0x48 // Blob index
			buffer[offset+indexChunkOffset+2] = 0x01 // Span
			buffer[offset+indexChunkOffset+3] = 0xFF // Chunk index
			preClear(buffer[offset+indexChunkOffset+8:], 16)
			copy(buffer[offset+indexChunkOffset+8:], []byte(entry.Key)) // Key
			binary.LittleEndian.PutUint32(buffer[offset+indexChunkOffset+24:], uint32(len(entry.Value)))
			buffer[offset+indexChunkOffset+28] = byte(chunkCount)
			buffer[offset+indexChunkOffset+29] = byte(chunkStart)
			writeCrcHeader(page, offset+indexChunkOffset)

			if nvs.Encryption.Encrypt {
				// Index
				newData, err := nvs.encryptData(1, buffer[offset+indexChunkOffset:offset+indexChunkOffset+PageEntrySize], page)
				if err != nil {
					slog.Error("error while encrypting block", "offset", offset, "error", err)
				}
				copy(buffer[offset+indexChunkOffset:], newData)
			}

			page.entryCount++
			page.offset += PageEntrySize
			break
		}
	}
	return page, nil
}

func writeCrcHeader(page *NvsPage, offset int) {
	buffer := &page.buffer
	result := crc32.Update(0xFFFFFFFF, crc32.IEEETable, buffer[offset:offset+4])
	result = crc32.Update(result, crc32.IEEETable, buffer[offset+8:offset+32])
	binary.LittleEndian.PutUint32(buffer[offset+4:], result)
}

func (nvs *Nvs) writePrimitive(page *NvsPage, value NvsEntry, nsIndex int, isNamespace bool) {
	offset := page.offset
	buffer := &page.buffer
	if isNamespace {
		buffer[offset+0] = 0
	} else {
		buffer[offset+0] = byte(nsIndex)
	}
	dataType := EncodingToByteValue[value.Encoding]
	buffer[offset+1] = dataType
	buffer[offset+2] = 0x01 // Span
	buffer[offset+3] = 0xFF // Chunk

	preClear(buffer[offset+8:], 16)
	copy(buffer[offset+8:], []byte(value.Key)) // Key
	if value.Value[0] == '-' {
		data, _ := strconv.ParseInt(value.Value, 10, 64)
		binary.LittleEndian.PutUint64(buffer[offset+24:], uint64(data))
	} else {
		data, _ := strconv.ParseUint(value.Value, 10, 64)
		binary.LittleEndian.PutUint64(buffer[offset+24:], data)
	}
	switch value.Encoding {
	case CsvEncodingI8Label:
		fallthrough
	case CsvEncodingU8Label:
		buffer[offset+25] = 0xFF
		fallthrough
	case CsvEncodingI16Label:
		fallthrough
	case CsvEncodingU16Label:
		buffer[offset+26] = 0xFF
		buffer[offset+27] = 0xFF
		fallthrough
	case CsvEncodingI32Label:
		fallthrough
	case CsvEncodingU32Label:
		buffer[offset+28] = 0xFF
		buffer[offset+29] = 0xFF
		buffer[offset+30] = 0xFF
		buffer[offset+31] = 0xFF
	}

	result := crc32.Update(0xFFFFFFFF, crc32.IEEETable, buffer[offset:offset+4])
	result = crc32.Update(result, crc32.IEEETable, buffer[offset+8:offset+32])
	binary.LittleEndian.PutUint32(buffer[offset+4:], result)

	if nvs.Encryption.Encrypt {
		// Single page Header and Data
		newData, err := nvs.encryptData(1, buffer[offset:offset+PageEntrySize], page)
		if err != nil {
			slog.Error("error while encrypting block", "offset", offset, "error", err)
		}
		copy(buffer[offset:], newData)
	}

	page.entryCount++
	page.offset += PageEntrySize
}

func (nvs *Nvs) encryptData(entryCount int, data []byte, page *NvsPage) ([]byte, error) {
	encryptedData := make([]byte, 0)
	relAddr := (len(nvs.Pages)-1)*PageMaxSize + PageFirstEntryOffset
	entryIdx := page.entryCount
	startIdx := 0
	endIdx := startIdx + PageEntrySize

	for range entryCount {
		offset := entryIdx * PageEntrySize
		address := relAddr + offset

		toEncrypt := data[startIdx:endIdx]

		newData, err := encryptEntry(toEncrypt, uint64(address), nvs.Encryption)
		if err != nil {
			return nil, err
		}
		encryptedData = append(encryptedData, newData...)

		startIdx = endIdx
		endIdx = startIdx + PageEntrySize
		entryIdx += 1
	}

	return encryptedData, nil
}

func encryptEntry(data []byte, tweak uint64, encryption NvsEncryptionKey) ([]byte, error) {
	c, err := crypto.NewCipher(encryption.Key)
	if err != nil {
		return nil, err
	}
	output := make([]byte, len(data))

	var tmp [16]byte
	binary.LittleEndian.PutUint64(tmp[:], tweak)

	c.Encrypt(output, data, tmp) // one 512/4096-byte sector

	return output, nil
}
