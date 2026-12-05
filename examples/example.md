# Examples

This folder contains runnable, self-contained examples that show how to use the `go-partition-generator` library.
Each subdirectory holds its own program that can be executed directly with `go run .`.

| Path | Purpose |
| --- | --- |
| [`generate/generate.go`](generate/generate.go) | Generate a **plaintext** (unencrypted) NVS partition. |
| [`encrypt/encrypt.go`](encrypt/encrypt.go) | Generate an **AES-XTS encrypted** NVS partition. |

## How to run

From any example's folder, simply run:

```sh
go run .
```

It write the resulting partition image to `output.bin` in the current working directory.

## Common setup

Both examples share the same small set of `InputEntry` values organized into two namespaces:

```go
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
```

Rules that apply to the entry list:

- The **first entry must be a `Namespace`**.
- Keys must not exceed `15` characters.
- The `Encoding` field selects the data type (`u8`/`i8`/`u16`/`i16`/`u32`/`i32`/`u64`/`i64`),
  or a string/binary encoding (`binary`, `base64`, `hex2bin`, `file`).

The partition generation config:

```go
nvsConfig := gopartgen.NvsGenConfig{
    Version: gopartgen.Version2,
    Size:    0x2000, // Size must always be a multiple of 0x1000 (4096)
}
```

- `Version` must be `Version1` or `Version2`.
  - **V1** allows blobs up to 1984 bytes.
  - **V2** allows larger blobs across multiple pages, up to 4000 bytes.
- `Size` is the total partition size and **must be a multiple of 4096 bytes**.

---

## 1. `generate` — Unencrypted partition

**File:** [`generate/generate.go`](generate/generate.go)

**What it does:** Builds an NVS partition from the sample entries **without encryption** and writes the resulting image to `output.bin`.

**Output:** a file named `output.bin` is written to the working directory.

---

## 2. `encrypt` — AES-XTS encrypted partition

**File:** [`encrypt/encrypt.go`](encrypt/encrypt.go)

**What it does:** Builds the same NVS partition but **encrypts it with AES-XTS** using a freshly generated random key, then writes the encrypted image to `encrypted.bin` and the encryption keys to `key.bin`.


Notes on the key handling:

- `gopartgen.GenerateKey` returns a 4096-byte key buffer:
  - The **first 64 bytes** are the AES-XTS key.
  - The remainder is padded with `0xff`.
  - A **CRC32 (IEEE)** is stored little-endian at offset 64.
- Only the first 64 bytes are passed to `NvsEncryptionKey.Key`.

**Output:** 2 files `output.bin` (encrypted NVS image) and `key.bin` (encryption keys) are written to the working directory.
