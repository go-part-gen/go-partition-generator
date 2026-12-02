<p align="center"><img src="https://raw.githubusercontent.com/go-part-gen/brand/refs/heads/main/png/color/go-part-gen.png" alt="go-partition-generator logo" width="256" height="256"></p>

# Go Partition Generator (`go-partition-generator`)

`go-partition-generator` is a Go rewrite of the [original command-line tool by Espressif](https://github.com/espressif/esp-idf/tree/master/components/nvs_flash/nvs_partition_generator) to generate **NVS (Non-Volatile Storage)** flash partitions from a simple CSV description. It can produce partitions in plaintext and AES-XTS **encrypted** partitions. It can also **decrypt** a given partition, and it can generate the encryption **keys** including HMAC-based key-protection schemes to encrypt plaintext partition.

The reason behind this rewrite was to make it simpler to create a Terraform Provider to generate and create such partition in a CI/CD pipeline context.

## Features

- Supports **primitive types** (`u8`/`i8`/`u16`/`i16`/`u32`/`i32`/`u64`/`i64`), **strings**, and **binary data** (inline `binary`, `base64`, `hex2bin`, or loaded from a `file`).
- **Namespaces** to group entries.
- **Version 1 and Version 2** multipage blob support.
    - V1 allows blobs up to 1984 bytes.
    - V2 allows larger blobs across multiple pages, up to 4000 bytes.
- **AES-XTS** encryption with two key-protection schemes:
  - Default scheme based on **Flash Encryption**.
  - Optional scheme based on the **HMAC** peripheral (`--key_protect_hmac`).

## Requirements

- **Go 1.26+**

## Using go-partition-generator

```sh
go get github.com/go-part-gen/go-partition-generator@latest
```
```go
import (
  "github.com/go-part-gen/go-partition-generator" // import as package "go-partition-generator"
)
```

## Supported platforms
`go-partition-generator` is tested against multiple versions of Go on Linux, and against the latest released version of Go on OS X and Windows. This project uses GitHub Actions for builds. To see our currently supported go versions and platforms, look at the [github workflow configuration](https://github.com/go-part-gen/go-partition-generator/blob/main/.github/workflows/test.yml).

## License

See the [LICENSE](LICENSE) file for details.

