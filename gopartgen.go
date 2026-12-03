// Package gopartgen generates NVS (Non-Volatile Storage) flash partitions from a
// CSV description, optionally encrypting them with AES-XTS, and can decrypt
// existing partitions. It is a rewrite of Espressif's nvs_partition_generator,
// designed to be embedded as a library (e.g. in a Terraform Provider or CI/CD
// pipeline).
package gopartgen
