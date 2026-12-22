// Copyright 2026 Cloudfra
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package certtool

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha1" //nolint:gosec // Only as PBKDF2's HMAC, for keys that other tools wrote.
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"

	"golang.org/x/crypto/scrypt"
)

// ErrNoPrivateKeyPassword is returned when a private key is encrypted with a
// password and none was given.
var ErrNoPrivateKeyPassword = errors.New("no password to decrypt it was given")

// A key file states how much work its password check costs. These limits stop a
// crafted file from using all of the machine, and are far above what tools use.
const (
	maxPBKDF2Iterations = 10_000_000
	maxScryptMemory     = 256 << 20
	maxScryptParallel   = 16
)

var (
	oidPBES2  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidScrypt = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11591, 4, 11}

	pbkdf2Hashes = map[string]func() hash.Hash{
		"1.2.840.113549.2.7":  sha1.New,
		"1.2.840.113549.2.9":  sha256.New,
		"1.2.840.113549.2.10": sha512.New384,
		"1.2.840.113549.2.11": sha512.New,
	}
	aesCBCKeySizes = map[string]int{
		"2.16.840.1.101.3.4.1.2":  16,
		"2.16.840.1.101.3.4.1.22": 24,
		"2.16.840.1.101.3.4.1.42": 32,
	}
)

// encryptedPrivateKeyInfo is EncryptedPrivateKeyInfo of RFC 5958.
type encryptedPrivateKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Data      []byte
}

// pbes2Params is PBES2-params of RFC 8018.
type pbes2Params struct {
	KDF    pkix.AlgorithmIdentifier
	Cipher pkix.AlgorithmIdentifier
}

// pbkdf2Params is PBKDF2-params of RFC 8018.
type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	KeyLength  int                      `asn1:"optional"`
	PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
}

// scryptParams is scrypt-params of RFC 7914.
type scryptParams struct {
	Salt      []byte
	N, R, P   int
	KeyLength int `asn1:"optional"`
}

// decryptPrivateKeyPEM returns data with a password encrypted PKCS#8 key
// replaced by the plain one. Any other data is returned as it is.
func decryptPrivateKeyPEM(data []byte, password string) ([]byte, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != encryptedPKCS8PEMType {
		return data, nil
	}
	if password == "" {
		return nil, fmt.Errorf("the private key is encrypted with a password, and %w", ErrNoPrivateKeyPassword)
	}
	der, err := decryptPKCS8(block.Bytes, password)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: pkcs8PrivateKeyPEMType, Bytes: der}), nil
}

func decryptPKCS8(der []byte, password string) ([]byte, error) {
	var info encryptedPrivateKeyInfo
	if err := unmarshalAll(der, &info); err != nil {
		return nil, fmt.Errorf("cannot parse the encrypted private key: %w", err)
	}
	if !info.Algorithm.Algorithm.Equal(oidPBES2) {
		return nil, unsupportedEncryption(info.Algorithm.Algorithm)
	}
	var params pbes2Params
	if err := unmarshalAll(info.Algorithm.Parameters.FullBytes, &params); err != nil {
		return nil, fmt.Errorf("cannot parse how the private key is encrypted: %w", err)
	}
	keySize, ok := aesCBCKeySizes[params.Cipher.Algorithm.String()]
	if !ok {
		return nil, unsupportedEncryption(params.Cipher.Algorithm)
	}
	var iv []byte
	if err := unmarshalAll(params.Cipher.Parameters.FullBytes, &iv); err != nil || len(iv) != aes.BlockSize {
		return nil, errors.New("the encrypted private key has an invalid initialization vector")
	}
	if len(info.Data) == 0 || len(info.Data)%aes.BlockSize != 0 {
		return nil, errors.New("the encrypted private key is truncated")
	}

	key, err := deriveKey(params.KDF, password, keySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(info.Data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, info.Data)

	// CBC has no integrity check, so a wrong password shows up as data that is
	// not a padded key.
	errPassword := errors.New("cannot decrypt the private key: the password is wrong, or the file is damaged")
	padding := int(plain[len(plain)-1])
	if padding == 0 || padding > aes.BlockSize {
		return nil, errPassword
	}
	plain = plain[:len(plain)-padding]
	if _, err := x509.ParsePKCS8PrivateKey(plain); err != nil {
		return nil, errPassword
	}
	return plain, nil
}

func deriveKey(kdf pkix.AlgorithmIdentifier, password string, keySize int) ([]byte, error) {
	switch {
	case kdf.Algorithm.Equal(oidPBKDF2):
		var p pbkdf2Params
		if err := unmarshalAll(kdf.Parameters.FullBytes, &p); err != nil {
			return nil, fmt.Errorf("cannot parse the PBKDF2 parameters of the private key: %w", err)
		}
		if p.Iterations < 1 || p.Iterations > maxPBKDF2Iterations {
			return nil, fmt.Errorf("the encrypted private key asks for %d PBKDF2 iterations; at most %d are supported", p.Iterations, maxPBKDF2Iterations)
		}
		newHash := sha1.New
		if len(p.PRF.Algorithm) > 0 {
			var ok bool
			if newHash, ok = pbkdf2Hashes[p.PRF.Algorithm.String()]; !ok {
				return nil, unsupportedEncryption(p.PRF.Algorithm)
			}
		}
		return pbkdf2.Key(newHash, password, p.Salt, p.Iterations, keySize)
	case kdf.Algorithm.Equal(oidScrypt):
		var p scryptParams
		if err := unmarshalAll(kdf.Parameters.FullBytes, &p); err != nil {
			return nil, fmt.Errorf("cannot parse the scrypt parameters of the private key: %w", err)
		}
		if p.N < 2 || p.R < 1 || p.P < 1 || p.P > maxScryptParallel || p.N > maxScryptMemory/128/p.R {
			return nil, fmt.Errorf("the encrypted private key has unsupported scrypt parameters N=%d, r=%d, p=%d", p.N, p.R, p.P)
		}
		return scrypt.Key([]byte(password), p.Salt, p.N, p.R, p.P, keySize)
	}
	return nil, unsupportedEncryption(kdf.Algorithm)
}

func unsupportedEncryption(oid asn1.ObjectIdentifier) error {
	return fmt.Errorf("the private key is encrypted with an unsupported algorithm (%s); convert it with `openssl pkcs8 -topk8 -v2 aes-256-cbc -in key.pem -out key-aes.pem`", oid)
}

func unmarshalAll(der []byte, v any) error {
	rest, err := asn1.Unmarshal(der, v)
	if err == nil && len(rest) > 0 {
		err = fmt.Errorf("%d bytes of trailing data", len(rest))
	}
	return err
}
