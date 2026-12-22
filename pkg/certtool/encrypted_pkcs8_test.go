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
	"encoding/asn1"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudfra/certtool/internal/safefile"
)

const (
	// encryptedKeysPassword opens the keys in testdata/encrypted-keys, which
	// `openssl pkcs8 -topk8` wrote for these tests.
	encryptedKeysPassword = "correct horse"
	encryptedKeysDir      = "testdata/encrypted-keys"
)

func TestReadEncryptedPKCS8(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"pbkdf2-sha256-aes256", "pbkdf2-sha1-aes128", "pbkdf2-sha512-aes192", "scrypt-aes256"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			certFile, keyFile := filepath.Join(encryptedKeysDir, "ca.crt"), filepath.Join(encryptedKeysDir, name+".pem")

			enc := &KeyEncryption{PrivateKeyPassword: encryptedKeysPassword}
			ca, err := enc.ReadKeyPairFromFile(certFile, keyFile)
			if err != nil {
				t.Fatalf("ReadKeyPairFromFile() err = %v", err)
			}
			leaf, err := GenerateKeyPair(&Args{ParentKeyPair: ca, CommonName: "leaf"})
			if err != nil {
				t.Fatalf("GenerateKeyPair() with the decrypted parent err = %v", err)
			}
			if err := parseCertificatePEM(t, leaf.PublicCertificate).CheckSignatureFrom(parseCertificatePEM(t, ca.PublicCertificate)); err != nil {
				t.Errorf("the decrypted key is not the CA's: %v", err)
			}

			enc.PrivateKeyPassword = "wrong password"
			if _, err := enc.ReadKeyPairFromFile(certFile, keyFile); err == nil || !strings.Contains(err.Error(), "password is wrong") || strings.Contains(err.Error(), "wrong password") {
				t.Errorf("ReadKeyPairFromFile() with a wrong password err = %v, want one that does not repeat it", err)
			}
			if _, err := ReadKeyPairFromFile(certFile, keyFile); !errors.Is(err, ErrNoPrivateKeyPassword) {
				t.Errorf("ReadKeyPairFromFile() without a password err = %v, want ErrNoPrivateKeyPassword", err)
			}
		})
	}
}

func TestReadEncryptedPKCS8_Unsupported(t *testing.T) {
	t.Parallel()
	enc := &KeyEncryption{PrivateKeyPassword: encryptedKeysPassword}
	for name, want := range map[string]string{
		"des3":                       "openssl pkcs8 -topk8 -v2 aes-256-cbc",
		"pbes1":                      "openssl pkcs8 -topk8 -v2 aes-256-cbc",
		"pbkdf2-too-many-iterations": "20000000 PBKDF2 iterations",
	} {
		if _, err := enc.ReadPrivateFile(filepath.Join(encryptedKeysDir, name+".pem")); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ReadPrivateFile(%s) err = %v, want it to contain %q", name, err, want)
		}
	}
}

// A key file that asks for too much memory is refused before any is used.
func TestDeriveKey_ScryptLimits(t *testing.T) {
	t.Parallel()
	for name, p := range map[string]scryptParams{
		"memory":         {N: 1 << 30, R: 8, P: 1},
		"large r":        {N: 2, R: 1 << 40, P: 1},
		"parallel":       {N: 1 << 14, R: 8, P: 1 << 20},
		"zero r":         {N: 1 << 14, P: 1},
		"negative N":     {N: -8, R: 8, P: 1},
		"not power of 2": {N: 1000, R: 8, P: 1},
	} {
		p.Salt = []byte("salt")
		der, err := asn1.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		kdf := pbes2Params{}.KDF
		kdf.Algorithm, kdf.Parameters = oidScrypt, asn1.RawValue{FullBytes: der}
		if _, err := deriveKey(kdf, "password", 32); err == nil {
			t.Errorf("deriveKey() with %s err = nil, want an error", name)
		}
	}
}

func FuzzDecryptPKCS8(f *testing.F) {
	f.Add([]byte("junk"))
	f.Fuzz(func(t *testing.T, der []byte) {
		if plain, err := decryptPKCS8(der, encryptedKeysPassword); err == nil && len(plain) == 0 {
			t.Error("decryptPKCS8() returned neither a key nor an error")
		}
	})
}

// A spec reuses a CA whose key somebody encrypted with a password, and leaves
// the encrypted file as it is.
func TestSpecReusesEncryptedPKCS8(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	copyFile := func(from, to string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Clean(filepath.Join(encryptedKeysDir, from)))
		if err != nil {
			t.Fatal(err)
		}
		if err := safefile.WritePrivate(filepath.Join(dir, to), data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	copyFile("ca.crt", "ca.crt")
	key := copyFile("scrypt-aes256.pem", "ca.key")
	specs := []CertificateSpec{{
		CommonName: "Encrypted CA", CertificateAuthority: true, Filename: "ca",
		Children: []CertificateSpec{{CommonName: "leaf", Filename: "leaf"}},
	}}

	if _, err := GenerateFromSpecWithOptions(specs, dir, SpecOptions{}); !errors.Is(err, ErrExistingFiles) || !errors.Is(err, ErrNoPrivateKeyPassword) {
		t.Errorf("GenerateFromSpecWithOptions() without the password err = %v", err)
	}
	results, err := GenerateFromSpecWithOptions(specs, dir, SpecOptions{Encryption: &KeyEncryption{PrivateKeyPassword: encryptedKeysPassword}})
	if err != nil {
		t.Fatalf("GenerateFromSpecWithOptions() err = %v", err)
	}
	if !results[0].Reused || results[1].Reused {
		t.Errorf("reused CA %t, leaf %t; want only the CA reused", results[0].Reused, results[1].Reused)
	}
	after, err := os.ReadFile(filepath.Clean(filepath.Join(dir, "ca.key")))
	if err != nil || string(after) != string(key) {
		t.Errorf("the encrypted key file changed (err = %v)", err)
	}
}
