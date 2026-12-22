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
	"bytes"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"software.sslmate.com/src/go-pkcs12"
)

// A reused .pfx must hold the reused certificate and key and open with the
// spec's password; otherwise it is reported and left alone, because it may be
// the only copy of a key.
func TestGenerateFromSpec_RejectsWrongPFX(t *testing.T) {
	t.Parallel()
	spec := func(password string) []CertificateSpec {
		return []CertificateSpec{{CommonName: "Signing", CodeSigning: true, PFXPassword: password, Filename: "sign"}}
	}
	for _, tc := range []struct {
		name     string
		password string
		replace  func(t *testing.T, own []byte) []byte
		want     string
	}{
		{"password changed", "new", func(_ *testing.T, own []byte) []byte { return own }, "does not open with the .pfx password of the spec"},
		{"password removed", "", func(_ *testing.T, own []byte) []byte { return own }, "does not open with the .pfx password of the spec"},
		{"another key", "old", func(t *testing.T, _ []byte) []byte {
			t.Helper()
			kp, err := GenerateKeyPair(&Args{CodeSigning: true, CommonName: "Signing", PFXPassword: "old"})
			if err != nil {
				t.Fatal(err)
			}
			return kp.PFX
		}, "holds another certificate"},
		{"not a .pfx", "old", func(*testing.T, []byte) []byte { return []byte("junk") }, "cannot be read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if _, err := GenerateFromSpec(spec("old"), dir); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "sign.pfx")
			data := tc.replace(t, readFiles(t, dir, "sign.pfx")["sign.pfx"])
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := GenerateFromSpec(spec(tc.password), dir)
			if !errors.Is(err, ErrExistingFiles) || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "delete "+path) {
				t.Errorf("GenerateFromSpec() err = %v, want ErrExistingFiles containing %q and what to delete", err, tc.want)
			}
			if !bytes.Equal(readFiles(t, dir, "sign.pfx")["sign.pfx"], data) {
				t.Error("the .pfx changed, want it left alone")
			}
		})
	}
}

// A .pfx for the same certificate and key is reused however it was made: with
// the CA's certificate added, without a password, or encrypted with age.
func TestGenerateFromSpec_ReusesMatchingPFX(t *testing.T) {
	t.Parallel()
	specs := []CertificateSpec{{
		CommonName: "CA", CertificateAuthority: true, KeyType: testSpecECDSA256, Filename: "ca",
		Children: []CertificateSpec{{CommonName: "web", KeyType: testSpecECDSA256, PFX: PFXLegacy, Filename: "web"}},
	}}
	dir := t.TempDir()
	out, err := GenerateFromSpec(specs, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateFromSpec(specs, dir); err != nil {
		t.Errorf("GenerateFromSpec() with a .pfx without a password err = %v", err)
	}

	cert, key, err := ReadKeyPair(out[1].KeyPair.PublicCertificate, out[1].KeyPair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := pkcs12.Modern.Encode(key, cert, []*x509.Certificate{parseCertificatePEM(t, out[0].KeyPair.PublicCertificate)}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "web.pfx"), chain, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateFromSpec(specs, dir); err != nil {
		t.Errorf("GenerateFromSpec() with the CA in the .pfx err = %v", err)
	}
}

func TestGenerateFromSpec_ReusesEncryptedPFX(t *testing.T) {
	t.Parallel()
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	opts := SpecOptions{Encryption: &KeyEncryption{Recipients: []age.Recipient{identity.Recipient()}, Identities: []age.Identity{identity}}}
	specs := []CertificateSpec{{CommonName: "Signing", CodeSigning: true, PFXPassword: "pw"}}
	dir := t.TempDir()
	for range 2 {
		if _, err := GenerateFromSpecWithOptions(specs, dir, opts); err != nil {
			t.Fatal(err)
		}
	}
	specs[0].PFXPassword = "changed"
	if _, err := GenerateFromSpecWithOptions(specs, dir, opts); !errors.Is(err, ErrExistingFiles) {
		t.Errorf("GenerateFromSpecWithOptions() with another password err = %v, want ErrExistingFiles", err)
	}
}
