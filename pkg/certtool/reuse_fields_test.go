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
	"errors"
	"slices"
	"strings"
	"testing"
)

// A reused certificate must still be what the spec describes, or a policy
// change, such as a longer key or a removed hostname, would silently not
// happen.
func TestGenerateFromSpec_ReusedFieldsChanged(t *testing.T) {
	t.Parallel()
	leaf := CertificateSpec{CommonName: "leaf", KeyType: testSpecECDSA256, Filename: "leaf", Hostnames: []string{"api.example.com", "192.0.2.1"}}
	person := CertificateSpec{CommonName: "Alice", KeyType: testSpecECDSA256, Filename: "alice", EmailAddresses: []string{"alice@example.com"}}
	ca := CertificateSpec{CommonName: "CA", KeyType: testSpecECDSA256, Filename: "ca", CertificateAuthority: true}
	signing := CertificateSpec{CommonName: "Signing", CodeSigning: true, PFXPassword: "pw", Filename: "sign"}

	for _, tc := range []struct {
		name string
		spec CertificateSpec
		edit func(s *CertificateSpec)
		want string
	}{
		{"key size", leaf, func(s *CertificateSpec) { s.KeyType = "ECDSA-384" }, "has an ECDSA-256 key, but the spec asks for ECDSA-384"},
		{"key algorithm", leaf, func(s *CertificateSpec) { s.KeyType = "rsa-4096" }, "has an ECDSA-256 key, but the spec asks for RSA-4096"},
		{"CA key size", ca, func(s *CertificateSpec) { s.KeyType = "ECDSA-384" }, "has an ECDSA-256 key, but the spec asks for ECDSA-384"},
		{"code signing target", signing, func(s *CertificateSpec) { s.Target = "windows7" }, "has an ECDSA-256 key, but the spec asks for RSA-2048"},
		{"hostname removed", leaf, func(s *CertificateSpec) { s.Hostnames = s.Hostnames[:1] }, "is for api.example.com, 192.0.2.1, but the spec is for api.example.com"},
		{"hostname added", leaf, func(s *CertificateSpec) { s.Hostnames = append(slices.Clone(s.Hostnames), "web.example.com") }, "but the spec is for api.example.com, web.example.com, 192.0.2.1"},
		{"all hostnames removed", leaf, func(s *CertificateSpec) { s.Hostnames = nil }, "but the spec is for no names"},
		{"email address changed", person, func(s *CertificateSpec) { s.EmailAddresses = []string{"bob@example.com"} }, "is for alice@example.com, but the spec is for bob@example.com"},
		{"email address removed", person, func(s *CertificateSpec) { s.EmailAddresses = nil }, "allows email protection and TLS client, but the spec asks for TLS server and TLS client"},
		{"code signing dropped", signing, func(s *CertificateSpec) { s.CodeSigning = false }, "allows code signing, but the spec asks for TLS server and TLS client"},
		{"code signing added", leaf, func(s *CertificateSpec) { s.CodeSigning, s.Hostnames = true, nil }, "allows TLS server and TLS client, but the spec asks for code signing"},
		{"CA code signing added", ca, func(s *CertificateSpec) { s.CodeSigning = true }, "allows TLS server and TLS client, but the spec asks for code signing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if _, err := GenerateFromSpec([]CertificateSpec{tc.spec}, dir); err != nil {
				t.Fatal(err)
			}
			spec := tc.spec
			tc.edit(&spec)
			_, err := GenerateFromSpec([]CertificateSpec{spec}, dir)
			if !errors.Is(err, ErrExistingFiles) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("GenerateFromSpec() err = %v, want ErrExistingFiles containing %q", err, tc.want)
			}
		})
	}
}

// Different ways to write the same thing are not a change, and neither is a
// default the spec leaves to certtool.
func TestGenerateFromSpec_ReusesEquivalentFields(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		first, second CertificateSpec
	}{
		{
			"hostnames written differently",
			CertificateSpec{KeyType: testSpecECDSA256, Hostnames: []string{"API.example.com", "web.example.com:443", "::1", "::ffff:192.0.2.1"}},
			CertificateSpec{KeyType: "ecdsa-256", Hostnames: []string{" web.example.com.", "api.example.com", "api.example.com", "192.0.2.1", "[::1]:443"}},
		},
		{
			"localhost listed",
			CertificateSpec{KeyType: testSpecECDSA256},
			CertificateSpec{KeyType: testSpecECDSA256, Hostnames: []string{"localhost", "127.0.0.1"}},
		},
		{
			"key type left out",
			CertificateSpec{KeyType: testSpecECDSA256},
			CertificateSpec{},
		},
		{
			"code signing target spelled differently",
			CertificateSpec{CodeSigning: true},
			CertificateSpec{CodeSigning: true, Target: "win11"},
		},
		{
			"hostnames of a CA and of a code signing certificate, which get no names",
			CertificateSpec{KeyType: testSpecECDSA256, CertificateAuthority: true, CodeSigning: true},
			CertificateSpec{KeyType: testSpecECDSA256, CertificateAuthority: true, CodeSigning: true, Hostnames: []string{"api.example.com"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			tc.first.CommonName, tc.second.CommonName = "same", "same"
			if _, err := GenerateFromSpec([]CertificateSpec{tc.first}, dir); err != nil {
				t.Fatal(err)
			}
			out, err := GenerateFromSpec([]CertificateSpec{tc.second}, dir)
			if err != nil {
				t.Fatalf("GenerateFromSpec() again err = %v", err)
			}
			if !out[0].Reused {
				t.Error("the certificate was not reused")
			}
		})
	}
}

// A CA whose name constraints leave out the localhost names that certtool
// adds, or that the spec lists, still has its leaves reused.
func TestGenerateFromSpec_ReusesConstrainedLeaf(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	specs := []CertificateSpec{{
		CommonName: "Root", CertificateAuthority: true, KeyType: testSpecECDSA256,
		PermittedDNSDomains: []string{"example.com"}, PermittedIPRanges: []string{"192.0.2.0/24"},
		Children: []CertificateSpec{{CommonName: "api", KeyType: testSpecECDSA256, Hostnames: []string{"api.example.com", "localhost", "192.0.2.1"}}},
	}}
	for range 2 {
		if _, err := GenerateFromSpec(specs, dir); err != nil {
			t.Fatal(err)
		}
	}
}

// A CA made elsewhere, without extended key usages, may sign anything, so a
// spec can keep using it.
func TestReusedFieldsProblem_UnrestrictedCA(t *testing.T) {
	t.Parallel()
	issuer := newTestIssuer(t)
	for _, codeSigning := range []bool{false, true} {
		if msg := reusedFieldsProblem(issuer.Certificate, &Args{CA: true, CodeSigning: codeSigning}); msg != "" {
			t.Errorf("reusedFieldsProblem() with CodeSigning %t = %q, want none", codeSigning, msg)
		}
	}
}
