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

func TestGenerateKeyPair_NoLocalhost(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		hostnames []string
		wantDNS   []string
		wantIPs   []string
	}{
		{"names", []string{"api.example.com", "192.0.2.1"}, []string{"api.example.com"}, []string{"192.0.2.1"}},
		{"client without names", nil, nil, nil},
		{"localhost asked for", []string{"localhost"}, []string{"localhost"}, nil},
	} {
		cert, _ := generateCert(t, &Args{Hostnames: tc.hostnames, NoLocalhost: true})
		var ips []string
		for _, ip := range cert.IPAddresses {
			ips = append(ips, ip.String())
		}
		if !slices.Equal(cert.DNSNames, tc.wantDNS) || !slices.Equal(ips, tc.wantIPs) {
			t.Errorf("%s: names = %v %v, want %v %v", tc.name, cert.DNSNames, ips, tc.wantDNS, tc.wantIPs)
		}
	}
}

// A localhost the caller asked for is an error when the CA does not permit it,
// instead of a certificate without it.
func TestGenerateKeyPair_NoLocalhostNotPermitted(t *testing.T) {
	t.Parallel()
	_, ca := generateCert(t, &Args{CA: true, PermittedDNSDomains: []string{"example.com"}})
	args := &Args{ParentKeyPair: ca, Hostnames: []string{"localhost"}, NoLocalhost: true}
	if _, err := GenerateKeyPair(args); err == nil || !strings.Contains(err.Error(), "only permits the DNS domains example.com") {
		t.Errorf("GenerateKeyPair() err = %v, want the name constraints error", err)
	}
}

// Turning noLocalhost on is a request to narrow the certificate, so a reused
// one that still has the loopback names must not pass for it.
func TestGenerateFromSpec_NoLocalhostReuse(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	spec := []CertificateSpec{{CommonName: "api", KeyType: testSpecECDSA256, Hostnames: []string{"api.example.com"}}}
	generate := func(dir string) error {
		t.Helper()
		_, err := GenerateFromSpec(spec, dir)
		return err
	}
	if err := generate(dir); err != nil {
		t.Fatal(err)
	}
	spec[0].NoLocalhost = true
	if err := generate(dir); !errors.Is(err, ErrExistingFiles) || !strings.Contains(err.Error(), "is also for localhost") {
		t.Errorf("GenerateFromSpec() after setting noLocalhost err = %v", err)
	}

	dir = t.TempDir()
	for range 2 {
		if err := generate(dir); err != nil {
			t.Errorf("GenerateFromSpec() with noLocalhost err = %v", err)
		}
	}
	// Without noLocalhost the loopback names never matter.
	spec[0].NoLocalhost = false
	if err := generate(dir); err != nil {
		t.Errorf("GenerateFromSpec() after removing noLocalhost err = %v", err)
	}
}

func TestUnmarshalSpec_NoLocalhost(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"certificateAuthority", "codeSigning"} {
		if _, err := UnmarshalSpec([]byte("- commonName: x\n  " + kind + ": true\n  noLocalhost: true\n")); err == nil || !strings.Contains(err.Error(), "noLocalhost") {
			t.Errorf("UnmarshalSpec() with %s and noLocalhost err = %v, want an error", kind, err)
		}
	}
}
