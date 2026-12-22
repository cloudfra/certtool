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
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunNoLocalhost(t *testing.T) {
	args := testArgs(t)
	args.Hostnames, args.NoLocalhost = "api.example.com", true
	if err := Run(t.Context(), args); err != nil {
		t.Fatalf("Run() err = %v", err)
	}
	data, err := os.ReadFile(filepath.Clean(args.PublicCertificate))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("the certificate is not PEM encoded")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.DNSNames) != 1 || len(cert.IPAddresses) != 0 {
		t.Errorf("names = %v %v, want only api.example.com", cert.DNSNames, cert.IPAddresses)
	}

	args.ExportSpec = filepath.Join(t.TempDir(), "certs.yaml")
	if err := Run(t.Context(), args); err != nil {
		t.Fatalf("Run() with --export-spec err = %v", err)
	}
	if data, err = os.ReadFile(filepath.Clean(args.ExportSpec)); err != nil || !strings.Contains(string(data), "noLocalhost: true") {
		t.Errorf("exported spec does not have noLocalhost (err = %v):\n%s", err, data)
	}
}

func TestRunNoLocalhost_Misuse(t *testing.T) {
	for name, set := range map[string]func(*Args){
		"CA":           func(a *Args) { a.CA = true },
		"code signing": func(a *Args) { a.CodeSigning = true },
		"chain":        func(a *Args) { a.Chain = "1" },
		"scenario":     func(a *Args) { *a = DefaultArgs(); a.Scenario, a.Hostnames = "web", "a.example.com" },
		"request":      func(a *Args) { a.CreateCSR, a.PublicCertificate = "app.csr", DefaultArgs().PublicCertificate },
	} {
		args := testArgs(t)
		set(&args)
		args.NoLocalhost = true
		if err := Run(t.Context(), args); err == nil || !strings.Contains(err.Error(), "--no-localhost") {
			t.Errorf("Run() with %s err = %v, want one that names --no-localhost", name, err)
		}
	}
}
