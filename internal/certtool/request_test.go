// Copyright 2022 Jeremy Edwards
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
	"context"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cloudfra/certtool/internal/logging"
	certlib "github.com/cloudfra/certtool/pkg/certtool"
)

// captureLogs returns a context whose logger records everything in the returned
// builder.
func captureLogs(t *testing.T) (context.Context, *strings.Builder) {
	t.Helper()

	logs := &strings.Builder{}
	return logging.WithLogger(t.Context(), slog.New(slog.NewTextHandler(logs, nil))), logs
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()

	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// createCSRArgs returns the options of a --create-csr run in a new directory.
func createCSRArgs(t *testing.T) Args {
	t.Helper()

	args := testArgs(t)
	// A changed --public-certificate is refused, so keep the default.
	args.PublicCertificate = DefaultArgs().PublicCertificate
	args.PFXOutput = DefaultArgs().PFXOutput
	args.CreateCSR = filepath.Join(args.OutputDir, "app.csr")
	args.CommonName, args.Hostnames, args.KeyType = "app", "app.example.com", "ECDSA-256"
	return args
}

func TestRunCreateCSR(t *testing.T) {
	ctx, logs := captureLogs(t)
	args := createCSRArgs(t)
	if err := Run(ctx, args); err != nil {
		t.Fatalf("Run() err = %v", err)
	}

	csr, err := certlib.ParseCertificateRequest(mustReadFile(t, args.CreateCSR))
	if err != nil {
		t.Fatalf("ParseCertificateRequest() err = %v", err)
	}
	if csr.Subject.CommonName != "app" || len(csr.DNSNames) != 1 || csr.DNSNames[0] != "app.example.com" {
		t.Errorf("CN = %q, DNSNames = %q, want app and app.example.com", csr.Subject.CommonName, csr.DNSNames)
	}

	block, _ := pem.Decode(mustReadFile(t, args.PrivateKey))
	if block == nil {
		t.Fatal("the private key is not PEM")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("cannot parse the private key: %v", err)
	}
	if !key.PublicKey.Equal(csr.PublicKey) {
		t.Error("the private key does not match the request")
	}
	if info, err := os.Stat(args.PrivateKey); err != nil {
		t.Error(err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("private key mode = %v, want 0600", info.Mode().Perm())
	}

	fingerprint, err := certlib.PublicKeyFingerprint(csr.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), fingerprint) {
		t.Errorf("logs = %q, want the key fingerprint %s", logs, fingerprint)
	}
	if got := countFiles(t, args.OutputDir, "*"); got != 2 {
		t.Errorf("wrote %d files, want only the request and the key", got)
	}
}

// A second run must not replace the key of a request that may already be on its
// way to be signed.
func TestRunCreateCSR_KeepsExistingKey(t *testing.T) {
	args := createCSRArgs(t)
	if err := Run(t.Context(), args); err != nil {
		t.Fatalf("Run() err = %v", err)
	}
	csr, key := mustReadFile(t, args.CreateCSR), mustReadFile(t, args.PrivateKey)

	err := Run(t.Context(), args)
	if err == nil || !strings.Contains(err.Error(), "--private-key") {
		t.Errorf("second Run() err = %v, want it to name --private-key", err)
	}
	if !bytes.Equal(csr, mustReadFile(t, args.CreateCSR)) || !bytes.Equal(key, mustReadFile(t, args.PrivateKey)) {
		t.Error("the second run changed the request or the key")
	}
}

func TestRunCreateCSR_SamePath(t *testing.T) {
	args := createCSRArgs(t)
	args.CreateCSR = args.PrivateKey
	if err := Run(t.Context(), args); err == nil || !strings.Contains(err.Error(), "same file") {
		t.Errorf("Run() err = %v, want an error about the same file", err)
	}
}

func TestValidateModesCreateCSR(t *testing.T) {
	for flag, set := range map[string]func(*Args){
		"--ca":                        func(a *Args) { a.CA = true },
		"--code-sign":                 func(a *Args) { a.CodeSigning = true },
		"--chain":                     func(a *Args) { a.Chain = "1,1" },
		"--spec":                      func(a *Args) { a.Spec = "certs.yaml" },
		"--scenario":                  func(a *Args) { a.Scenario = "web" },
		"--export-spec":               func(a *Args) { a.ExportSpec = "out.yaml" },
		"--yubikey":                   func(a *Args) { a.YubiKey = true },
		"--yubikey-generate-root":     func(a *Args) { a.YubiKeyGenerateRoot = true },
		"--parent-public-certificate": func(a *Args) { a.ParentPublicCertificate = "ca.crt" },
		"--parent-private-key":        func(a *Args) { a.ParentPrivateKey = "ca.key" },
		"--encrypt-to":                func(a *Args) { a.EncryptTo = "age1a" },
		"--public-certificate":        func(a *Args) { a.PublicCertificate = "other.crt" },
		"--validity":                  func(a *Args) { a.Validity = 1 },
	} {
		t.Run(flag, func(t *testing.T) {
			args := createCSRArgs(t)
			set(&args)
			err := Run(t.Context(), args)
			if err == nil || !strings.Contains(err.Error(), "--create-csr") || !strings.Contains(err.Error(), flag+" ") {
				t.Errorf("Run() err = %v, want it to name --create-csr and %s", err, flag)
			}
			if got := countFiles(t, args.OutputDir, "*"); got != 0 {
				t.Errorf("wrote %d files, want none", got)
			}
		})
	}
}
