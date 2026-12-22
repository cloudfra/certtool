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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"log/slog"
	"net/url"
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

// Only the file system knows that two spellings name one file, here through a
// link to its folder. The key must not replace the request.
func TestRunCreateCSR_SameFileOtherSpelling(t *testing.T) {
	args := createCSRArgs(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(args.OutputDir, link); err != nil {
		t.Skipf("cannot make a symbolic link: %v", err)
	}
	args.PrivateKey = filepath.Join(link, filepath.Base(args.CreateCSR))
	if err := Run(t.Context(), args); err == nil || !strings.Contains(err.Error(), "same file") {
		t.Errorf("Run() err = %v, want an error about the same file", err)
	}
	if got := countFiles(t, args.OutputDir, "*"); got != 0 {
		t.Errorf("wrote %d files, want none", got)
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
		"--max-path-len":              func(a *Args) { a.MaxPathLen = 0 },
		"--permitted-dns-domains":     func(a *Args) { a.PermittedDNSDomains = "example.com" },
		"--permitted-ip-ranges":       func(a *Args) { a.PermittedIPRanges = "192.0.2.0/24" },
		"--pfx-output":                func(a *Args) { a.PFXOutput = "app.pfx" },
		"--pfx-password":              func(a *Args) { a.PFXPassword = "secret" },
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

// newTestCA writes a self-signed CA and returns the paths of its certificate
// and key.
func newTestCA(t *testing.T) (certPath, keyPath string) {
	t.Helper()

	args := testArgs(t)
	args.CA, args.CommonName, args.KeyType = true, "Acme Root CA", "ECDSA-256"
	if err := Run(t.Context(), args); err != nil {
		t.Fatal(err)
	}
	return args.PublicCertificate, args.PrivateKey
}

// signCSRArgs returns the options that sign csr with a new CA.
func signCSRArgs(t *testing.T, csr string) Args {
	t.Helper()

	args := testArgs(t)
	args.PrivateKey, args.PFXOutput = DefaultArgs().PrivateKey, DefaultArgs().PFXOutput
	args.SignCSR, args.CommonName = csr, "Acme Issuing CA"
	args.ParentPublicCertificate, args.ParentPrivateKey = newTestCA(t)
	return args
}

func mustReadCertificate(t *testing.T, path string) *x509.Certificate {
	t.Helper()

	block, _ := pem.Decode(mustReadFile(t, path))
	if block == nil {
		t.Fatalf("%s is not PEM", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestRunSignCSR(t *testing.T) {
	request := createCSRArgs(t)
	if err := Run(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	args := signCSRArgs(t, request.CreateCSR)
	args.CA, args.MaxPathLen = true, 0
	args.PermittedDNSDomains, args.PermittedIPRanges = "example.com", "10.0.0.0/8"
	if err := Run(t.Context(), args); err != nil {
		t.Fatalf("Run() err = %v", err)
	}

	cert, root := mustReadCertificate(t, args.PublicCertificate), mustReadCertificate(t, args.ParentPublicCertificate)
	if cert.Subject.CommonName != "Acme Issuing CA" || len(cert.DNSNames) != 0 {
		t.Errorf("CN = %q, DNSNames = %q, want Acme Issuing CA and none", cert.Subject.CommonName, cert.DNSNames)
	}
	if !cert.IsCA || cert.MaxPathLen != 0 || !cert.MaxPathLenZero {
		t.Errorf("IsCA = %v, MaxPathLen = %d, want a CA with a path length of 0", cert.IsCA, cert.MaxPathLen)
	}
	if len(cert.PermittedDNSDomains) != 1 || cert.PermittedDNSDomains[0] != "example.com" || len(cert.PermittedIPRanges) != 1 || cert.PermittedIPRanges[0].String() != "10.0.0.0/8" {
		t.Errorf("permitted names = %q and %v, want example.com and 10.0.0.0/8", cert.PermittedDNSDomains, cert.PermittedIPRanges)
	}
	if err := cert.CheckSignatureFrom(root); err != nil {
		t.Errorf("the certificate is not signed by the CA: %v", err)
	}
	if _, _, err := certlib.ReadKeyPair(mustReadFile(t, args.PublicCertificate), mustReadFile(t, request.PrivateKey)); err != nil {
		t.Errorf("the certificate does not match the key of the request: %v", err)
	}
	if got := countFiles(t, args.OutputDir, "*"); got != 1 {
		t.Errorf("wrote %d files, want only the certificate", got)
	}
}

func TestRunSignCSR_LogsRequest(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := certlib.CreateCertificateRequest(&certlib.Args{CommonName: "evil", Hostnames: []string{"evil.example.com"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := certlib.PublicKeyFingerprint(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	ctx, logs := captureLogs(t)
	if err := Run(ctx, signCSRArgs(t, writeSpec(t, t.TempDir(), "app.csr", string(csrPEM)))); err != nil {
		t.Fatalf("Run() err = %v", err)
	}
	for _, want := range []string{fingerprint, "evil", "evil.example.com"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("logs = %q, want them to contain %q", logs, want)
		}
	}
}

// A request comes from another machine, so its names must not be able to forge
// a log line or send escape codes to the terminal.
func TestRequestedNames_Escaped(t *testing.T) {
	names := requestedNames(&x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "a\nlevel=INFO msg=forged"},
		DNSNames: []string{"b\x1b[2J.example.com"},
	})
	if strings.ContainsAny(names, "\n\x1b") {
		t.Errorf("requestedNames() = %q, want control characters escaped", names)
	}
	for _, want := range []string{`a\nlevel=INFO`, `b\x1b[2J.example.com`} {
		if !strings.Contains(names, want) {
			t.Errorf("requestedNames() = %s, want it to contain %s", names, want)
		}
	}
}

// The person signing should see everything a request asks for, above all to be
// a CA.
func TestRequestedNames_CAEmailsAndURIs(t *testing.T) {
	newRequest := func(t *testing.T, isCA bool) *x509.CertificateRequest {
		t.Helper()

		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		value, err := asn1.Marshal(struct {
			IsCA bool `asn1:"optional"`
		}{isCA})
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			EmailAddresses:  []string{"a@example.com"},
			URIs:            []*url.URL{{Scheme: "spiffe", Host: "example.com", Path: "/a"}},
			ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Value: value}},
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			t.Fatal(err)
		}
		return csr
	}

	names := requestedNames(newRequest(t, true))
	for _, want := range []string{"CA true", "a@example.com", "spiffe://example.com/a"} {
		if !strings.Contains(names, want) {
			t.Errorf("requestedNames() = %s, want it to contain %s", names, want)
		}
	}
	if names := requestedNames(newRequest(t, false)); !strings.Contains(names, "CA false") {
		t.Errorf("requestedNames() = %s, want CA false", names)
	}
}

func TestValidateModesSignCSR(t *testing.T) {
	for name, tc := range map[string]struct {
		set  func(*Args)
		want []string
	}{
		"no issuer": {
			func(a *Args) { a.ParentPublicCertificate, a.ParentPrivateKey = "", "" },
			[]string{"--yubikey", "--parent-public-certificate"},
		},
		"no common name": {func(a *Args) { a.CommonName = "" }, []string{"--common-name", "the name in the request is not used"}},
		"create":         {func(a *Args) { a.CreateCSR = "b.csr" }, []string{"--create-csr "}},
		"key type":       {func(a *Args) { a.KeyType = "ECDSA-256" }, []string{"--key-type "}},
		"private key":    {func(a *Args) { a.PrivateKey = "b.key" }, []string{"--private-key "}},
		"pfx output":     {func(a *Args) { a.PFXOutput = "b.pfx" }, []string{"--pfx-output "}},
		"pfx password":   {func(a *Args) { a.PFXPassword = "secret" }, []string{"--pfx-password "}},
		"encrypt":        {func(a *Args) { a.EncryptTo = "age1a" }, []string{"--encrypt-to "}},
		"code sign":      {func(a *Args) { a.CodeSigning = true }, []string{"--code-sign "}},
		"chain":          {func(a *Args) { a.Chain = "1" }, []string{"--chain "}},
		"spec":           {func(a *Args) { a.Spec = "a.yaml" }, []string{"--spec "}},
		"scenario":       {func(a *Args) { a.Scenario = "web" }, []string{"--scenario "}},
		"export":         {func(a *Args) { a.ExportSpec = "a.yaml" }, []string{"--export-spec "}},
		"generate root":  {func(a *Args) { a.YubiKeyGenerateRoot = true }, []string{"--yubikey-generate-root "}},
	} {
		t.Run(name, func(t *testing.T) {
			args := DefaultArgs()
			args.SignCSR, args.CommonName = "a.csr", "a"
			args.ParentPublicCertificate, args.ParentPrivateKey = "ca.crt", "ca.key"
			tc.set(&args)
			err := Run(t.Context(), args)
			if err == nil {
				t.Fatal("Run() err = nil")
			}
			for _, want := range append(tc.want, "--sign-csr") {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("Run() err = %v, want it to contain %q", err, want)
				}
			}
		})
	}
}

func TestRunSignCSR_BadFile(t *testing.T) {
	certificate, _ := newTestCA(t)
	for name, path := range map[string]string{
		"missing":     filepath.Join(t.TempDir(), "missing.csr"),
		"certificate": certificate,
	} {
		t.Run(name, func(t *testing.T) {
			args := signCSRArgs(t, path)
			if err := Run(t.Context(), args); err == nil || !strings.Contains(err.Error(), "--sign-csr") {
				t.Errorf("Run() err = %v, want it to name --sign-csr", err)
			}
			if got := countFiles(t, args.OutputDir, "*"); got != 0 {
				t.Errorf("wrote %d files, want none", got)
			}
		})
	}
}

// A bad request must be found before the YubiKey is opened, so it never costs a
// touch. Serial 1 is not a real YubiKey.
func TestRunSignCSR_BadFileBeforeYubiKey(t *testing.T) {
	args := testArgs(t)
	args.PrivateKey = DefaultArgs().PrivateKey
	args.YubiKey, args.YubiKeySerial, args.YubiKeyPIN = true, "1", "123456"
	args.SignCSR, args.CommonName = filepath.Join(args.OutputDir, "missing.csr"), "a"
	if err := Run(t.Context(), args); err == nil || !strings.Contains(err.Error(), "--sign-csr") {
		t.Errorf("Run() err = %v, want it to name --sign-csr", err)
	}
}
