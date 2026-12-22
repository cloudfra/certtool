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
	"context"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/cloudfra/certtool/internal/logging"
	"github.com/cloudfra/certtool/internal/safefile"
	certlib "github.com/cloudfra/certtool/pkg/certtool"
)

// flagUse is an option and whether the command line set it.
type flagUse struct {
	flag string
	set  bool
}

// firstSet returns the first option in uses that was set, or "".
func firstSet(uses []flagUse) string {
	for _, u := range uses {
		if u.set {
			return u.flag
		}
	}
	return ""
}

// validateRequestModes rejects options that a certificate request mode would
// otherwise ignore.
func validateRequestModes(args Args) error {
	switch {
	case args.CreateCSR != "" && args.SignCSR != "":
		return errors.New("--create-csr and --sign-csr are mutually exclusive")
	case args.CreateCSR != "":
		return validateCreateCSR(args)
	case args.SignCSR != "":
		return validateSignCSR(args)
	}
	return nil
}

func validateCreateCSR(args Args) error {
	defaults := DefaultArgs()
	if flag := firstSet([]flagUse{
		{"--ca", args.CA},
		{"--max-path-len", args.MaxPathLen != defaults.MaxPathLen},
		{"--permitted-dns-domains", args.PermittedDNSDomains != ""},
		{"--permitted-ip-ranges", args.PermittedIPRanges != ""},
		{"--validity", args.Validity != defaults.Validity},
		{"--public-certificate", args.PublicCertificate != defaults.PublicCertificate},
		{"--code-sign", args.CodeSigning},
		{"--no-localhost", args.NoLocalhost},
		{"--pfx-output", args.PFXOutput != defaults.PFXOutput},
		{"--pfx-password", args.PFXPassword != ""},
		{"--chain", args.Chain != ""},
		{"--spec", args.Spec != ""},
		{"--scenario", args.Scenario != ""},
		{"--export-spec", args.ExportSpec != ""},
		{"--yubikey", args.YubiKey},
		{"--yubikey-generate-root", args.YubiKeyGenerateRoot},
		{"--parent-public-certificate", args.ParentPublicCertificate != ""},
		{"--parent-private-key", args.ParentPrivateKey != ""},
		{"--encrypt-to", args.EncryptTo != ""},
		{"--age-identity-file", args.AgeIdentityFile != ""},
		{"--age-yubikey", args.AgeYubiKey},
	}); flag != "" {
		return fmt.Errorf("%s does not apply to --create-csr, which only writes a key and a request for it; the CA that signs the request decides the rest", flag)
	}
	if filepath.Clean(args.CreateCSR) == filepath.Clean(args.PrivateKey) {
		return fmt.Errorf("--create-csr and --private-key are the same file, %s", args.CreateCSR)
	}
	return nil
}

func validateSignCSR(args Args) error {
	defaults := DefaultArgs()
	if flag := firstSet([]flagUse{
		{"--key-type", args.KeyType != ""},
		{"--private-key", args.PrivateKey != defaults.PrivateKey},
		{"--encrypt-to", args.EncryptTo != ""},
		{"--code-sign", args.CodeSigning},
		{"--no-localhost", args.NoLocalhost},
		{"--pfx-output", args.PFXOutput != defaults.PFXOutput},
		{"--pfx-password", args.PFXPassword != ""},
		{"--chain", args.Chain != ""},
		{"--spec", args.Spec != ""},
		{"--scenario", args.Scenario != ""},
		{"--export-spec", args.ExportSpec != ""},
		{"--yubikey-generate-root", args.YubiKeyGenerateRoot},
	}); flag != "" {
		return fmt.Errorf("%s does not apply to --sign-csr, which signs one TLS or CA certificate for the key in the request", flag)
	}
	if !args.YubiKey && args.ParentPublicCertificate == "" && args.ParentPrivateKey == "" {
		return errors.New("--sign-csr needs a CA to sign with: --yubikey, or --parent-public-certificate and --parent-private-key")
	}
	if args.CommonName == "" {
		return errors.New("--sign-csr needs --common-name: the name in the request is not used")
	}
	return nil
}

func runCreateCSR(ctx context.Context, args Args) error {
	// The key may belong to a request that is already being signed, and
	// replacing it would make that certificate useless.
	if _, err := os.Lstat(args.PrivateKey); err == nil {
		return fmt.Errorf("--private-key %s already exists; --create-csr does not replace a key, so delete it or choose another file", args.PrivateKey)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("--private-key: %w", err)
	}

	certArgs, err := certificateArgs(ctx, args, nil)
	if err != nil {
		return err
	}
	csrPEM, keyPEM, err := certlib.GenerateCertificateRequest(certArgs)
	if err != nil {
		return err
	}
	csr, err := certlib.ParseCertificateRequest(csrPEM)
	if err != nil {
		return err
	}
	fingerprint, err := certlib.PublicKeyFingerprint(csr.PublicKey)
	if err != nil {
		return err
	}

	// The request goes first, so that a failure never leaves a key behind that
	// blocks the next run.
	if err := safefile.WritePublic(args.CreateCSR, csrPEM); err != nil {
		return fmt.Errorf("--create-csr: %w", err)
	}
	// The key did not exist before, so if it does now, its path is another
	// spelling of the request's, which only the file system can tell.
	if _, err := os.Lstat(args.PrivateKey); err == nil {
		return errors.Join(fmt.Errorf("--create-csr %s and --private-key %s are the same file", args.CreateCSR, args.PrivateKey), os.Remove(args.CreateCSR))
	}
	if err := safefile.WritePrivate(args.PrivateKey, keyPEM); err != nil {
		return fmt.Errorf("--private-key: %w", err)
	}
	warnReadable(ctx, nil, args.PrivateKey)
	logging.FromContext(ctx).Info("created certificate request; compare the fingerprint when it is signed", "csr", args.CreateCSR, "key", args.PrivateKey, "fingerprint", fingerprint)
	return nil
}

func readRequest(path string) (*x509.CertificateRequest, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("--sign-csr: %w", err)
	}
	csr, err := certlib.ParseCertificateRequest(data)
	if err != nil {
		return nil, fmt.Errorf("--sign-csr %s: %w", path, err)
	}
	return csr, nil
}

// requestedNames describes the names csr asks for and whether it asks to be a
// CA. They come from another machine, so they are quoted.
func requestedNames(csr *x509.CertificateRequest) string {
	uris := make([]string, 0, len(csr.URIs))
	for _, uri := range csr.URIs {
		uris = append(uris, uri.String())
	}
	return fmt.Sprintf("subject %q, DNS names %q, IP addresses %v, emails %q, URIs %q, CA %t", csr.Subject.String(), csr.DNSNames, csr.IPAddresses, csr.EmailAddresses, uris, requestsCA(csr))
}

// requestsCA reports whether csr has a basic constraints extension that asks
// for a CA certificate.
func requestsCA(csr *x509.CertificateRequest) bool {
	for _, extension := range csr.Extensions {
		if !extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 19}) {
			continue
		}
		var constraints struct {
			IsCA       bool `asn1:"optional"`
			MaxPathLen int  `asn1:"optional"`
		}
		_, err := asn1.Unmarshal(extension.Value, &constraints)
		return err == nil && constraints.IsCA
	}
	return false
}

func runSignCSR(ctx context.Context, args Args, certArgs *certlib.Args, csr *x509.CertificateRequest) error {
	fingerprint, err := certlib.PublicKeyFingerprint(csr.PublicKey)
	if err != nil {
		return err
	}
	logging.FromContext(ctx).Info("signing certificate request; the names it asks for are not used, only those from the command line", "csr", args.SignCSR, "fingerprint", fingerprint, "requested", requestedNames(csr))

	cert, err := certlib.SignCertificateRequest(certArgs, csr)
	if err != nil {
		return err
	}
	if err := certlib.WriteCertificate(cert, args.PublicCertificate); err != nil {
		return err
	}
	logging.FromContext(ctx).Info("signed certificate request", "cn", cert.Subject.CommonName, "ca", cert.IsCA, "expires", cert.NotAfter, "cert", args.PublicCertificate)
	return nil
}
