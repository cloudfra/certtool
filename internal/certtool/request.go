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
	if args.CreateCSR == "" {
		return nil
	}
	defaults := DefaultArgs()
	if flag := firstSet([]flagUse{
		{"--ca", args.CA},
		{"--validity", args.Validity != defaults.Validity},
		{"--public-certificate", args.PublicCertificate != defaults.PublicCertificate},
		{"--code-sign", args.CodeSigning},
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
	if err := safefile.WritePrivate(args.PrivateKey, keyPEM); err != nil {
		return fmt.Errorf("--private-key: %w", err)
	}
	logging.FromContext(ctx).Info("created certificate request; compare the fingerprint when it is signed", "csr", args.CreateCSR, "key", args.PrivateKey, "fingerprint", fingerprint)
	return nil
}
