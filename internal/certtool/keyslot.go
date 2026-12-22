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
	"crypto"
	"fmt"

	"github.com/cloudfra/certtool/internal/logging"
	certlib "github.com/cloudfra/certtool/pkg/certtool"
	"github.com/cloudfra/certtool/pkg/yubikey"
)

// validateKeySlot rejects options that --yubikey-key-slot would ignore.
func validateKeySlot(args Args) error {
	if args.YubiKeyKeySlot == "" {
		return nil
	}
	switch {
	case !args.YubiKey && args.ParentPublicCertificate == "" && args.ParentPrivateKey == "":
		return fmt.Errorf("--yubikey-key-slot needs a CA to certify the key: --yubikey, or --parent-public-certificate and --parent-private-key")
	case !args.CodeSigning && !args.CA:
		return fmt.Errorf("--yubikey-key-slot needs --code-sign or --ca: it generates a code signing key or a CA key")
	case args.CodeSigning && args.CA:
		return fmt.Errorf("--ca and --code-sign cannot be combined with --yubikey-key-slot: it generates a code signing key or a CA key, not both")
	}
	defaults := DefaultArgs()
	if !args.YubiKey && args.YubiKeySlot != defaults.YubiKeySlot {
		return fmt.Errorf("--yubikey-slot is the slot of the CA that --yubikey signs with; --yubikey-key-slot is where the new key goes")
	}
	if flag := firstSet([]flagUse{
		{"--sign-csr", args.SignCSR != ""},
		{"--create-csr", args.CreateCSR != ""},
		{"--encrypt-to", args.EncryptTo != ""},
		{"--chain", args.Chain != ""},
		{"--spec", args.Spec != ""},
		{"--scenario", args.Scenario != ""},
		{"--export-spec", args.ExportSpec != ""},
		{"--private-key", args.PrivateKey != defaults.PrivateKey},
		{"--pfx-output", args.PFXOutput != defaults.PFXOutput},
		{"--pfx-password", args.PFXPassword != ""},
		{"--yubikey-generate-root", args.YubiKeyGenerateRoot},
	}); flag != "" {
		return fmt.Errorf("%s does not apply to --yubikey-key-slot, which generates one key that never leaves the YubiKey", flag)
	}
	return nil
}

// issuedKeyArgs is certificateArgs with the key type resolved, because the
// YubiKey must know it before the certificate is made. It leaves out the
// parent, which fileIssuer reads.
func issuedKeyArgs(ctx context.Context, args Args) (*certlib.Args, error) {
	args.ParentPublicCertificate, args.ParentPrivateKey = "", ""
	certArgs, err := certificateArgs(ctx, args, nil)
	if err != nil {
		return nil, err
	}
	if certArgs.KeyType == nil {
		target := args.Target
		if target == "" {
			target = defaultCodeSignTarget
		}
		profile, err := certlib.GetProfile(target)
		if err != nil {
			return nil, err
		}
		certArgs.KeyType = &profile.KeyType
	}
	return certArgs, nil
}

// fileIssuer returns the CA in --parent-public-certificate and
// --parent-private-key.
func fileIssuer(args Args, enc *certlib.KeyEncryption) (*certlib.Issuer, error) {
	parent, err := readParent(args, enc)
	if err != nil {
		return nil, err
	}
	cert, key, err := certlib.ReadKeyPair(parent.PublicCertificate, parent.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("--parent-private-key: %w", err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("--parent-private-key: a key of type %T cannot sign certificates", key)
	}
	return &certlib.Issuer{Certificate: cert, Signer: signer}, nil
}

func runYubiKeyGenerateIssued(ctx context.Context, args Args) error {
	touchPolicy, err := yubikey.ParseTouchPolicy(args.YubiKeyTouchPolicy)
	if err != nil {
		return err
	}
	certArgs, err := issuedKeyArgs(ctx, args)
	if err != nil {
		return err
	}
	if !args.YubiKey {
		// No slot holds the CA, so errors should name the new key's.
		args.YubiKeySlot = args.YubiKeyKeySlot
	}
	token, err := openYubiKey(ctx, args)
	if err != nil {
		return err
	}
	defer closeYubiKey(ctx, token)

	var issuer *certlib.Issuer
	if args.YubiKey {
		issuer, err = token.Issuer()
	} else {
		var enc *certlib.KeyEncryption
		if enc, err = keyEncryption(args, token); err == nil {
			issuer, err = fileIssuer(args, enc)
		}
	}
	if err != nil {
		return err
	}

	logging.FromContext(ctx).Info("generating key on YubiKey", "serial", token.Serial(), "slot", args.YubiKeyKeySlot, "issuer", issuer.Certificate.Subject.CommonName)
	cert, err := token.GenerateIssuedBy(issuer, certArgs, args.YubiKeyKeySlot, touchPolicy, args.YubiKeyOverwrite)
	if err != nil {
		return err
	}
	if err := certlib.WriteCertificate(cert, args.PublicCertificate); err != nil {
		return err
	}
	logging.FromContext(ctx).Info("generated YubiKey key", "cn", cert.Subject.CommonName, "ca", cert.IsCA, "expires", cert.NotAfter, "cert", args.PublicCertificate, "serial", token.Serial(), "slot", args.YubiKeyKeySlot)
	warnFactoryDefaults(ctx, token)
	return nil
}
