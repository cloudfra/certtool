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
	if !args.YubiKey || !args.CodeSigning {
		return fmt.Errorf("--yubikey-key-slot needs --yubikey and --code-sign: it generates a code signing key certified by the CA on the YubiKey")
	}
	defaults := DefaultArgs()
	if flag := firstSet([]flagUse{
		{"--ca", args.CA},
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
		return fmt.Errorf("%s does not apply to --yubikey-key-slot, which generates one code signing key that never leaves the YubiKey", flag)
	}
	return nil
}

// issuedKeyArgs is certificateArgs with the key type resolved, because the
// YubiKey must know it before the certificate is made.
func issuedKeyArgs(ctx context.Context, args Args) (*certlib.Args, error) {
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

func runYubiKeyGenerateIssued(ctx context.Context, args Args) error {
	touchPolicy, err := yubikey.ParseTouchPolicy(args.YubiKeyTouchPolicy)
	if err != nil {
		return err
	}
	certArgs, err := issuedKeyArgs(ctx, args)
	if err != nil {
		return err
	}
	token, err := openYubiKey(ctx, args)
	if err != nil {
		return err
	}
	defer closeYubiKey(ctx, token)

	logging.FromContext(ctx).Info("generating code signing key on YubiKey", "serial", token.Serial(), "slot", args.YubiKeyKeySlot, "ca-slot", args.YubiKeySlot)
	cert, err := token.GenerateIssued(certArgs, args.YubiKeyKeySlot, touchPolicy, args.YubiKeyOverwrite)
	if err != nil {
		return err
	}
	if err := certlib.WriteCertificate(cert, args.PublicCertificate); err != nil {
		return err
	}
	logging.FromContext(ctx).Info("generated YubiKey code signing key", "cn", cert.Subject.CommonName, "expires", cert.NotAfter, "cert", args.PublicCertificate, "serial", token.Serial(), "slot", args.YubiKeyKeySlot)
	warnFactoryDefaults(ctx, token)
	return nil
}
