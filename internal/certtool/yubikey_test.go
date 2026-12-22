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
	"os"
	"strings"
	"testing"

	"filippo.io/age"
	certlib "github.com/cloudfra/certtool/pkg/certtool"
)

func TestValidateModesYubiKey(t *testing.T) {
	testCases := []struct {
		name string
		set  func(*Args)
		want string
	}{
		{
			name: "use and generate",
			set:  func(a *Args) { a.YubiKey, a.YubiKeyGenerateRoot = true, true },
			want: "--yubikey and --yubikey-generate-root are mutually exclusive",
		},
		{
			name: "use with parent certificate",
			set:  func(a *Args) { a.YubiKey, a.ParentPublicCertificate = true, "ca.crt" },
			want: "--yubikey and --parent-public-certificate/--parent-private-key are mutually exclusive",
		},
		{
			name: "use with parent key",
			set:  func(a *Args) { a.YubiKey, a.ParentPrivateKey = true, "ca.key" },
			want: "--yubikey and --parent-public-certificate/--parent-private-key are mutually exclusive",
		},
		{
			name: "generate with chain",
			set:  func(a *Args) { a.YubiKeyGenerateRoot, a.Chain = true, "1,1" },
			want: "--yubikey-generate-root cannot be combined with",
		},
		{
			name: "generate with spec",
			set:  func(a *Args) { a.YubiKeyGenerateRoot, a.Spec = true, "certs.yaml" },
			want: "--yubikey-generate-root cannot be combined with",
		},
		{
			name: "generate with code signing",
			set:  func(a *Args) { a.YubiKeyGenerateRoot, a.CodeSigning = true, true },
			want: "--yubikey-generate-root cannot be combined with",
		},
		{
			name: "generate with export",
			set:  func(a *Args) { a.YubiKeyGenerateRoot, a.ExportSpec = true, "out.yaml" },
			want: "--yubikey-generate-root cannot be combined with",
		},
		{
			name: "generate with parent key",
			set:  func(a *Args) { a.YubiKeyGenerateRoot, a.ParentPrivateKey = true, "ca.key" },
			want: "--yubikey-generate-root cannot be combined with",
		},
		{
			name: "touch policy without generate",
			set:  func(a *Args) { a.YubiKey, a.YubiKeyTouchPolicy = true, "cached" },
			want: "only apply to --yubikey-generate-root",
		},
		{
			name: "overwrite without generate",
			set:  func(a *Args) { a.YubiKeyOverwrite = true },
			want: "only apply to --yubikey-generate-root",
		},
		{
			name: "slot without yubikey",
			set:  func(a *Args) { a.YubiKeySlot = "82" },
			want: "need --yubikey, --yubikey-generate-root, or --age-yubikey",
		},
		{
			name: "pin without yubikey",
			set:  func(a *Args) { a.YubiKeyPIN = "123456" },
			want: "need --yubikey, --yubikey-generate-root, or --age-yubikey",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			args := DefaultArgs()
			tc.set(&args)
			err := validateModes(args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("validateModes() err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestValidateModesYubiKeyAllowed(t *testing.T) {
	for name, set := range map[string]func(*Args){
		"yubikey":  func(a *Args) { a.YubiKey = true },
		"chain":    func(a *Args) { a.YubiKey, a.Chain = true, "1,1" },
		"spec":     func(a *Args) { a.YubiKey, a.Spec = true, "certs.yaml" },
		"generate": func(a *Args) { a.YubiKeyGenerateRoot = true },
		"generate opts": func(a *Args) {
			a.YubiKeyGenerateRoot, a.YubiKeyTouchPolicy, a.YubiKeyOverwrite, a.YubiKeySlot = true, "always", true, "82"
		},
		"key slot opts": func(a *Args) {
			a.YubiKey, a.CodeSigning, a.YubiKeyKeySlot, a.YubiKeyTouchPolicy, a.YubiKeyOverwrite = true, true, "82", "cached", true
		},
		"key slot with a parent file": func(a *Args) {
			a.CA, a.YubiKeyKeySlot, a.YubiKeySerial, a.ParentPublicCertificate, a.ParentPrivateKey, a.MaxPathLen = true, "82", "1", "ca.crt", "ca.key", 0
		},
		"serial and pin": func(a *Args) {
			a.YubiKey, a.YubiKeySerial, a.YubiKeyPIN = true, "1234567", "123456"
		},
	} {
		t.Run(name, func(t *testing.T) {
			args := DefaultArgs()
			set(&args)
			if err := validateModes(args); err != nil {
				t.Errorf("validateModes() err = %v, want nil", err)
			}
		})
	}
}

func TestValidateModesYubiKeyKeySlot(t *testing.T) {
	for flag, set := range map[string]func(*Args){
		"--yubikey":               func(a *Args) { a.YubiKey = false },
		"--code-sign":             func(a *Args) { a.CodeSigning = false },
		"--ca":                    func(a *Args) { a.CA = true },
		"--sign-csr":              func(a *Args) { a.SignCSR = "a.csr" },
		"--create-csr":            func(a *Args) { a.CreateCSR = "a.csr" },
		"--encrypt-to":            func(a *Args) { a.EncryptTo = "age1a" },
		"--chain":                 func(a *Args) { a.Chain = "1" },
		"--spec":                  func(a *Args) { a.Spec = "a.yaml" },
		"--scenario":              func(a *Args) { a.Scenario = "code-sign" },
		"--export-spec":           func(a *Args) { a.ExportSpec = "a.yaml" },
		"--private-key":           func(a *Args) { a.PrivateKey = "a.key" },
		"--pfx-output":            func(a *Args) { a.PFXOutput = "a.pfx" },
		"--pfx-password":          func(a *Args) { a.PFXPassword = "secret" },
		"--yubikey-generate-root": func(a *Args) { a.YubiKeyGenerateRoot = true },
	} {
		t.Run(flag, func(t *testing.T) {
			args := DefaultArgs()
			args.YubiKey, args.CodeSigning, args.YubiKeyKeySlot, args.CommonName = true, true, "82", "a"
			args.YubiKeySerial, args.YubiKeyPIN = "1", "123456"
			set(&args)
			err := Run(t.Context(), args)
			if err == nil || !strings.Contains(err.Error(), "--yubikey-key-slot") || !strings.Contains(err.Error(), flag) {
				t.Errorf("Run() err = %v, want it to name --yubikey-key-slot and %s", err, flag)
			}
		})
	}
}

func TestValidateKeySlot_IssuerAndKind(t *testing.T) {
	for name, tc := range map[string]struct {
		set  func(*Args)
		want string
	}{
		"CA from the YubiKey": {set: func(a *Args) { a.YubiKey, a.CA = true, true }},
		"CA from a file":      {set: func(a *Args) { a.CA, a.ParentPublicCertificate, a.ParentPrivateKey = true, "ca.crt", "ca.key" }},
		"code signing from a file": {set: func(a *Args) {
			a.CodeSigning, a.ParentPublicCertificate, a.ParentPrivateKey = true, "ca.crt", "ca.key"
		}},
		"no issuer": {set: func(a *Args) { a.CA = true }, want: "needs a CA to certify the key"},
		"no kind":   {set: func(a *Args) { a.YubiKey = true }, want: "needs --code-sign or --ca"},
		"CA slot without --yubikey": {set: func(a *Args) {
			a.CA, a.YubiKeySlot, a.ParentPublicCertificate, a.ParentPrivateKey = true, "83", "ca.crt", "ca.key"
		}, want: "--yubikey-slot is the slot of the CA"},
	} {
		t.Run(name, func(t *testing.T) {
			args := DefaultArgs()
			args.YubiKeyKeySlot = "82"
			tc.set(&args)
			err := validateKeySlot(args)
			if (err == nil) != (tc.want == "") || (err != nil && !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("validateKeySlot() err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// The parent of a key on the YubiKey can be an encrypted file.
func TestFileIssuer(t *testing.T) {
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(AgeIdentityEnv, identity.String())
	args := testArgs(t)
	args.CA, args.CommonName, args.EncryptTo = true, "Offline Root", identity.Recipient().String()
	if err := Run(t.Context(), args); err != nil {
		t.Fatal(err)
	}
	args.ParentPublicCertificate, args.ParentPrivateKey = args.PublicCertificate, args.PrivateKey+".age"

	enc, err := keyEncryption(args, nil)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := fileIssuer(args, enc)
	if err != nil {
		t.Fatalf("fileIssuer() err = %v", err)
	}
	if issuer.Certificate.Subject.CommonName != "Offline Root" {
		t.Errorf("issuer = %q, want Offline Root", issuer.Certificate.Subject.CommonName)
	}
	if _, err := fileIssuer(args, nil); err == nil || !strings.Contains(err.Error(), "--parent-private-key") {
		t.Errorf("fileIssuer() without the identity err = %v, want it to name --parent-private-key", err)
	}
}

// The key type of the --target profile applies as for any code signing
// certificate, not the RSA-2048 of the YubiKey library.
func TestIssuedKeyArgs_DefaultKeyType(t *testing.T) {
	args := DefaultArgs()
	args.CodeSigning = true
	for target, want := range map[string]certlib.KeyType{
		"":         {Algorithm: algorithmECDSA, KeyLength: 256},
		"windows7": {Algorithm: algorithmRSA, KeyLength: 2048},
	} {
		args.Target = target
		got, err := issuedKeyArgs(t.Context(), args)
		if err != nil {
			t.Fatalf("issuedKeyArgs() err = %v", err)
		}
		if got.KeyType == nil || *got.KeyType != want {
			t.Errorf("key type for target %q = %v, want %v", target, got.KeyType, want)
		}
	}
	args.Target, args.KeyType = "", "ECDSA-384"
	if got, err := issuedKeyArgs(t.Context(), args); err != nil || got.KeyType.KeyLength != 384 {
		t.Errorf("issuedKeyArgs() = %v, %v, want the ECDSA-384 of --key-type", got, err)
	}
}

func TestYubiKeyConfig(t *testing.T) {
	t.Setenv(YubiKeyPINEnv, "222222")
	t.Setenv(YubiKeyManagementKeyEnv, "ef01")
	args := DefaultArgs()
	args.YubiKey = true
	args.YubiKeySerial, args.YubiKeySlot, args.YubiKeyPIN, args.YubiKeyManagementKey = "1234567", "9a", "111111", "abcd"

	cfg, err := yubiKeyConfig(t.Context(), args)
	if err != nil {
		t.Fatalf("yubiKeyConfig() err = %v", err)
	}
	// Flags take precedence over the environment.
	if cfg.Serial != 1234567 || cfg.Slot != "9a" || cfg.PIN != "111111" || cfg.ManagementKey != "abcd" {
		t.Errorf("yubiKeyConfig() = %+v, want serial 1234567, slot 9a, the PIN and management key from flags", cfg)
	}
	if cfg.BeforeSign == nil {
		t.Error("yubiKeyConfig() did not set BeforeSign")
	}
}

func TestYubiKeyConfigEnvironment(t *testing.T) {
	t.Setenv(YubiKeyPINEnv, "222222")
	t.Setenv(YubiKeyManagementKeyEnv, "ef01")
	args := DefaultArgs()
	args.YubiKey = true

	cfg, err := yubiKeyConfig(t.Context(), args)
	if err != nil {
		t.Fatalf("yubiKeyConfig() err = %v", err)
	}
	if cfg.Serial != 0 || cfg.Slot != "9c" || cfg.PIN != "222222" || cfg.ManagementKey != "ef01" {
		t.Errorf("yubiKeyConfig() = %+v, want serial 0, slot 9c, and the PIN and management key from the environment", cfg)
	}
}

func TestYubiKeyConfigInvalidSerial(t *testing.T) {
	for _, serial := range []string{"abc", "-1", "4294967296"} {
		t.Run(serial, func(t *testing.T) {
			args := DefaultArgs()
			args.YubiKey, args.YubiKeyPIN, args.YubiKeySerial = true, "123456", serial
			if _, err := yubiKeyConfig(t.Context(), args); err == nil || !strings.Contains(err.Error(), "is not a valid serial number") {
				t.Errorf("yubiKeyConfig() with serial %q err = %v, want an invalid serial number error", serial, err)
			}
		})
	}
}

// certtool runs in automation and never prompts, so a missing PIN fails with
// an error that names the flag and the environment variable.
func TestYubiKeyMissingPIN(t *testing.T) {
	t.Setenv(YubiKeyPINEnv, "")
	for _, tc := range []struct {
		mode string
		set  func(*Args)
	}{
		{"--yubikey", func(a *Args) { a.YubiKey = true }},
		{"--yubikey", func(a *Args) { a.YubiKey, a.Chain = true, "1,1" }},
		{"--yubikey", func(a *Args) {
			a.YubiKey, a.CodeSigning, a.YubiKeyKeySlot = true, true, "82"
			a.PrivateKey, a.PFXOutput = DefaultArgs().PrivateKey, DefaultArgs().PFXOutput
		}},
		{"--yubikey-key-slot", func(a *Args) {
			a.CA, a.YubiKeyKeySlot, a.ParentPublicCertificate, a.ParentPrivateKey = true, "82", "ca.crt", "ca.key"
			a.PrivateKey, a.PFXOutput = DefaultArgs().PrivateKey, DefaultArgs().PFXOutput
		}},
		{"--yubikey-generate-root", func(a *Args) { a.YubiKeyGenerateRoot = true }},
		{"--age-yubikey", func(a *Args) { a.AgeYubiKey, a.Chain, a.YubiKeySerial = true, "1,1", "1" }},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			args := testArgs(t)
			tc.set(&args)
			err := Run(t.Context(), args)
			for _, want := range []string{tc.mode + " needs the YubiKey PIN", "--yubikey-pin", YubiKeyPINEnv} {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("Run() err = %v, want it to contain %q", err, want)
				}
			}
			assertNoFiles(t, args.OutputDir)
		})
	}
}

// Without a usable YubiKey (none connected, no PC/SC service, or a build
// without YubiKey support) certtool must fail cleanly and write nothing.
//
// The test selects serial number 1, which no real YubiKey has, so it never
// changes a YubiKey that happens to be plugged into the machine running it.
func TestRunYubiKeyUnavailable(t *testing.T) {
	for name, set := range map[string]func(*Args){
		"yubikey":  func(a *Args) { a.YubiKey = true },
		"chain":    func(a *Args) { a.YubiKey, a.Chain = true, "1,1" },
		"generate": func(a *Args) { a.YubiKeyGenerateRoot = true },
		"key slot": func(a *Args) {
			a.YubiKey, a.CodeSigning, a.YubiKeyKeySlot, a.PFXOutput = true, true, "82", DefaultArgs().PFXOutput
			a.PrivateKey = DefaultArgs().PrivateKey
		},
	} {
		t.Run(name, func(t *testing.T) {
			args := testArgs(t)
			args.YubiKeySerial, args.YubiKeyPIN = "1", "123456"
			set(&args)

			if err := Run(t.Context(), args); err == nil {
				t.Error("Run() err = nil, want an error without a usable YubiKey")
			}
			assertNoFiles(t, args.OutputDir)
		})
	}
}

func assertNoFiles(t *testing.T, dir string) {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("wrote %d files, want none", len(entries))
	}
}
