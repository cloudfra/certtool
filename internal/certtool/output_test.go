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
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A missing output folder must be found before the YubiKey is opened, because
// by the time the certificate is written the key has been made or touched.
// Serial 1 is not a real YubiKey.
func TestRunMissingOutputDir(t *testing.T) {
	csr := createCSRArgs(t)
	if err := Run(t.Context(), csr); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		flag string
		set  func(args *Args, missing string)
	}{
		"generate root": {"--public-certificate", func(a *Args, missing string) {
			a.YubiKeyGenerateRoot, a.PublicCertificate = true, missing
		}},
		"key slot": {"--public-certificate", func(a *Args, missing string) {
			a.YubiKey, a.CodeSigning, a.YubiKeyKeySlot, a.PublicCertificate = true, true, "82", missing
			a.PrivateKey, a.PFXOutput = DefaultArgs().PrivateKey, DefaultArgs().PFXOutput
		}},
		"sign request": {"--public-certificate", func(a *Args, missing string) {
			a.YubiKey, a.SignCSR, a.CommonName, a.PublicCertificate = true, csr.CreateCSR, "app", missing
			a.PrivateKey, a.PFXOutput = DefaultArgs().PrivateKey, DefaultArgs().PFXOutput
		}},
		"certificate": {"--public-certificate", func(a *Args, missing string) {
			a.YubiKey, a.PublicCertificate = true, missing
		}},
		"private key": {"--private-key", func(a *Args, missing string) {
			a.YubiKey, a.PrivateKey = true, missing
		}},
		"pfx": {"--pfx-output", func(a *Args, missing string) {
			a.YubiKey, a.CodeSigning, a.PFXOutput = true, true, missing
		}},
		"code signing certificate without a pfx": {"--public-certificate", func(a *Args, missing string) {
			a.YubiKey, a.CodeSigning, a.Target, a.PublicCertificate = true, true, "linux", missing
		}},
	} {
		t.Run(name, func(t *testing.T) {
			args := testArgs(t)
			args.YubiKeySerial, args.YubiKeyPIN = "1", "123456"
			tc.set(&args, filepath.Join(args.OutputDir, "missing", "out"))
			if err := Run(t.Context(), args); err == nil || !strings.Contains(err.Error(), tc.flag+": ") {
				t.Errorf("Run() err = %v, want it to name %s", err, tc.flag)
			}
			assertNoFiles(t, args.OutputDir)
		})
	}
}

// The request must not be left behind when its key has nowhere to go.
func TestRunCreateCSR_MissingKeyDir(t *testing.T) {
	args := createCSRArgs(t)
	args.PrivateKey = filepath.Join(args.OutputDir, "missing", "app.key")
	if err := Run(t.Context(), args); err == nil || !strings.Contains(err.Error(), "--private-key: ") {
		t.Errorf("Run() err = %v, want it to name --private-key", err)
	}
	assertNoFiles(t, args.OutputDir)
}

// A single certificate still replaces the files of the last run, but the loss
// of a key is no longer silent.
func TestRunWarnsReplacedKey(t *testing.T) {
	const warning = "replacing an existing private key"
	identity, _ := newAgeIdentity(t)
	for name, tc := range map[string]struct {
		set func(*Args)
		key func(Args) string
	}{
		"key":           {func(*Args) {}, func(a Args) string { return a.PrivateKey }},
		"encrypted key": {func(a *Args) { a.EncryptTo = identity.Recipient().String() }, func(a Args) string { return a.PrivateKey + ".age" }},
		"pfx":           {func(a *Args) { a.CodeSigning, a.PFXPassword = true, "pw" }, func(a Args) string { return a.PFXOutput }},
	} {
		t.Run(name, func(t *testing.T) {
			args := testArgs(t)
			tc.set(&args)
			key := tc.key(args)
			if err := os.WriteFile(key, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, logs := captureWarnings(t)
			if err := Run(ctx, args); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(logs.String(), warning) {
				t.Errorf("Run() onto an empty file logged %s", logs)
			}
			if err := Run(ctx, args); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(logs.String(), warning) || !strings.Contains(logs.String(), filepath.Base(key)) {
				t.Errorf("Run() again logged %q, want a warning that names %s", logs, key)
			}
		})
	}
}
