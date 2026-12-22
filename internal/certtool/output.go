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
	"context"
	"fmt"
	"os"

	"github.com/cloudfra/certtool/internal/logging"
	"github.com/cloudfra/certtool/internal/safefile"
	certlib "github.com/cloudfra/certtool/pkg/certtool"
)

// outputFile is a file a run will write and the option that names it.
type outputFile struct {
	flag, path string
}

// outputFiles lists the files args will write. It leaves out --spec, --chain,
// and --export-spec, which name their own files.
func outputFiles(args Args) []outputFile {
	certificate := outputFile{"--public-certificate", args.PublicCertificate}
	privateKey := outputFile{"--private-key", args.PrivateKey}
	switch {
	case args.Spec != "" || args.Chain != "" || args.ExportSpec != "":
		return nil
	case args.CreateCSR != "":
		return []outputFile{{"--create-csr", args.CreateCSR}, privateKey}
	case args.SignCSR != "" || args.YubiKeyGenerateRoot || args.YubiKeyKeySlot != "":
		return []outputFile{certificate}
	case args.CodeSigning:
		target := args.Target
		if target == "" {
			target = defaultCodeSignTarget
		}
		if profile, err := certlib.GetProfile(target); err == nil && profile.OutputPFX {
			return []outputFile{{"--pfx-output", args.PFXOutput}}
		}
	}
	return []outputFile{certificate, privateKey}
}

// checkOutputs returns an error if a file args will write cannot be written.
// It runs first, because a certificate that cannot be saved may already have
// cost a new key or a touch on the YubiKey.
func checkOutputs(args Args) error {
	for _, f := range outputFiles(args) {
		if err := safefile.CheckWritable(f.path); err != nil {
			return fmt.Errorf("%s: %w", f.flag, err)
		}
	}
	return nil
}

// warnReplacesKey logs that writing a key to path, as enc names it, replaces
// one that is there. An empty file, as mktemp makes, holds no key.
func warnReplacesKey(ctx context.Context, enc *certlib.KeyEncryption, path string) {
	if enc.Encrypts() {
		path += certlib.EncryptedSuffix
	}
	if info, err := os.Stat(path); err == nil && info.Size() > 0 {
		logging.FromContext(ctx).Warn("replacing an existing private key, which cannot be undone; the certificates of a CA whose key is replaced cannot be renewed under it", "path", path)
	}
}
