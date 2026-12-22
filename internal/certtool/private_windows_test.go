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
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Windows gives a new file the permissions of its folder, so a key written to
// a shared folder is readable by others.
func TestRunKeyReadableThroughFolder(t *testing.T) {
	const authenticatedUsers = "*S-1-5-11"
	for name, set := range map[string]func(*Args){
		"certificate": func(*Args) {},
		"pfx":         func(a *Args) { a.CodeSigning, a.PFXPassword = true, "pw" },
		"spec":        func(a *Args) { a.Chain, a.CommonName = "1", "app" },
		"request": func(a *Args) {
			a.CreateCSR, a.PublicCertificate = filepath.Join(filepath.Dir(a.PrivateKey), "app.csr"), DefaultArgs().PublicCertificate
		},
	} {
		t.Run(name, func(t *testing.T) {
			args := testArgs(t)
			set(&args)
			if name == "request" {
				args.PFXOutput = DefaultArgs().PFXOutput
			}
			if out, err := exec.Command("icacls", args.OutputDir, "/grant", authenticatedUsers+":(OI)(CI)R").CombinedOutput(); err != nil {
				t.Fatalf("icacls err = %v\n%s", err, out)
			}
			ctx, logs := captureWarnings(t)
			if err := Run(ctx, args); err != nil {
				t.Fatalf("Run() err = %v", err)
			}
			if !strings.Contains(logs.String(), "Authenticated Users") {
				t.Errorf("warnings = %q, want one that names who can read the key", logs)
			}
		})
	}
}
