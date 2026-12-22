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

//go:build unix

package certtool

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

func mustChmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()

	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// Reusing a key others can read, or files others can replace, is reported, so
// a planted CA or a leaked key does not go unnoticed.
func TestGenerateFromSpec_OnNotPrivate(t *testing.T) {
	t.Parallel()
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	encrypted := &KeyEncryption{Recipients: []age.Recipient{identity.Recipient()}, Identities: []age.Identity{identity}}

	for _, tc := range []struct {
		name       string
		file       string
		mode       os.FileMode
		encryption *KeyEncryption
		overwrite  bool
		want       string
	}{
		{name: "private"},
		{name: "readable key", file: "sign.key", mode: 0o604, want: "sign.key can be read by every user"},
		{name: "writable key", file: "sign.key", mode: 0o602, want: "sign.key can be changed by every user"},
		{name: "readable pfx", file: "sign.pfx", mode: 0o604, want: "sign.pfx can be read by every user"},
		{name: "readable certificate", file: "sign.crt", mode: 0o644},
		{name: "readable encrypted key", file: "sign.key.age", mode: 0o604, encryption: encrypted},
		{name: "writable encrypted key", file: "sign.key.age", mode: 0o606, encryption: encrypted, want: "sign.key.age can be changed by every user"},
		{name: "regenerated key", file: "sign.key", mode: 0o604, overwrite: true},
		{name: "writable directory", file: ".", mode: 0o703, want: "can be changed by every user"},
		{name: "writable directory with overwrite", file: ".", mode: 0o703, overwrite: true, want: "can be changed by every user"},
		{name: "readable directory", file: ".", mode: 0o755},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			mustChmod(t, dir, 0o700)
			specs := []CertificateSpec{{CommonName: "Signing", CodeSigning: true, PFXPassword: "pw", Filename: "sign"}}
			opts := SpecOptions{Encryption: tc.encryption}
			if _, err := GenerateFromSpecWithOptions(specs, dir, opts); err != nil {
				t.Fatal(err)
			}
			if tc.file != "" {
				mustChmod(t, filepath.Join(dir, tc.file), tc.mode)
			}

			var problems []string
			opts.Overwrite = tc.overwrite
			opts.OnNotPrivate = func(err error) error {
				if !errors.Is(err, ErrNotPrivate) {
					t.Errorf("OnNotPrivate() got %v, want ErrNotPrivate", err)
				}
				problems = append(problems, err.Error())
				return nil
			}
			if _, err := GenerateFromSpecWithOptions(specs, dir, opts); err != nil {
				t.Fatal(err)
			}
			switch {
			case tc.want == "" && len(problems) > 0:
				t.Errorf("reported %q, want nothing", problems)
			case tc.want != "" && (len(problems) != 1 || !strings.Contains(problems[0], tc.want)):
				t.Errorf("reported %q, want one problem containing %q", problems, tc.want)
			}
		})
	}
}

// An error from OnNotPrivate stops the run before the CA signs anything.
func TestGenerateFromSpec_OnNotPrivateStops(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := GenerateFromSpec(reuseSpec(), dir); err != nil {
		t.Fatal(err)
	}
	mustChmod(t, filepath.Join(dir, "root.key"), 0o644)
	_, err := GenerateFromSpecWithOptions(reuseSpec("api"), dir, SpecOptions{OnNotPrivate: func(err error) error { return err }})
	if !errors.Is(err, ErrNotPrivate) {
		t.Errorf("GenerateFromSpecWithOptions() err = %v, want ErrNotPrivate", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "api.crt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Stat(api.crt) err = %v, want it not generated", err)
	}
}
