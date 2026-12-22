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

package safefile

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestModeAccess(t *testing.T) {
	// IDs that no user or group of the machine running the test has.
	const me, someone, shared = 987001, 987002, 987003
	for _, tc := range []struct {
		name          string
		mode          fs.FileMode
		uid, gid      int
		readers, edit string
	}{
		{"private", 0o600, me, shared, "", ""},
		{"group readable", 0o640, me, shared, "the group 987003", ""},
		{"group writable", 0o660, me, shared, "the group 987003", "the group 987003"},
		{"world readable", 0o644, me, shared, "the group 987003 and every user", ""},
		{"world writable", 0o606, me, shared, "every user", "every user"},
		{"own group", 0o660, me, me, "", ""},
		{"root's group", 0o660, me, 0, "", ""},
		{"owned by root", 0o600, 0, 0, "", ""},
		{"owned by another user", 0o600, someone, someone, "its owner 987002", "its owner 987002"},
		{"directory", fs.ModeDir | 0o755, me, shared, "the group 987003 and every user", ""},
		{"shared directory", fs.ModeDir | 0o775, me, shared, "the group 987003 and every user", "the group 987003"},
		{"sticky directory", fs.ModeDir | fs.ModeSticky | 0o777, 0, 0, "every user", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := modeAccess(tc.mode, tc.uid, tc.gid, me)
			if got.CanRead() != tc.readers || got.CanWrite() != tc.edit {
				t.Errorf("modeAccess() = read by %q, changed by %q; want %q and %q", got.CanRead(), got.CanWrite(), tc.readers, tc.edit)
			}
		})
	}
}

func TestOtherAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.key")
	if err := WritePrivate(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	if got, err := OtherAccess(path); err != nil || got.CanRead() != "" || got.CanWrite() != "" {
		t.Errorf("OtherAccess() of a private file = %+v, %v; want nobody", got, err)
	}
	if err := os.Chmod(path, 0o606); err != nil { //nolint:gosec // The test needs a file others can change.
		t.Fatal(err)
	}
	if got, err := OtherAccess(path); err != nil || got.CanRead() != "every user" || got.CanWrite() != "every user" {
		t.Errorf("OtherAccess() of a shared file = %+v, %v; want every user", got, err)
	}
	if _, err := OtherAccess(path + ".missing"); err == nil {
		t.Error("OtherAccess() of a missing file err = nil, want an error")
	}
}
