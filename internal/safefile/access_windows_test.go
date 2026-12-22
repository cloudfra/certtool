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

package safefile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// setDACL gives path only the access control entries in sddl.
func setDACL(t *testing.T, path, sddl string) {
	t.Helper()

	sd, err := windows.SecurityDescriptorFromString("D:P" + sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

// Entries for Everyone (WD) and Authenticated Users (AU) are reported; those for
// administrators, the system, the owner, and children only are not.
func TestOtherAccess(t *testing.T) {
	const full = "(A;;FA;;;OW)(A;;FA;;;BA)(A;;FA;;;SY)"
	for _, tc := range []struct {
		name         string
		dir          bool
		dacl         string
		reads, edits bool
	}{
		{name: "private", dacl: full},
		{name: "readable", dacl: full + "(A;;FR;;;AU)", reads: true},
		{name: "writable", dacl: full + "(A;;FA;;;WD)", reads: true, edits: true},
		{name: "can take ownership", dacl: full + "(A;;WO;;;WD)", edits: true},
		{name: "private directory", dir: true, dacl: full + "(A;OICIIO;FA;;;WD)"},
		{name: "directory others can add folders to", dir: true, dacl: full + "(A;;LC;;;WD)"},
		{name: "directory others can add files to", dir: true, dacl: full + "(A;;DC;;;WD)", edits: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "target")
			if tc.dir {
				if err := os.Mkdir(path, 0o750); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, []byte("secret"), 0o600); err != nil {
				t.Fatal(err)
			}
			setDACL(t, path, tc.dacl)

			got, err := OtherAccess(path)
			if err != nil {
				t.Fatalf("OtherAccess() err = %v", err)
			}
			if (got.CanRead() != "") != tc.reads || (got.CanWrite() != "") != tc.edits {
				t.Errorf("OtherAccess() = read by %q, changed by %q; want others to read %t and change %t", got.CanRead(), got.CanWrite(), tc.reads, tc.edits)
			}
		})
	}
}

func TestOtherAccess_NamesAccount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.key")
	if err := os.WriteFile(path, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	setDACL(t, path, "(A;;FA;;;OW)(A;;FR;;;S-1-5-21-1-2-3-4567)")
	if got, err := OtherAccess(path); err != nil || !strings.Contains(got.CanRead(), "S-1-5-21-1-2-3-4567") {
		t.Errorf("OtherAccess() = %+v, %v; want the reader's SID", got, err)
	}
}
