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
	"fmt"
	"os"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	fileReadData   = 0x1
	fileWriteData  = 0x2
	fileAppendData = 0x4
	// fileDeleteChild lets a user delete the files in a directory.
	fileDeleteChild = 0x40

	controlMask = windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL
	readMask    = fileReadData | windows.GENERIC_READ | windows.GENERIC_ALL
	writeMask   = fileWriteData | fileAppendData | controlMask
	// dirWriteMask leaves out the right to add subdirectories, which Windows
	// gives every user at the root of a drive.
	dirWriteMask = fileWriteData | fileDeleteChild | controlMask
)

// trustedSIDs are the accounts that can reach every file anyway: Local System,
// Administrators, and TrustedInstaller. Creator Owner and Owner Rights stand
// for the owner, which OtherAccess checks separately.
var trustedSIDs = []string{
	"S-1-5-18",
	"S-1-5-32-544",
	"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
	"S-1-3-0",
	"S-1-3-4",
}

// appContainerPrefix starts the SIDs of sandboxed apps, which also need the
// user's own access.
const appContainerPrefix = "S-1-15-"

// OtherAccess returns who else can use the file or directory at path.
func OtherAccess(path string) (Access, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Access{}, err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return Access{}, fmt.Errorf("cannot read the current user: %w", err)
	}
	trusted := func(sid *windows.SID) bool {
		s := sid.String()
		return sid.Equals(user.User.Sid) || slices.Contains(trustedSIDs, s) || strings.HasPrefix(s, appContainerPrefix)
	}

	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return Access{}, fmt.Errorf("cannot read the permissions of %s: %w", path, err)
	}
	if sd == nil {
		return Access{Readers: []string{"every user"}, Writers: []string{"every user"}}, nil
	}

	var a Access
	owner, _, err := sd.Owner()
	if err != nil {
		return Access{}, fmt.Errorf("cannot read the owner of %s: %w", path, err)
	}
	if owner != nil && !trusted(owner) {
		a.Owner = accountName(owner)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return Access{}, fmt.Errorf("cannot read the permissions of %s: %w", path, err)
	}
	if dacl == nil {
		// Without an access control list, everyone has full access.
		a.Readers, a.Writers = []string{"every user"}, []string{"every user"}
		return a, nil
	}
	write := windows.ACCESS_MASK(writeMask)
	if info.IsDir() {
		write = dirWriteMask
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return Access{}, fmt.Errorf("cannot read the permissions of %s: %w", path, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) //nolint:gosec // The SID follows the mask in the entry.
		if trusted(sid) {
			continue
		}
		name := accountName(sid)
		if ace.Mask&readMask != 0 && !slices.Contains(a.Readers, name) {
			a.Readers = append(a.Readers, name)
		}
		if ace.Mask&write != 0 && !slices.Contains(a.Writers, name) {
			a.Writers = append(a.Writers, name)
		}
	}
	return a, nil
}

func accountName(sid *windows.SID) string {
	account, domain, _, err := sid.LookupAccount("")
	switch {
	case err != nil:
		return sid.String()
	case domain == "":
		return account
	}
	return domain + `\` + account
}
