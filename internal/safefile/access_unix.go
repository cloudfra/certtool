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
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// OtherAccess returns who else can use the file or directory at path. It sees
// owners and mode bits, not the extended access control lists of macOS.
func OtherAccess(path string) (Access, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Access{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return Access{}, fmt.Errorf("cannot read the owner of %s", path)
	}
	return modeAccess(info.Mode(), int(stat.Uid), int(stat.Gid), os.Geteuid()), nil
}

func modeAccess(mode fs.FileMode, uid, gid, euid int) Access {
	const (
		groupRead, groupWrite = 0o040, 0o020
		otherRead, otherWrite = 0o004, 0o002
	)
	var a Access
	if uid != euid && uid != 0 {
		a.Owner = userName(uid)
	}
	sharedGroup := gid != 0 && !ownGroup(uid, gid)
	// In a sticky directory, such as /tmp, users can only replace their own files.
	sticky := mode.IsDir() && mode&fs.ModeSticky != 0
	if sharedGroup && mode&groupRead != 0 {
		a.Readers = append(a.Readers, groupName(gid))
	}
	if sharedGroup && mode&groupWrite != 0 && !sticky {
		a.Writers = append(a.Writers, groupName(gid))
	}
	if mode&otherRead != 0 {
		a.Readers = append(a.Readers, "every user")
	}
	if mode&otherWrite != 0 && !sticky {
		a.Writers = append(a.Writers, "every user")
	}
	return a
}

// ownGroup reports whether gid is the group that many Linux distributions make
// for each user, named like the user, which has no other members.
func ownGroup(uid, gid int) bool {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return uid == gid
	}
	g, err := user.LookupGroupId(strconv.Itoa(gid))
	if err != nil {
		return uid == gid
	}
	return u.Username == g.Name
}

func userName(uid int) string {
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		return u.Username
	}
	return strconv.Itoa(uid)
}

func groupName(gid int) string {
	if g, err := user.LookupGroupId(strconv.Itoa(gid)); err == nil {
		return "the group " + g.Name
	}
	return "the group " + strconv.Itoa(gid)
}
