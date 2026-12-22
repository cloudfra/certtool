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

import "strings"

// Access is who can use a file or directory besides the current user and the
// computer's administrators. The zero value means nobody.
type Access struct {
	// Owner is another user that owns it, and so can change who has access.
	Owner string
	// Readers can read it.
	Readers []string
	// Writers can change it, or add files to a directory.
	Writers []string
}

// CanRead describes who can read a file, or is "" when nobody else can.
func (a Access) CanRead() string { return describe(a.Owner, a.Readers) }

// CanWrite describes who can change it, or is "" when nobody else can.
func (a Access) CanWrite() string { return describe(a.Owner, a.Writers) }

func describe(owner string, names []string) string {
	if owner != "" {
		names = append([]string{"its owner " + owner}, names...)
	}
	return strings.Join(names, " and ")
}
