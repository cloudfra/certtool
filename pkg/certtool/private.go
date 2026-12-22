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
	"errors"
	"fmt"
	"strings"

	"github.com/cloudfra/certtool/internal/safefile"
)

// ErrNotPrivate marks the problems given to SpecOptions.OnNotPrivate.
var ErrNotPrivate = errors.New("not private")

// checkOutputDir reports an output directory that another user can change.
func (o *SpecOptions) checkOutputDir(dir string) error {
	if o.OnNotPrivate == nil {
		return nil
	}
	access, err := safefile.OtherAccess(dir)
	if err != nil {
		return o.OnNotPrivate(fmt.Errorf("%w: %w", ErrNotPrivate, err))
	}
	if who := access.CanWrite(); who != "" {
		return o.OnNotPrivate(fmt.Errorf("%w: the output directory %s can be changed by %s, who could put another CA or key in it; use a directory that only you can change", ErrNotPrivate, dir, who))
	}
	return nil
}

// checkReusedPrivateFile reports a reused private key or .pfx that another
// user can change, or can read unless it is encrypted.
func (o *SpecOptions) checkReusedPrivateFile(path string) error {
	if o.OnNotPrivate == nil {
		return nil
	}
	access, err := safefile.OtherAccess(path)
	if err != nil {
		return o.OnNotPrivate(fmt.Errorf("%w: %w", ErrNotPrivate, err))
	}
	if who := access.CanWrite(); who != "" {
		return o.OnNotPrivate(fmt.Errorf("%w: %s can be changed by %s, who may have put it there and know its key; check where it came from", ErrNotPrivate, path, who))
	}
	if who := access.CanRead(); who != "" && !strings.HasSuffix(path, EncryptedSuffix) {
		return o.OnNotPrivate(fmt.Errorf("%w: %s can be read by %s, who may have copied its key; let only you read it, and regenerate it if they should not have it", ErrNotPrivate, path, who))
	}
	return nil
}
