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

	"github.com/cloudfra/certtool/internal/logging"
	"github.com/cloudfra/certtool/internal/safefile"
	certlib "github.com/cloudfra/certtool/pkg/certtool"
)

// warnReadable warns when another user can read the private file just written
// to path. Mode 0600 prevents that on Unix, but on Windows a file gets the
// permissions of its folder. An encrypted file may be readable.
func warnReadable(ctx context.Context, enc *certlib.KeyEncryption, path string) {
	if enc.Encrypts() {
		return
	}
	access, err := safefile.OtherAccess(path)
	if err != nil {
		logging.FromContext(ctx).Warn("cannot check who can read the private key", "path", path, "error", err)
		return
	}
	if who := access.CanRead(); who != "" {
		logging.FromContext(ctx).Warn("another user can read the private key, because of the permissions of its folder; make a new key in a folder that only you can read", "path", path, "who", who)
	}
}
