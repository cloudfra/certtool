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
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/cloudfra/certtool/internal/logging"
	"github.com/cloudfra/certtool/internal/safefile"
	certlib "github.com/cloudfra/certtool/pkg/certtool"
)

// tokenFile is where --token writes the bearer token, in --output-dir.
const tokenFile = "grpc.token"

// writeToken writes a new bearer token to path. It keeps an existing one,
// because clients may already use it, unless overwrite is set.
func writeToken(ctx context.Context, path string, overwrite bool) error {
	_, err := os.Stat(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err == nil && !overwrite {
		logging.FromContext(ctx).Info("reused existing token", "path", path)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	if err := safefile.WritePrivate(path, []byte(certlib.NewToken()+"\n")); err != nil {
		return err
	}
	logging.FromContext(ctx).Info("generated token", "path", path)
	return nil
}
