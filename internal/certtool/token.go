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
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/cloudfra/certtool/internal/logging"
	"github.com/cloudfra/certtool/internal/safefile"
	certlib "github.com/cloudfra/certtool/pkg/certtool"
)

// tokenFile is where --token writes the bearer token, in --output-dir.
const tokenFile = "grpc.token"

// writeToken writes a new bearer token to --output-dir. It keeps an existing
// one, because clients may already use it, unless --overwrite is set.
func writeToken(ctx context.Context, args Args) error {
	path := filepath.Join(args.OutputDir, tokenFile)
	_, err := os.Stat(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err == nil && !args.Overwrite {
		access, err := safefile.OtherAccess(path)
		if err != nil {
			return err
		}
		if who := access.CanRead(); who != "" {
			if err := reportNotPrivate(ctx, args, fmt.Errorf("%w: the token in %s can be read by %s, who can use it; delete it to get a new one", certlib.ErrNotPrivate, path, who)); err != nil {
				return err
			}
		}
		logging.FromContext(ctx).Info("reused existing token", "path", path)
		return nil
	}
	if err := safefile.WritePrivate(path, []byte(certlib.NewToken()+"\n")); err != nil {
		return err
	}
	logging.FromContext(ctx).Info("generated token", "path", path)
	return nil
}
