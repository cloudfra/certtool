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
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A key that others can read is reported, and stops the run only when the
// user asked for that, so existing setups keep working.
func TestRunReusedKeyNotPrivate(t *testing.T) {
	args := testArgs(t)
	args.Chain, args.CommonName = "1", "app"
	if err := os.Chmod(args.OutputDir, 0o700); err != nil { //nolint:gosec // A directory needs the execute bit.
		t.Fatal(err)
	}
	args.StrictDir = true
	if err := Run(t.Context(), args); err != nil {
		t.Fatal(err)
	}
	if err := Run(t.Context(), args); err != nil {
		t.Errorf("Run() with a private key err = %v", err)
	}
	if err := os.Chmod(filepath.Join(args.OutputDir, "app.key"), 0o644); err != nil { //nolint:gosec // The test needs a readable key.
		t.Fatal(err)
	}

	err := Run(t.Context(), args)
	if err == nil || !strings.Contains(err.Error(), "app.key can be read by") || !strings.Contains(err.Error(), "--strict-dir") {
		t.Errorf("Run() with --strict-dir err = %v, want it to name the key and the flag", err)
	}

	args.StrictDir = false
	ctx, logs := captureWarnings(t)
	if err := Run(ctx, args); err != nil {
		t.Fatalf("Run() err = %v", err)
	}
	if !strings.Contains(logs.String(), "app.key can be read by") {
		t.Errorf("warnings = %q, want one about app.key", logs)
	}
}

func TestRunReusedTokenNotPrivate(t *testing.T) {
	args := DefaultArgs()
	args.Scenario, args.Hostnames, args.Token, args.StrictDir = "grpc", "studio.example.com", true, true
	args.OutputDir = filepath.Join(t.TempDir(), "certs")
	if err := Run(t.Context(), args); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(args.OutputDir, tokenFile), 0o644); err != nil { //nolint:gosec // The test needs a readable token.
		t.Fatal(err)
	}
	if err := Run(t.Context(), args); err == nil || !strings.Contains(err.Error(), "grpc.token can be read by") {
		t.Errorf("Run() with --strict-dir err = %v, want it to name the token", err)
	}
}
