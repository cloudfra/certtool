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
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudfra/certtool/internal/logging"
	certlib "github.com/cloudfra/certtool/pkg/certtool"
)

// One command makes the server's certificate, the pin its clients need, and a
// token. The token is a secret, so it is never logged.
func TestRunScenarioGRPC(t *testing.T) {
	var logs bytes.Buffer
	ctx := logging.WithLogger(t.Context(), slog.New(slog.NewTextHandler(&logs, nil)))
	dir := filepath.Join(t.TempDir(), "certs")
	args := DefaultArgs()
	args.Scenario, args.Hostnames, args.OutputDir, args.Token = "grpc", "studio.example.com", dir, true

	run := func() (certificate, token string) {
		t.Helper()
		if err := Run(ctx, args); err != nil {
			t.Fatalf("Run() err = %v", err)
		}
		return readString(t, filepath.Join(dir, "grpc-server.crt")), readString(t, filepath.Join(dir, "grpc.token"))
	}
	certificate, token := run()

	block, _ := pem.Decode([]byte(certificate))
	if block == nil {
		t.Fatal("grpc-server.crt is not PEM encoded")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		t.Errorf("the server certificate is not self-signed: %v", err)
	}
	if pin := certlib.Fingerprint(cert.Raw); !strings.Contains(logs.String(), "sha256="+pin) {
		t.Errorf("logs do not have the pin %s:\n%s", pin, logs.String())
	}
	if secret := strings.TrimSpace(token); len(secret) != 64 || strings.Contains(logs.String(), secret) {
		t.Errorf("token has %d characters and is logged %t, want 64 and not logged", len(secret), strings.Contains(logs.String(), secret))
	}

	if certificate2, token2 := run(); certificate2 != certificate || token2 != token {
		t.Error("running again replaced the certificate or the token")
	}
	args.Overwrite = true
	if _, token2 := run(); token2 == token {
		t.Error("--overwrite kept the token")
	}
}

func TestRunTokenMisuse(t *testing.T) {
	for name, tc := range map[string]struct {
		set  func(*Args)
		want string
	}{
		"no scenario":      {func(*Args) {}, "--token only applies to --scenario grpc"},
		"another scenario": {func(a *Args) { a.Scenario, a.Hostnames = "web", "a.example.com" }, "--token does not apply to --scenario web"},
		"export":           {func(a *Args) { a.Scenario, a.Hostnames, a.ExportSpec = "grpc", "a.example.com", "-" }, "--token does not apply to --scenario with --export-spec"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			args := DefaultArgs()
			args.Token = true
			tc.set(&args)
			if err := Run(t.Context(), args); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Run() err = %v, want it to contain %q", err, tc.want)
			}
			assertNoFiles(t, dir)
		})
	}
}

func readString(t *testing.T, path string) string {
	t.Helper()

	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
