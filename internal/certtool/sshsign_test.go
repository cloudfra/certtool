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
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// sshSignArgs returns the options that sign a new user key with a new CA, both
// made by certtool.
func sshSignArgs(t *testing.T) Args {
	t.Helper()

	ca := testArgs(t)
	ca.CommonName, ca.KeyType = "SSH CA", "ECDSA-256"
	if err := Run(t.Context(), ca); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	spec := testArgs(t)
	spec.Spec, spec.OutputDir = writeSpec(t, t.TempDir(), "certs.yaml", "- commonName: alice\n  keyType: ECDSA-256\n  sshPublicKey: true\n"), dir
	if err := Run(t.Context(), spec); err != nil {
		t.Fatal(err)
	}

	args := DefaultArgs()
	args.SSHSignKey, args.SSHCAKey = filepath.Join(dir, "alice.key.pub"), ca.PrivateKey
	args.SSHPrincipals, args.SSHKeyID, args.Validity = "alice,deploy", "alice@laptop", time.Hour
	return args
}

func mustReadSSHKey(t *testing.T, path string) (key ssh.PublicKey, comment string) {
	t.Helper()

	key, comment, _, _, err := ssh.ParseAuthorizedKey(mustReadFile(t, path))
	if err != nil {
		t.Fatal(err)
	}
	return key, comment
}

func mustReadSSHCertificate(t *testing.T, path string) *ssh.Certificate {
	t.Helper()

	key, _ := mustReadSSHKey(t, path)
	cert, ok := key.(*ssh.Certificate)
	if !ok {
		t.Fatalf("%s holds a %T, want a certificate", path, key)
	}
	return cert
}

// sshCAKey returns the public key of the CA key in path, as one line.
func sshCAKey(t *testing.T, path string) string {
	t.Helper()

	signer, err := ssh.ParsePrivateKey(mustReadFile(t, path))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

// runStdout runs certtool and returns what it writes to standard output, so
// the tests that use it cannot be parallel.
func runStdout(t *testing.T, args Args) string {
	t.Helper()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	runErr := Run(t.Context(), args)
	os.Stdout = stdout
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if runErr != nil {
		t.Fatalf("Run() err = %v", runErr)
	}
	return string(out)
}

func TestRunSSHSign_User(t *testing.T) {
	args := sshSignArgs(t)
	out := runStdout(t, args)

	path := strings.TrimSuffix(args.SSHSignKey, ".pub") + "-cert.pub"
	cert := mustReadSSHCertificate(t, path)
	if cert.CertType != ssh.UserCert || cert.KeyId != "alice@laptop" || !slices.Equal(cert.ValidPrincipals, []string{"alice", "deploy"}) {
		t.Errorf("type %d, key ID %q, principals %q, want a user certificate for alice and deploy", cert.CertType, cert.KeyId, cert.ValidPrincipals)
	}
	if err := (&ssh.CertChecker{}).CheckCert("deploy", cert); err != nil {
		t.Errorf("CheckCert() err = %v", err)
	}
	pub, wantComment := mustReadSSHKey(t, args.SSHSignKey)
	if _, comment := mustReadSSHKey(t, path); comment != wantComment {
		t.Errorf("comment = %q, want that of the key, %q", comment, wantComment)
	}
	if ssh.FingerprintSHA256(cert.Key) != ssh.FingerprintSHA256(pub) {
		t.Error("the certificate is for another key")
	}
	if want := sshCAKey(t, args.SSHCAKey) + "\n"; out != want {
		t.Errorf("stdout = %q, want the line for TrustedUserCAKeys, %q", out, want)
	}
}

func TestRunSSHSign_Host(t *testing.T) {
	args := sshSignArgs(t)
	args.SSHHost, args.SSHPrincipals = true, "server1.example.com, 192.0.2.5"
	out := runStdout(t, args)

	cert := mustReadSSHCertificate(t, strings.TrimSuffix(args.SSHSignKey, ".pub")+"-cert.pub")
	if cert.CertType != ssh.HostCert || len(cert.Extensions) != 0 {
		t.Errorf("type %d, extensions %v, want a host certificate without extensions", cert.CertType, cert.Extensions)
	}
	if want := "@cert-authority server1.example.com,192.0.2.5 " + sshCAKey(t, args.SSHCAKey) + "\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
}

func TestRunSSHSign_Extensions(t *testing.T) {
	for extensions, want := range map[string]int{"": 0, "permit-pty,permit-port-forwarding": 2} {
		args := sshSignArgs(t)
		args.SSHExtensions = extensions
		runStdout(t, args)
		if cert := mustReadSSHCertificate(t, strings.TrimSuffix(args.SSHSignKey, ".pub")+"-cert.pub"); len(cert.Extensions) != want {
			t.Errorf("--ssh-extensions %q gave %v, want %d", extensions, cert.Extensions, want)
		}
	}
}

func TestRunSSHSign_EncryptedCA(t *testing.T) {
	identity, identityFile := newAgeIdentity(t)
	ca := testArgs(t)
	ca.KeyType, ca.EncryptTo = "ECDSA-256", identity.Recipient().String()
	if err := Run(t.Context(), ca); err != nil {
		t.Fatal(err)
	}
	args := sshSignArgs(t)
	args.SSHCAKey = ca.PrivateKey + ".age"
	if err := Run(t.Context(), args); err == nil || !strings.Contains(err.Error(), "--age-identity-file") {
		t.Errorf("Run() err = %v, want it to name --age-identity-file", err)
	}
	args.AgeIdentityFile = identityFile
	if out := runStdout(t, args); !strings.HasPrefix(out, "ecdsa-sha2-nistp256 ") {
		t.Errorf("stdout = %q, want the key of the CA", out)
	}
}

func TestRunSSHSign_Errors(t *testing.T) {
	good := sshSignArgs(t)
	twoKeys := writeSpec(t, t.TempDir(), "two.pub", strings.Repeat(string(mustReadFile(t, good.SSHSignKey)), 2))
	for name, tc := range map[string]struct {
		set  func(*Args)
		want string
	}{
		"no CA":            {func(a *Args) { a.SSHCAKey = "" }, "--ssh-ca-key"},
		"no principals":    {func(a *Args) { a.SSHPrincipals = "" }, "--ssh-principals"},
		"no key ID":        {func(a *Args) { a.SSHKeyID = "" }, "--ssh-key-id"},
		"no validity":      {func(a *Args) { a.Validity = 0 }, "--validity"},
		"no such key":      {func(a *Args) { a.SSHSignKey += "x" }, "--ssh-sign-key"},
		"private key":      {func(a *Args) { a.SSHSignKey = a.SSHCAKey }, "public key"},
		"two keys":         {func(a *Args) { a.SSHSignKey = twoKeys }, "one"},
		"CA is public":     {func(a *Args) { a.SSHCAKey = a.SSHSignKey }, "--ssh-ca-key"},
		"other mode":       {func(a *Args) { a.CA = true }, "--ssh-sign-key only takes"},
		"hostnames":        {func(a *Args) { a.Hostnames = "a.example.com" }, "--ssh-sign-key only takes"},
		"without sign key": {func(a *Args) { a.SSHSignKey = "" }, "--ssh-sign-key"},
	} {
		t.Run(name, func(t *testing.T) {
			args := good
			tc.set(&args)
			if err := Run(t.Context(), args); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Run() err = %v, want it to contain %q", err, tc.want)
			}
			if got := countFiles(t, filepath.Dir(good.SSHSignKey), "*-cert.pub"); got != 0 {
				t.Error("wrote a certificate, want none")
			}
		})
	}
}

// The options must be accepted and the key to sign read before the YubiKey is
// opened. Serial 1 is not a real YubiKey.
func TestRunSSHSign_YubiKey(t *testing.T) {
	good := sshSignArgs(t)
	good.SSHCAKey = ""
	good.YubiKey, good.YubiKeySlot, good.YubiKeySerial, good.YubiKeyPIN = true, "83", "1", "123456"
	err := Run(t.Context(), good)
	if err == nil || strings.Contains(err.Error(), "--ssh") {
		t.Errorf("Run() err = %v, want one from opening the YubiKey", err)
	}

	for name, tc := range map[string]struct {
		set  func(*Args)
		want string
	}{
		"two CAs":             {func(a *Args) { a.SSHCAKey = "ca.key" }, "--ssh-ca-key and --yubikey"},
		"no such key":         {func(a *Args) { a.SSHSignKey += "x" }, "--ssh-sign-key"},
		"no PIN":              {func(a *Args) { a.YubiKeyPIN = "" }, "--yubikey-pin"},
		"slot, not --yubikey": {func(a *Args) { a.YubiKey, a.SSHCAKey = false, "ca.key" }, "--ssh-sign-key only takes"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(YubiKeyPINEnv, "")
			args := good
			tc.set(&args)
			if err := Run(t.Context(), args); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Run() err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}
