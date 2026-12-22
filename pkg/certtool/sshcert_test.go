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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func newSSHSigner(t *testing.T, key crypto.Signer) ssh.Signer {
	t.Helper()

	signer, err := ssh.NewSignerFromSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func newSSHPublicKey(t *testing.T, key crypto.PublicKey) ssh.PublicKey {
	t.Helper()

	pub, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func newRSAKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// newSSHArgs returns valid arguments for a user certificate.
func newSSHArgs(t *testing.T) *SSHCertificateArgs {
	t.Helper()

	return &SSHCertificateArgs{
		CA:         newSSHSigner(t, newTestKey(t)),
		KeyID:      "alice@laptop",
		Principals: []string{"alice"},
		Validity:   time.Hour,
	}
}

// checkSSHCertificate checks cert the way an SSH client or server does.
func checkSSHCertificate(cert *ssh.Certificate, ca ssh.PublicKey, principal string, now time.Time) error {
	checker := ssh.CertChecker{Clock: func() time.Time { return now }}
	if !bytes.Equal(cert.SignatureKey.Marshal(), ca.Marshal()) {
		return errors.New("signed by another CA")
	}
	return checker.CheckCert(principal, cert)
}

func TestSignSSHCertificate_User(t *testing.T) {
	args := newSSHArgs(t)
	pub := newSSHPublicKey(t, newTestKey(t).Public())
	cert, err := SignSSHCertificate(args, pub)
	if err != nil {
		t.Fatalf("SignSSHCertificate() err = %v", err)
	}
	if cert.CertType != ssh.UserCert || cert.KeyId != "alice@laptop" || !slices.Equal(cert.ValidPrincipals, []string{"alice"}) {
		t.Errorf("type %d, key ID %q, principals %q, want a user certificate for alice", cert.CertType, cert.KeyId, cert.ValidPrincipals)
	}
	if !bytes.Equal(cert.Key.Marshal(), pub.Marshal()) {
		t.Error("the certificate is for another key")
	}
	if _, ok := cert.Extensions["permit-pty"]; !ok || len(cert.Extensions) != 1 {
		t.Errorf("extensions = %v, want only permit-pty", cert.Extensions)
	}

	now := time.Now()
	for name, tc := range map[string]struct {
		principal string
		now       time.Time
		ok        bool
	}{
		"now":             {"alice", now, true},
		"slow clock":      {"alice", now.Add(-4 * time.Minute), true},
		"other principal": {"root", now, false},
		"expired":         {"alice", now.Add(2 * time.Hour), false},
	} {
		if err := checkSSHCertificate(cert, args.CA.PublicKey(), tc.principal, tc.now); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok %t", name, err, tc.ok)
		}
	}
}

func TestSignSSHCertificate_Host(t *testing.T) {
	args := newSSHArgs(t)
	args.Host, args.KeyID = true, "server1"
	args.Principals = []string{"Server1.example.com", "192.0.2.5", "2001:db8::5"}
	cert, err := SignSSHCertificate(args, newSSHPublicKey(t, newTestKey(t).Public()))
	if err != nil {
		t.Fatalf("SignSSHCertificate() err = %v", err)
	}
	if cert.CertType != ssh.HostCert || len(cert.Extensions) != 0 {
		t.Errorf("type %d, extensions %v, want a host certificate without extensions", cert.CertType, cert.Extensions)
	}
	// ssh looks a host up in lower case.
	for _, host := range []string{"server1.example.com", "192.0.2.5", "2001:db8::5"} {
		if err := checkSSHCertificate(cert, args.CA.PublicKey(), host, time.Now()); err != nil {
			t.Errorf("CheckCert(%s) err = %v", host, err)
		}
	}

	want := "@cert-authority server1.example.com,192.0.2.5,2001:db8::5 " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(args.CA.PublicKey())))
	if got := SSHTrustLine(cert); got != want {
		t.Errorf("SSHTrustLine() = %q, want %q", got, want)
	}
}

func TestSSHTrustLine_User(t *testing.T) {
	args := newSSHArgs(t)
	cert, err := SignSSHCertificate(args, newSSHPublicKey(t, newTestKey(t).Public()))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := SSHTrustLine(cert), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(args.CA.PublicKey()))); got != want {
		t.Errorf("SSHTrustLine() = %q, want the key of the CA, %q", got, want)
	}
}

func TestSignSSHCertificate_KeyTypes(t *testing.T) {
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]crypto.Signer{"RSA": newRSAKey(t, 2048), "Ed25519": ed, "P-384": p384} {
		t.Run(name, func(t *testing.T) {
			args := newSSHArgs(t)
			args.CA = newSSHSigner(t, key)
			cert, err := SignSSHCertificate(args, newSSHPublicKey(t, key.Public()))
			if err != nil {
				t.Fatalf("SignSSHCertificate() err = %v", err)
			}
			if err := checkSSHCertificate(cert, args.CA.PublicKey(), "alice", time.Now()); err != nil {
				t.Errorf("CheckCert() err = %v", err)
			}
			// OpenSSH refuses SHA-1 signatures.
			if cert.Signature.Format == ssh.KeyAlgoRSA {
				t.Error("the certificate has a SHA-1 signature")
			}
		})
	}
}

func TestSignSSHCertificate_Extensions(t *testing.T) {
	for name, extensions := range map[string][]string{
		"none": {},
		"two":  {"permit-pty", "permit-port-forwarding"},
	} {
		t.Run(name, func(t *testing.T) {
			args := newSSHArgs(t)
			args.Extensions = extensions
			cert, err := SignSSHCertificate(args, newSSHPublicKey(t, newTestKey(t).Public()))
			if err != nil {
				t.Fatalf("SignSSHCertificate() err = %v", err)
			}
			if len(cert.Extensions) != len(extensions) {
				t.Errorf("extensions = %v, want %q", cert.Extensions, extensions)
			}
		})
	}
}

func TestSignSSHCertificate_Errors(t *testing.T) {
	t.Setenv("GODEBUG", "rsa1024min=0")
	pub := newSSHPublicKey(t, newTestKey(t).Public())
	weak := newRSAKey(t, 1024)
	cert, err := SignSSHCertificate(newSSHArgs(t), pub)
	if err != nil {
		t.Fatal(err)
	}
	host := func(principals ...string) func(*SSHCertificateArgs) {
		return func(a *SSHCertificateArgs) { a.Host, a.Principals = true, principals }
	}
	for name, tc := range map[string]struct {
		set  func(*SSHCertificateArgs)
		pub  ssh.PublicKey
		want string
	}{
		"no CA":              {func(a *SSHCertificateArgs) { a.CA = nil }, pub, "CA"},
		"no principals":      {func(a *SSHCertificateArgs) { a.Principals = nil }, pub, "at least one principal"},
		"empty principal":    {func(a *SSHCertificateArgs) { a.Principals = []string{"a", ""} }, pub, "principal"},
		"principal with two": {func(a *SSHCertificateArgs) { a.Principals = []string{"a,root"} }, pub, `"a,root"`},
		"principal newline":  {func(a *SSHCertificateArgs) { a.Principals = []string{"a\nb"} }, pub, `"a\nb"`},
		"host wildcard":      {host("*.example.com"), pub, "wildcard"},
		"host any":           {host("*"), pub, "wildcard"},
		"host port":          {host("a.example.com:22"), pub, `"a.example.com:22"`},
		"host extensions": {func(a *SSHCertificateArgs) {
			a.Host, a.Extensions = true, []string{"permit-pty"}
		}, pub, "host certificate"},
		"unknown extension": {func(a *SSHCertificateArgs) { a.Extensions = []string{"permit-ptty"} }, pub, `"permit-ptty"`},
		"no key ID":         {func(a *SSHCertificateArgs) { a.KeyID = "" }, pub, "key ID"},
		"key ID newline":    {func(a *SSHCertificateArgs) { a.KeyID = "a\nb" }, pub, "key ID"},
		"no expiry":         {func(a *SSHCertificateArgs) { a.Validity = 0 }, pub, "expire"},
		"negative validity": {func(a *SSHCertificateArgs) { a.Validity = -time.Hour }, pub, "expire"},
		"weak key":          {func(*SSHCertificateArgs) {}, newSSHPublicKey(t, weak.Public()), "RSA-1024"},
		"weak CA":           {func(a *SSHCertificateArgs) { a.CA = newSSHSigner(t, weak) }, pub, "RSA-1024"},
		"a certificate":     {func(*SSHCertificateArgs) {}, cert, "ecdsa-sha2-nistp256-cert-v01@openssh.com"},
	} {
		t.Run(name, func(t *testing.T) {
			args := newSSHArgs(t)
			tc.set(args)
			_, err := SignSSHCertificate(args, tc.pub)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("SignSSHCertificate() err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}
