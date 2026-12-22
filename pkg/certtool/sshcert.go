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
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"
)

// defaultSSHExtension is what a user certificate permits unless told
// otherwise: a terminal, but no forwarding.
const defaultSSHExtension = "permit-pty"

var sshExtensions = []string{
	defaultSSHExtension, "permit-port-forwarding", "permit-agent-forwarding", "permit-X11-forwarding", "permit-user-rc", "no-touch-required",
}

// SSHCertificateArgs describes an OpenSSH certificate.
type SSHCertificateArgs struct {
	// CA signs the certificate.
	CA ssh.Signer
	// Host makes a host certificate, which clients check, instead of a user
	// certificate, which servers check.
	Host bool
	// KeyID names the certificate in the server's log.
	KeyID string
	// Principals are the names the certificate is valid for: login names for a
	// user, or host names and IP addresses for a host. A certificate without
	// them can be valid for every name, so at least one is required.
	Principals []string
	// Validity is how long the certificate is valid for. It is required,
	// because revoking a certificate means updating every machine that checks
	// it.
	Validity time.Duration
	// Extensions are what a user certificate permits, such as permit-pty and
	// permit-port-forwarding. Nil permits only a terminal, permit-pty.
	Extensions []string
}

// SignSSHCertificate certifies pub, the SSH key of a user or a host, with
// args.CA.
func SignSSHCertificate(args *SSHCertificateArgs, pub ssh.PublicKey) (*ssh.Certificate, error) {
	if args.CA == nil {
		return nil, errors.New("an SSH certificate needs a CA to sign it")
	}
	if err := checkSSHKey(args.CA.PublicKey()); err != nil {
		return nil, fmt.Errorf("the SSH CA: %w", err)
	}
	if err := checkSSHKey(pub); err != nil {
		return nil, err
	}
	if args.KeyID == "" || strings.ContainsFunc(args.KeyID, unicode.IsControl) {
		return nil, fmt.Errorf("the key ID %q must have at least one character and no control characters", args.KeyID)
	}
	if args.Validity <= 0 {
		return nil, fmt.Errorf("an SSH certificate must expire, so its validity must be positive, got %s", args.Validity)
	}
	principals, err := sshPrincipals(args)
	if err != nil {
		return nil, err
	}
	permissions, err := sshPermissions(args)
	if err != nil {
		return nil, err
	}
	serial := make([]byte, 8)
	if _, err := rand.Read(serial); err != nil {
		return nil, err
	}

	now := time.Now()
	cert := &ssh.Certificate{
		Key:             pub,
		Serial:          binary.BigEndian.Uint64(serial),
		CertType:        ssh.UserCert,
		KeyId:           args.KeyID,
		ValidPrincipals: principals,
		ValidAfter:      uint64(now.Add(-clockSkew).Unix()),    //nolint:gosec // After 1970.
		ValidBefore:     uint64(now.Add(args.Validity).Unix()), //nolint:gosec // After 1970.
		Permissions:     permissions,
	}
	if args.Host {
		cert.CertType = ssh.HostCert
	}
	if err := cert.SignCert(rand.Reader, args.CA); err != nil {
		return nil, fmt.Errorf("cannot sign the SSH certificate: %w", err)
	}
	return cert, nil
}

// SSHTrustLine returns the line that makes others trust the CA of cert. For a
// host certificate it is a known_hosts line for the names in cert. For a user
// certificate it is the CA's key, for the file named by TrustedUserCAKeys in
// sshd_config.
func SSHTrustLine(cert *ssh.Certificate) string {
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert.SignatureKey)))
	if cert.CertType != ssh.HostCert {
		return key
	}
	return "@cert-authority " + strings.Join(cert.ValidPrincipals, ",") + " " + key
}

func sshPrincipals(args *SSHCertificateArgs) ([]string, error) {
	if len(args.Principals) == 0 {
		return nil, errors.New("an SSH certificate needs at least one principal, because without any it can be valid for every name")
	}
	if !args.Host {
		for _, name := range args.Principals {
			if name == "" || strings.ContainsFunc(name, func(r rune) bool { return r == ',' || unicode.IsSpace(r) || unicode.IsControl(r) }) {
				return nil, fmt.Errorf("the principal %q must be one login name, without spaces or commas", name)
			}
		}
		return slices.Clone(args.Principals), nil
	}

	names := make([]string, 0, len(args.Principals))
	for _, name := range args.Principals {
		if strings.Contains(name, "*") {
			return nil, fmt.Errorf("the principal %q is a wildcard, but a host certificate must name each host", name)
		}
		if net.ParseIP(name) == nil {
			if err := validateDNSName(name); err != nil {
				return nil, fmt.Errorf("the principal %q is not a host name or IP address: %w", name, err)
			}
		}
		// ssh compares with the name in lower case.
		names = append(names, strings.ToLower(name))
	}
	return names, nil
}

func sshPermissions(args *SSHCertificateArgs) (ssh.Permissions, error) {
	extensions := args.Extensions
	switch {
	case args.Host && len(extensions) > 0:
		return ssh.Permissions{}, errors.New("a host certificate has no extensions")
	case args.Host:
		return ssh.Permissions{}, nil
	case extensions == nil:
		extensions = []string{defaultSSHExtension}
	}
	permissions := ssh.Permissions{Extensions: map[string]string{}}
	for _, name := range extensions {
		if !slices.Contains(sshExtensions, name) {
			return ssh.Permissions{}, fmt.Errorf("unknown SSH certificate extension %q: use %s", name, strings.Join(sshExtensions, ", "))
		}
		permissions.Extensions[name] = ""
	}
	return permissions, nil
}

// checkSSHKey returns an error unless pub is a plain key that is strong enough
// to certify or to sign with.
func checkSSHKey(pub ssh.PublicKey) error {
	switch pub.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256:
		return nil
	case ssh.KeyAlgoRSA:
		if key, ok := pub.(ssh.CryptoPublicKey); ok {
			if key, ok := key.CryptoPublicKey().(*rsa.PublicKey); ok {
				if bits := key.N.BitLen(); bits < minRSABits {
					return fmt.Errorf("the SSH key is RSA-%d, which is too weak; use RSA-%d or longer, ECDSA, or Ed25519", bits, minRSABits)
				}
				return nil
			}
		}
	}
	return fmt.Errorf("an SSH key of type %s is not supported; use an RSA, ECDSA, or Ed25519 key", pub.Type())
}
