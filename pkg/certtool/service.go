// Copyright 2026 Cloudfra
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package certtool

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// Fingerprint returns the hex SHA-256 of a certificate's DER encoding, the pin
// that PinnedClientTLS checks. It changes when the certificate is renewed;
// PublicKeyFingerprint does not while the key stays the same.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// SelfSignedServer generates a self-signed server certificate, for a service
// whose clients pin it with PinnedClientTLS instead of trusting a CA. It
// returns the certificate and key with the pin. The key type defaults to
// ECDSA-256.
func SelfSignedServer(args *Args) (*KeyPair, string, error) {
	server := *args
	if server.Issuer != nil || server.ParentKeyPair != nil {
		return nil, "", errors.New("a self-signed server certificate cannot have an issuer or a parent key pair")
	}
	if server.Usage == "" {
		server.Usage = UsageServer
	}
	if server.Usage != UsageServer {
		return nil, "", fmt.Errorf("a server certificate cannot have usage %q", server.Usage)
	}
	if server.KeyType == nil {
		server.KeyType = &KeyType{Algorithm: ecdsaAlgorithm, KeyLength: 256}
	}
	kp, err := GenerateKeyPair(&server)
	if err != nil {
		return nil, "", err
	}
	block, _ := pem.Decode(kp.PublicCertificate)
	return kp, Fingerprint(block.Bytes), nil
}

// PinnedClientTLS returns a client configuration that accepts only the server
// certificate with the given pin, as Fingerprint returns it; colons and upper
// case, as OpenSSL writes them, are accepted. The pin replaces every other
// check, so the certificate's names and expiry do not matter.
func PinnedClientTLS(pin string) (*tls.Config, error) {
	if strings.HasPrefix(pin, "sha256:") {
		return nil, errors.New("the pin is a public key fingerprint; use the SHA-256 fingerprint of the certificate")
	}
	want, err := hex.DecodeString(strings.ReplaceAll(pin, ":", ""))
	if err != nil || len(want) != sha256.Size {
		return nil, fmt.Errorf("the pin %q is not a SHA-256 fingerprint of %d hex digits", pin, 2*sha256.Size)
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // VerifyConnection checks the certificate instead.
		// Unlike VerifyPeerCertificate, this also runs for resumed sessions.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("the server sent no certificate")
			}
			got := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(got[:], want) != 1 {
				return fmt.Errorf("the server's certificate has the SHA-256 fingerprint %x, not the pinned %x", got, want)
			}
			return nil
		},
	}, nil
}

// MutualServerTLS returns a server configuration that presents identity and
// accepts only clients whose certificate chains to one of the PEM certificates
// in clientCAs. To renew the certificate without a restart, set GetCertificate
// on the result and clear Certificates.
func MutualServerTLS(identity *KeyPair, clientCAs []byte) (*tls.Config, error) {
	cert, pool, err := mutualTLS(identity, clientCAs)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}, nil
}

// MutualClientTLS returns a client configuration that presents identity and
// accepts only servers whose certificate is for the name dialed and chains to
// one of the PEM certificates in serverCAs. To renew the certificate without a
// restart, set GetClientCertificate on the result.
func MutualClientTLS(identity *KeyPair, serverCAs []byte) (*tls.Config, error) {
	cert, pool, err := mutualTLS(identity, serverCAs)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
	}, nil
}

func mutualTLS(identity *KeyPair, cas []byte) (tls.Certificate, *x509.CertPool, error) {
	cert, err := tls.X509KeyPair(identity.PublicCertificate, identity.PrivateKey)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("cannot use the certificate and key: %w", err)
	}
	pool, err := caPool(cas)
	return cert, pool, err
}

// caPool returns a pool of the CA certificates in data. It is an error if there
// are none, because crypto/tls would trust the system's CAs instead, or if
// anything in data is not a CA certificate.
func caPool(data []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	count := 0
	for rest := bytes.TrimSpace(data); len(rest) > 0; rest = bytes.TrimSpace(rest) {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return nil, errors.New("the CA certificates are not PEM encoded")
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("the CA certificates hold a %s", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("cannot parse a CA certificate: %w", err)
		}
		if !cert.IsCA {
			return nil, fmt.Errorf("the certificate %q is not a CA certificate", cert.Subject.CommonName)
		}
		pool.AddCert(cert)
		count++
	}
	if count == 0 {
		return nil, errors.New("no CA certificates were given")
	}
	return pool, nil
}

// NewToken returns a random bearer token of 32 bytes in hex, for services that
// authorize each call. Compare tokens with subtle.ConstantTimeCompare.
func NewToken() string {
	token := make([]byte, 32)
	rand.Read(token) //nolint:errcheck // It never returns an error.
	return hex.EncodeToString(token)
}
