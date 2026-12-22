// Copyright 2022 Jeremy Edwards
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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func newTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestIssueCertificate(t *testing.T) {
	issuer := newTestIssuer(t)
	key := newTestKey(t)

	cert, err := IssueCertificate(&Args{CommonName: "a", Hostnames: []string{"a.example.com", "10.0.0.5"}, Issuer: issuer}, key.Public())
	if err != nil {
		t.Fatalf("IssueCertificate() err = %v", err)
	}

	if !key.PublicKey.Equal(cert.PublicKey) {
		t.Error("the certificate does not hold the key it was given")
	}
	if want := []string{"a.example.com"}; !slices.Equal(cert.DNSNames, want) {
		t.Errorf("DNSNames = %q, want %q", cert.DNSNames, want)
	}
	if len(cert.IPAddresses) != 1 || !cert.IPAddresses[0].Equal(net.IPv4(10, 0, 0, 5)) {
		t.Errorf("IPAddresses = %v, want only 10.0.0.5", cert.IPAddresses)
	}
	verifyChain(t, issuer.Certificate, cert)
}

func TestIssueCertificate_CA(t *testing.T) {
	issuer := newTestIssuer(t)
	caKey := newTestKey(t)
	maxPathLen := 0
	_, ipRange, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}

	ca, err := IssueCertificate(&Args{
		CA:                  true,
		CommonName:          "Issuing CA",
		MaxPathLen:          &maxPathLen,
		PermittedDNSDomains: []string{testExampleCom},
		PermittedIPRanges:   []*net.IPNet{ipRange},
		Issuer:              issuer,
	}, caKey.Public())
	if err != nil {
		t.Fatalf("IssueCertificate() err = %v", err)
	}

	if !ca.IsCA || ca.MaxPathLen != 0 || !ca.MaxPathLenZero {
		t.Errorf("IsCA = %v, MaxPathLen = %d, MaxPathLenZero = %v, want a CA with a path length of 0", ca.IsCA, ca.MaxPathLen, ca.MaxPathLenZero)
	}
	if !slices.Equal(ca.PermittedDNSDomains, []string{testExampleCom}) || len(ca.PermittedIPRanges) != 1 || ca.PermittedIPRanges[0].String() != "10.0.0.0/8" {
		t.Errorf("permitted names = %q and %v, want %s and 10.0.0.0/8", ca.PermittedDNSDomains, ca.PermittedIPRanges, testExampleCom)
	}
	if !ca.PermittedDNSDomainsCritical {
		t.Error("the name constraints are not critical")
	}
	if want := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}; !slices.Equal(ca.ExtKeyUsage, want) {
		t.Errorf("ExtKeyUsage = %v, want %v", ca.ExtKeyUsage, want)
	}

	caIssuer := &Issuer{Certificate: ca, Signer: caKey}
	leaf, err := IssueCertificate(&Args{Hostnames: []string{"a.example.com"}, Issuer: caIssuer}, newTestKey(t).Public())
	if err != nil {
		t.Fatalf("IssueCertificate() for a permitted name err = %v", err)
	}
	verifyChain(t, issuer.Certificate, leaf, ca)

	if _, err := IssueCertificate(&Args{Hostnames: []string{"a.other.com"}, Issuer: caIssuer}, newTestKey(t).Public()); err == nil {
		t.Error("IssueCertificate() signed a.other.com, which the CA does not permit")
	}
}

func TestIssueCertificate_Usage(t *testing.T) {
	testCases := []struct {
		usage       Usage
		want, other x509.ExtKeyUsage
	}{
		{UsageServer, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		{UsageClient, x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	for _, tc := range testCases {
		t.Run(string(tc.usage), func(t *testing.T) {
			issuer := newTestIssuer(t)
			cert, err := IssueCertificate(&Args{Hostnames: []string{testExampleCom}, Usage: tc.usage, Issuer: issuer}, newTestKey(t).Public())
			if err != nil {
				t.Fatalf("IssueCertificate() err = %v", err)
			}
			if !slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{tc.want}) {
				t.Errorf("ExtKeyUsage = %v, want only %v", cert.ExtKeyUsage, tc.want)
			}

			roots := x509.NewCertPool()
			roots.AddCert(issuer.Certificate)
			if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{tc.want}}); err != nil {
				t.Errorf("Verify() for its own usage err = %v", err)
			}
			if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{tc.other}}); err == nil {
				t.Error("Verify() accepted the certificate for the other usage")
			}
		})
	}
}

// TestIssueCertificate_ClockSkew covers a machine whose clock is a little
// behind the one that signed its certificate.
func TestIssueCertificate_ClockSkew(t *testing.T) {
	newIssuer := func(t *testing.T, notBefore time.Time) *Issuer {
		t.Helper()

		key := newTestKey(t)
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			NotBefore:             notBefore,
			NotAfter:              time.Now().Add(time.Hour),
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return &Issuer{Certificate: cert, Signer: key}
	}

	old, err := IssueCertificate(&Args{Issuer: newIssuer(t, time.Now().Add(-time.Hour))}, newTestKey(t).Public())
	if err != nil {
		t.Fatal(err)
	}
	if off := time.Since(old.NotBefore) - 5*time.Minute; off.Abs() > 5*time.Second {
		t.Errorf("NotBefore = %v, want 5 minutes ago", old.NotBefore)
	}

	fresh := newIssuer(t, time.Now())
	cert, err := IssueCertificate(&Args{Issuer: fresh}, newTestKey(t).Public())
	if err != nil {
		t.Fatal(err)
	}
	if !cert.NotBefore.Equal(fresh.Certificate.NotBefore) {
		t.Errorf("NotBefore = %v, want the issuer's %v", cert.NotBefore, fresh.Certificate.NotBefore)
	}
}

func TestIssueCertificate_Errors(t *testing.T) {
	const leafOnly = "usage applies only to TLS leaf certificates"

	issuer := newTestIssuer(t)
	testCases := []struct {
		name string
		args Args
		want string
	}{
		{"no issuer", Args{}, "needs an issuer"},
		{"unknown usage", Args{Usage: "peer", Issuer: issuer}, `unknown usage "peer"`},
		{"usage on a CA", Args{Usage: UsageClient, CA: true, Issuer: issuer}, leafOnly},
		{"usage with code signing", Args{Usage: UsageClient, CodeSigning: true, Issuer: issuer}, leafOnly},
		{"usage with email", Args{Usage: UsageClient, EmailAddresses: []string{"a@example.com"}, Issuer: issuer}, leafOnly},
		{"server without names", Args{Usage: UsageServer, Issuer: issuer}, "needs at least one hostname"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := IssueCertificate(&tc.args, newTestKey(t).Public())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("IssueCertificate() err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}
