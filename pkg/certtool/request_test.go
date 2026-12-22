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
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"io"
	"strings"
	"testing"
	"unicode/utf16"
)

// tokenKey is a signer whose private key cannot be read, like one on a
// hardware token.
type tokenKey struct{ key *ecdsa.PrivateKey }

func (k tokenKey) Public() crypto.PublicKey { return k.key.Public() }

func (k tokenKey) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return k.key.Sign(random, digest, opts)
}

// encodeRequest returns a PEM request made from template and signed by key.
func encodeRequest(t *testing.T, template *x509.CertificateRequest, key crypto.Signer) []byte {
	t.Helper()

	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestGenerateCertificateRequest(t *testing.T) {
	for _, keyType := range []KeyType{{"RSA", 2048}, {"ECDSA", 256}, {"ECDSA", 384}} {
		t.Run(keyType.Algorithm, func(t *testing.T) {
			csrPEM, keyPEM, err := GenerateCertificateRequest(&Args{CommonName: "node", Hostnames: []string{"a.example.com:443", "10.0.0.5"}, KeyType: &keyType})
			if err != nil {
				t.Fatalf("GenerateCertificateRequest() err = %v", err)
			}
			csr, err := ParseCertificateRequest(csrPEM)
			if err != nil {
				t.Fatalf("ParseCertificateRequest() err = %v", err)
			}
			if csr.Subject.CommonName != "node" || len(csr.DNSNames) != 1 || csr.DNSNames[0] != "a.example.com" || len(csr.IPAddresses) != 1 {
				t.Errorf("CN = %q, DNSNames = %q, IPAddresses = %v, want node, a.example.com, and 10.0.0.5", csr.Subject.CommonName, csr.DNSNames, csr.IPAddresses)
			}

			// ReadKeyPair needs a certificate, so sign one to read the key back.
			cert, err := SignCertificateRequest(&Args{CommonName: "node", Issuer: newTestIssuer(t)}, csr)
			if err != nil {
				t.Fatalf("SignCertificateRequest() err = %v", err)
			}
			_, key, err := ReadKeyPair(EncodeCertificatePEM(cert), keyPEM)
			if err != nil {
				t.Fatalf("ReadKeyPair() err = %v", err)
			}
			if pub, ok := key.(crypto.Signer).Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(csr.PublicKey) {
				t.Error("the private key does not match the request")
			}
		})
	}
}

func TestCreateCertificateRequest_Signer(t *testing.T) {
	key := newTestKey(t)
	csrPEM, err := CreateCertificateRequest(&Args{CommonName: "node"}, tokenKey{key})
	if err != nil {
		t.Fatalf("CreateCertificateRequest() err = %v", err)
	}
	csr, err := ParseCertificateRequest(csrPEM)
	if err != nil {
		t.Fatalf("ParseCertificateRequest() err = %v", err)
	}
	if !key.PublicKey.Equal(csr.PublicKey) {
		t.Error("the request does not hold the signer's key")
	}
}

// encodeUTF16 returns text the way PowerShell's > writes it, in UTF-16 with a
// byte order mark and CRLF line ends.
func encodeUTF16(t *testing.T, text []byte, order binary.AppendByteOrder) []byte {
	t.Helper()

	data := order.AppendUint16(nil, 0xFEFF)
	for _, unit := range utf16.Encode([]rune(strings.ReplaceAll(string(text), "\n", "\r\n"))) {
		data = order.AppendUint16(data, unit)
	}
	return data
}

func TestParseCertificateRequest(t *testing.T) {
	request := encodeRequest(t, &x509.CertificateRequest{}, newTestKey(t))
	for name, data := range map[string][]byte{
		"as written":     request,
		"CRLF":           bytes.ReplaceAll(request, []byte("\n"), []byte("\r\n")),
		"certreq header": bytes.ReplaceAll(request, []byte("CERTIFICATE REQUEST"), []byte("NEW CERTIFICATE REQUEST")),
		"blank lines":    append(bytes.Clone(request), "\r\n\r\n"...),
		"UTF-8 BOM":      append([]byte("\xef\xbb\xbf"), request...),
		"UTF-16LE":       encodeUTF16(t, request, binary.LittleEndian),
		"UTF-16BE":       encodeUTF16(t, request, binary.BigEndian),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseCertificateRequest(data); err != nil {
				t.Errorf("ParseCertificateRequest() err = %v", err)
			}
		})
	}
}

func TestParseCertificateRequest_Errors(t *testing.T) {
	const acceptedKeys = "use RSA-2048 or longer, ECDSA-256, ECDSA-384, or ECDSA-521"

	request := encodeRequest(t, &x509.CertificateRequest{}, newTestKey(t))
	block, _ := pem.Decode(request)
	block.Bytes[len(block.Bytes)-1] ^= 1

	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GODEBUG", "rsa1024min=0")
	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // A weak key that must be refused.
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		data []byte
		want []string
	}{
		{"no PEM", []byte("hello"), []string{"no PEM data"}},
		{"no PEM in UTF-16", encodeUTF16(t, []byte("hello"), binary.LittleEndian), []string{"no PEM data"}},
		{"certificate", EncodeCertificatePEM(newTestIssuer(t).Certificate), []string{"not a certificate request"}},
		{"two requests", append(bytes.Clone(request), request...), []string{"more than one"}},
		{"bad signature", pem.EncodeToMemory(block), []string{"signature"}},
		{"RSA-1024", encodeRequest(t, &x509.CertificateRequest{}, rsa1024), []string{"RSA-1024", acceptedKeys}},
		{"P-224", encodeRequest(t, &x509.CertificateRequest{}, p224), []string{"ECDSA-224", acceptedKeys}},
		{"Ed25519", encodeRequest(t, &x509.CertificateRequest{}, ed), []string{"Ed25519", acceptedKeys}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseCertificateRequest(tc.data)
			if err == nil {
				t.Fatal("ParseCertificateRequest() err = nil")
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("err = %v, want it to contain %q", err, want)
				}
			}
		})
	}
}

// TestSignCertificateRequest_IgnoresRequestedNames checks that a request cannot
// give itself a name or make itself a CA.
func TestSignCertificateRequest_IgnoresRequestedNames(t *testing.T) {
	basicConstraints, err := asn1.Marshal(struct{ IsCA bool }{true})
	if err != nil {
		t.Fatal(err)
	}
	key := newTestKey(t)
	csr, err := ParseCertificateRequest(encodeRequest(t, &x509.CertificateRequest{
		Subject:         pkix.Name{CommonName: "evil"},
		DNSNames:        []string{"evil.example.com"},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: basicConstraints}},
	}, key))
	if err != nil {
		t.Fatal(err)
	}

	cert, err := SignCertificateRequest(&Args{CommonName: "good", Usage: UsageClient, Issuer: newTestIssuer(t)}, csr)
	if err != nil {
		t.Fatalf("SignCertificateRequest() err = %v", err)
	}
	if cert.Subject.CommonName != "good" || len(cert.DNSNames) != 0 || cert.IsCA {
		t.Errorf("CN = %q, DNSNames = %q, IsCA = %v, want good, no names, and not a CA", cert.Subject.CommonName, cert.DNSNames, cert.IsCA)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		t.Error("the certificate does not hold the request's key")
	}
}

// TestSignCertificateRequest_ChecksRequest covers a request that did not come
// from ParseCertificateRequest.
func TestSignCertificateRequest_ChecksRequest(t *testing.T) {
	csr, err := ParseCertificateRequest(encodeRequest(t, &x509.CertificateRequest{}, newTestKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	csr.Signature[len(csr.Signature)-1] ^= 1
	if _, err := SignCertificateRequest(&Args{Issuer: newTestIssuer(t)}, csr); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("SignCertificateRequest() err = %v, want a signature error", err)
	}
}

func TestPublicKeyFingerprint(t *testing.T) {
	key := newTestKey(t)
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	want := "sha256:" + hex.EncodeToString(sum[:])

	csr, err := ParseCertificateRequest(encodeRequest(t, &x509.CertificateRequest{}, key))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := SignCertificateRequest(&Args{Issuer: newTestIssuer(t)}, csr)
	if err != nil {
		t.Fatal(err)
	}
	for name, pub := range map[string]crypto.PublicKey{"key": key.Public(), "request": csr.PublicKey, "certificate": cert.PublicKey} {
		if got, err := PublicKeyFingerprint(pub); err != nil || got != want {
			t.Errorf("PublicKeyFingerprint() of the %s = %q, %v, want %q", name, got, err, want)
		}
	}
	if _, err := PublicKeyFingerprint("not a key"); err == nil {
		t.Error("PublicKeyFingerprint() of a string err = nil")
	}
}
