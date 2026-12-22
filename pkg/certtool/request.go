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
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
)

const (
	certificateRequestPEMType = "CERTIFICATE REQUEST"
	// newCertificateRequestPEMType is what Windows certreq writes.
	newCertificateRequestPEMType = "NEW CERTIFICATE REQUEST"

	minRSABits = 2048
)

// CreateCertificateRequest returns a PEM certificate signing request for
// signer's key, which may be held on a hardware token. The subject and
// Hostnames in args are only a request: the CA decides what the certificate
// says.
func CreateCertificateRequest(args *Args, signer crypto.Signer) ([]byte, error) {
	fillDefaults(args)

	dnsNames, ips, err := subjectAltNames(args.Hostnames)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:     argsToPkixName(args, ""),
		DNSNames:    dnsNames,
		IPAddresses: ips,
	}, signer)
	if err != nil {
		return nil, fmt.Errorf("cannot create certificate request: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: certificateRequestPEMType, Bytes: der}), nil
}

// GenerateCertificateRequest generates a key of args.KeyType and returns a
// certificate signing request for it and the private key, both in PEM.
func GenerateCertificateRequest(args *Args) (csrPEM, keyPEM []byte, err error) {
	fillDefaults(args)

	privateKey, err := generatePrivateKeyFromType(*args.KeyType)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot generate private key, %w", err)
	}
	signer, ok := privateKey.(crypto.Signer)
	if !ok {
		return nil, nil, fmt.Errorf("private key of type %T cannot sign a certificate request", privateKey)
	}
	csrPEM, err = CreateCertificateRequest(args, signer)
	if err != nil {
		return nil, nil, err
	}
	block, err := pemBlockForKey(privateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot create PEM block for private key, %w", err)
	}
	return csrPEM, pem.EncodeToMemory(block), nil
}

// ParseCertificateRequest reads the single PEM certificate signing request in
// data. The request must be signed by the key it holds, and the key must be one
// that certtool would generate. Files saved by Windows PowerShell, in UTF-16 or UTF-8
// with a byte order mark, are accepted too.
func ParseCertificateRequest(data []byte) (*x509.CertificateRequest, error) {
	block, rest := pem.Decode(decodeText(data))
	if block == nil {
		return nil, fmt.Errorf("certificate request contains no PEM data")
	}
	if block.Type != certificateRequestPEMType && block.Type != newCertificateRequestPEMType {
		return nil, fmt.Errorf("the PEM data is a %s, not a certificate request", block.Type)
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, fmt.Errorf("the file holds more than one certificate request, or data after it")
	}

	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("cannot parse certificate request: %w", err)
	}
	if err := checkRequest(csr); err != nil {
		return nil, err
	}
	return csr, nil
}

// SignCertificateRequest certifies the key in csr with args.Issuer or
// args.ParentKeyPair. Only the key comes from csr: its subject, names, and
// extensions are ignored, and args decides everything the certificate says.
func SignCertificateRequest(args *Args, csr *x509.CertificateRequest) (*x509.Certificate, error) {
	if err := checkRequest(csr); err != nil {
		return nil, err
	}
	return IssueCertificate(args, csr.PublicKey)
}

// checkRequest returns an error unless csr was signed by the key it holds and
// that key is strong enough to certify.
func checkRequest(csr *x509.CertificateRequest) error {
	if err := checkRequestKey(csr.PublicKey); err != nil {
		return err
	}
	if err := csr.CheckSignature(); err != nil {
		return fmt.Errorf("the certificate request's signature is not valid, so it may have been changed: %w", err)
	}
	return nil
}

func checkRequestKey(pub crypto.PublicKey) error {
	var name string
	switch pub := pub.(type) {
	case *rsa.PublicKey:
		if pub.N.BitLen() >= minRSABits {
			return nil
		}
		name = fmt.Sprintf("RSA-%d", pub.N.BitLen())
	case *ecdsa.PublicKey:
		size := pub.Curve.Params().BitSize
		switch size {
		case 256, 384, 521:
			return nil
		}
		name = fmt.Sprintf("ECDSA-%d", size)
	case ed25519.PublicKey:
		name = "Ed25519"
	default:
		name = fmt.Sprintf("%T", pub)
	}
	return fmt.Errorf("the certificate request has a key of type %s, which is not supported; use RSA-2048 or longer, ECDSA-256, ECDSA-384, or ECDSA-521", name)
}

// PublicKeyFingerprint returns "sha256:" and the hex SHA-256 of pub's
// SubjectPublicKeyInfo. It is the same for a key, a request for it, and its
// certificates, so people can compare it and programs can pin it.
func PublicKeyFingerprint(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("cannot encode public key: %w", err)
	}
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
