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
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"time"
)

// issuer returns the CA that args sign with, or nil for a self-signed
// certificate.
func (args *Args) issuer() (*Issuer, error) {
	if args.Issuer != nil && args.ParentKeyPair != nil {
		return nil, fmt.Errorf("issuer and parent key pair are mutually exclusive")
	}

	if args.Issuer != nil {
		if args.Issuer.Certificate == nil || args.Issuer.Signer == nil {
			return nil, fmt.Errorf("issuer must have both a certificate and a signer")
		}
		return args.Issuer, nil
	}

	if args.ParentKeyPair == nil {
		return nil, nil
	}
	hasPublicCertificate := len(args.ParentKeyPair.PublicCertificate) > 0
	hasPrivateKey := len(args.ParentKeyPair.PrivateKey) > 0
	switch {
	case !hasPublicCertificate && !hasPrivateKey:
		return nil, nil
	case !hasPrivateKey:
		return nil, fmt.Errorf("root public certificate data was set but root private key data was not")
	case !hasPublicCertificate:
		return nil, fmt.Errorf("root private key data was set but root public certificate data was not")
	}

	certificate, privateKey, err := ReadKeyPair(args.ParentKeyPair.PublicCertificate, args.ParentKeyPair.PrivateKey)
	if err != nil {
		return nil, err
	}
	signer, ok := privateKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("parent private key of type %T cannot sign certificates", privateKey)
	}
	return &Issuer{Certificate: certificate, Signer: signer}, nil
}

// signCertificate signs template for pub with issuer and returns the DER
// encoding. It changes template to fit within what issuer permits.
func signCertificate(template *x509.Certificate, pub crypto.PublicKey, issuer *Issuer, codeSigning bool) ([]byte, error) {
	if err := checkIssuer(issuer.Certificate, template, time.Now()); err != nil {
		return nil, err
	}
	// A certificate is only valid while its issuer is, so it must not claim to
	// outlive it.
	if template.NotAfter.After(issuer.Certificate.NotAfter) {
		template.NotAfter = issuer.Certificate.NotAfter
	}
	return createCertificate(template, issuer.Certificate, pub, issuer.Signer, codeSigning)
}

// selfSignCertificate signs template with the key it certifies.
func selfSignCertificate(template *x509.Certificate, privateKey any, codeSigning bool) ([]byte, error) {
	signer, ok := privateKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("private key of type %T cannot sign certificates", privateKey)
	}
	return createCertificate(template, template, signer.Public(), signer, codeSigning)
}

func createCertificate(template, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer, codeSigning bool) ([]byte, error) {
	// The signature algorithm must match the key that signs the certificate,
	// which is the parent's key unless the certificate is self-signed.
	var err error
	template.SignatureAlgorithm, err = signatureAlgorithm(signer.Public(), codeSigning)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
	if err != nil {
		return nil, fmt.Errorf("cannot create X.509 public certificate, %w", err)
	}
	return der, nil
}
