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
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
)

// reusedFieldsProblem returns how cert's key type, purpose, or names differ
// from those args would give a new certificate, or "" when they do not.
// Reusing it would silently ignore a change to what the certificate is trusted
// for.
func reusedFieldsProblem(cert *x509.Certificate, args *Args) string {
	if want := statedKeyType(args); want != "" {
		if got := publicKeyTypeName(cert.PublicKey); got != want {
			return fmt.Sprintf("has an %s key, but the spec asks for %s", got, want)
		}
	}

	template, err := newCertificateTemplate(args, cert.PublicKey)
	if err != nil {
		return fmt.Sprintf("cannot be checked against the spec: %v", err)
	}
	if !samePurpose(cert, template) {
		return fmt.Sprintf("allows %s, but the spec asks for %s", extKeyUsageNames(cert.ExtKeyUsage), extKeyUsageNames(template.ExtKeyUsage))
	}
	if args.CA {
		// A CA gets no names, so the spec's hostnames do not apply to it.
		return ""
	}
	if got, want := certificateNames(cert), certificateNames(template); got != want {
		return fmt.Sprintf("is for %s, but the spec is for %s", got, want)
	}
	if args.NoLocalhost && (hasExtra(cert.DNSNames, template.DNSNames, "localhost") || hasExtra(ipNames(cert), ipNames(template), "127.0.0.1")) {
		return "is also for localhost, but the spec sets noLocalhost"
	}
	return ""
}

// hasExtra reports whether name is in got but not in want.
func hasExtra(got, want []string, name string) bool {
	return slices.Contains(got, name) && !slices.Contains(want, name)
}

func ipNames(cert *x509.Certificate) []string {
	names := make([]string, len(cert.IPAddresses))
	for i, ip := range cert.IPAddresses {
		names[i] = ip.String()
	}
	return names
}

// statedKeyType returns the key type that keyType or the code signing target
// asks for, or "" when neither is set: certtool's own default is not a
// request, so it does not rule out a certificate that has another key.
func statedKeyType(args *Args) string {
	keyType := args.KeyType
	if keyType == nil && args.CodeSigning && args.Target != "" {
		if profile, err := GetProfile(args.Target); err == nil {
			keyType = &profile.KeyType
		}
	}
	if keyType == nil {
		return ""
	}
	return fmt.Sprintf("%s-%d", strings.ToUpper(keyType.Algorithm), keyType.KeyLength)
}

func publicKeyTypeName(pub crypto.PublicKey) string {
	switch pub := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("%s-%d", rsaAlgorithm, pub.N.BitLen())
	case *ecdsa.PublicKey:
		return fmt.Sprintf("%s-%d", ecdsaAlgorithm, pub.Curve.Params().BitSize)
	}
	return fmt.Sprintf("%T", pub)
}

// samePurpose reports whether cert has the extended key usages of template. A
// certificate without any, which certtool does not make but a spec may reuse,
// allows every purpose. A CA may allow more than the spec needs now, such as
// email protection after the last certificate with emailAddresses is removed.
func samePurpose(cert, template *x509.Certificate) bool {
	if len(cert.ExtKeyUsage) == 0 && len(cert.UnknownExtKeyUsage) == 0 {
		return true
	}
	for _, usage := range template.ExtKeyUsage {
		if !slices.Contains(cert.ExtKeyUsage, usage) {
			return false
		}
	}
	return cert.IsCA || len(cert.ExtKeyUsage) == len(template.ExtKeyUsage)
}

// certificateNames lists the names of cert in a canonical order, or "no
// names". The localhost names are left out, because certtool adds or drops
// them depending on the CA that signs the certificate.
func certificateNames(cert *x509.Certificate) string {
	var names []string
	for _, name := range cert.DNSNames {
		if name = strings.ToLower(name); name != "localhost" {
			names = append(names, name)
		}
	}
	slices.Sort(names)

	var others []string
	for _, ip := range cert.IPAddresses {
		if ip.String() != "127.0.0.1" {
			others = append(others, ip.String())
		}
	}
	others = append(others, cert.EmailAddresses...)
	slices.Sort(others)

	names = append(slices.Compact(names), slices.Compact(others)...)
	if len(names) == 0 {
		return "no names"
	}
	return strings.Join(names, ", ")
}
