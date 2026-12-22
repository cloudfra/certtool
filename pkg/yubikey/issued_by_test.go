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

//go:build windows || (cgo && ((linux && !android) || (darwin && !ios) || freebsd || openbsd))

package yubikey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"

	"github.com/cloudfra/certtool/pkg/certtool"
	"github.com/go-piv/piv-go/v2/piv"
)

// newFileCA returns a CA whose key is in memory, as one read from a file is.
func newFileCA(t *testing.T, args *certtool.Args) *certtool.Issuer {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	args.CA = true
	cert, err := certtool.CreateSelfSignedCertificate(args, key)
	if err != nil {
		t.Fatal(err)
	}
	return &certtool.Issuer{Certificate: cert, Signer: key}
}

func issuingArgs() *certtool.Args {
	return &certtool.Args{CommonName: "Acme Issuing CA", CA: true, KeyType: &certtool.KeyType{Algorithm: "ECDSA", KeyLength: 256}}
}

// An offline root in a file can certify an issuing CA on an otherwise empty
// YubiKey, which can then sign.
func TestGenerateIssuedBy(t *testing.T) {
	root := newFileCA(t, &certtool.Args{CommonName: "Offline Root"})
	card := newFakeCard(fakeSerial)
	token := openFake(t, card, pinConfig())

	ca, err := token.GenerateIssuedBy(root, issuingArgs(), "9c", TouchAlways, false)
	if err != nil {
		t.Fatalf("GenerateIssuedBy() err = %v", err)
	}
	if stored := card.certs[piv.SlotSignature.Key]; stored == nil || !stored.Equal(ca) {
		t.Error("the certificate was not stored in slot 9c")
	}
	if card.signs != 0 {
		t.Errorf("the YubiKey signed %d times, want none: the file signs", card.signs)
	}

	issuer, err := token.Issuer()
	if err != nil {
		t.Fatalf("Issuer() err = %v", err)
	}
	leaf, err := certtool.IssueCertificate(&certtool.Args{CommonName: "api", Hostnames: []string{"api.example.com"}, Issuer: issuer}, root.Signer.Public())
	if err != nil {
		t.Fatalf("IssueCertificate() with the new CA err = %v", err)
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root.Certificate)
	intermediates.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: "api.example.com"}); err != nil {
		t.Errorf("Verify() err = %v", err)
	}
}

// A root and an issuing CA fit on one YubiKey.
func TestGenerateIssued_CAInSecondSlot(t *testing.T) {
	card := newFakeCard(fakeSerial)
	root := putRoot(t, card, piv.SlotSignature, nil)
	token := openFake(t, card, pinConfig())

	ca, err := token.GenerateIssued(issuingArgs(), "82", TouchAlways, false)
	if err != nil {
		t.Fatalf("GenerateIssued() err = %v", err)
	}
	if err := ca.CheckSignatureFrom(root); err != nil || !ca.IsCA {
		t.Errorf("CheckSignatureFrom() err = %v, CA %t; want a CA signed by the root", err, ca.IsCA)
	}
}

// Mistakes are found while the slot still holds its old key.
func TestGenerateIssuedBy_KeepsKeyOnError(t *testing.T) {
	maxPathLen := 0
	limited := newFileCA(t, &certtool.Args{CommonName: "Leaves Only", MaxPathLen: &maxPathLen})
	root := newFileCA(t, &certtool.Args{CommonName: "Offline Root"})
	for name, tc := range map[string]struct {
		issuer func(old *x509.Certificate, card *fakeCard) *certtool.Issuer
		want   string
	}{
		"key of another CA": {func(*x509.Certificate, *fakeCard) *certtool.Issuer {
			return &certtool.Issuer{Certificate: root.Certificate, Signer: limited.Signer}
		}, "does not match the key"},
		"path length": {func(*x509.Certificate, *fakeCard) *certtool.Issuer { return limited }, "path length of 0"},
		"no CA":       {func(*x509.Certificate, *fakeCard) *certtool.Issuer { return nil }, "needs a CA"},
		"slot holds the CA": {func(old *x509.Certificate, card *fakeCard) *certtool.Issuer {
			return &certtool.Issuer{Certificate: old, Signer: card.keys[releaseSlot]}
		}, "holds the CA"},
	} {
		t.Run(name, func(t *testing.T) {
			card := newFakeCard(fakeSerial)
			slot, _ := piv.RetiredKeyManagementSlot(releaseSlot)
			old := putRoot(t, card, slot, nil)
			key := card.keys[releaseSlot]
			token := openFake(t, card, pinConfig())

			_, err := token.GenerateIssuedBy(tc.issuer(old, card), issuingArgs(), "82", TouchAlways, true)
			wantErr(t, err, "slot 82", tc.want)
			if card.keys[releaseSlot] != key || len(card.generated) != 0 {
				t.Error("the old key was destroyed")
			}
		})
	}
}
