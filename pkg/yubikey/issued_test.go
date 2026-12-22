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
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cloudfra/certtool/pkg/certtool"
	"github.com/go-piv/piv-go/v2/piv"
)

// releaseSlot is retired key management slot 82.
const releaseSlot = 0x82

func releaseArgs() *certtool.Args {
	return &certtool.Args{
		CommonName:  "Acme Release",
		CodeSigning: true,
		Validity:    30 * time.Minute,
		KeyType:     &certtool.KeyType{Algorithm: "ECDSA", KeyLength: 384},
	}
}

func TestGenerateIssued(t *testing.T) {
	card := newFakeCard(fakeSerial)
	root := putRoot(t, card, piv.SlotSignature, nil)
	rootKey := card.keys[piv.SlotSignature.Key]
	signs := 0
	token := openFake(t, card, Config{PIN: fakePIN, BeforeSign: func() { signs++ }})

	cert, err := token.GenerateIssued(releaseArgs(), "82", TouchCached, false)
	if err != nil {
		t.Fatalf("GenerateIssued() err = %v", err)
	}

	want := piv.Key{Algorithm: piv.AlgorithmEC384, PINPolicy: piv.PINPolicyAlways, TouchPolicy: piv.TouchPolicyCached}
	if len(card.generated) != 1 || card.generated[0] != want {
		t.Errorf("generated %+v, want only %+v", card.generated, want)
	}
	if stored := card.certs[releaseSlot]; stored == nil || !stored.Equal(cert) {
		t.Error("the certificate was not stored in slot 82")
	}
	if pub, ok := card.keys[releaseSlot].Public().(*ecdsa.PublicKey); !ok || !pub.Equal(cert.PublicKey) {
		t.Error("the certificate is not for the key in slot 82")
	}
	if !card.certs[piv.SlotSignature.Key].Equal(root) || card.keys[piv.SlotSignature.Key] != rootKey {
		t.Error("the root in slot 9c changed")
	}
	if signs != 1 || card.signs != 1 {
		t.Errorf("the root signed %d times (%d reported), want once", card.signs, signs)
	}

	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err != nil {
		t.Errorf("Verify() for code signing err = %v", err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Error("Verify() accepted the certificate for a TLS server")
	}
}

// Generating in the CA's own slot would destroy the CA key, however the slot is
// written.
func TestGenerateIssued_ParentSlot(t *testing.T) {
	for _, slot := range []string{"9c", "9C", "0x9c", ""} {
		t.Run(slot, func(t *testing.T) {
			card := newFakeCard(fakeSerial)
			putRoot(t, card, piv.SlotSignature, nil)
			token := openFake(t, card, pinConfig())

			_, err := token.GenerateIssued(releaseArgs(), slot, TouchAlways, true)
			wantErr(t, err, "slot 9c", "holds the CA")
			if len(card.generated) != 0 {
				t.Error("a key was generated")
			}
		})
	}
}

func TestGenerateIssued_Occupied(t *testing.T) {
	newCard := func(t *testing.T) *fakeCard {
		t.Helper()

		card := newFakeCard(fakeSerial)
		putRoot(t, card, piv.SlotSignature, nil)
		slot, _ := piv.RetiredKeyManagementSlot(releaseSlot)
		putRoot(t, card, slot, func(c *x509.Certificate) { c.Subject.CommonName = "Old Release" })
		return card
	}
	for name, tc := range map[string]struct {
		change func(*fakeCard)
		want   string
	}{
		"certificate": {func(*fakeCard) {}, `"Old Release"`},
		"key only":    {func(c *fakeCard) { delete(c.certs, releaseSlot) }, "already holds a key"},
		"key only on old firmware": {func(c *fakeCard) {
			delete(c.certs, releaseSlot)
			c.version = piv.Version{Major: 5, Minor: 2, Patch: 4}
		}, "already holds a key"},
	} {
		t.Run(name, func(t *testing.T) {
			card := newCard(t)
			tc.change(card)
			token := openFake(t, card, pinConfig())

			_, err := token.GenerateIssued(releaseArgs(), "82", TouchAlways, false)
			wantErr(t, err, "slot 82", tc.want)
			if len(card.generated) != 0 {
				t.Error("a key was generated")
			}

			if _, err := token.GenerateIssued(releaseArgs(), "82", TouchAlways, true); err != nil {
				t.Errorf("GenerateIssued() with overwrite err = %v", err)
			}
		})
	}
}

func TestGenerateIssued_ChecksBeforeGenerating(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*x509.Certificate)
		noRoot bool
		slot   string
		args   func(*certtool.Args)
		want   []string
	}{
		"no root":      {noRoot: true, want: []string{"slot 9c", "there is no certificate"}},
		"expired root": {mutate: func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }, want: []string{"slot 9c", "expired"}},
		"RSA-4096":     {args: func(a *certtool.Args) { a.KeyType = &certtool.KeyType{Algorithm: "RSA", KeyLength: 4096} }, want: []string{"slot 82", "firmware 5.7"}},
		"bad slot":     {slot: "77", want: []string{`"77"`}},
	} {
		t.Run(name, func(t *testing.T) {
			card := newFakeCard(fakeSerial)
			if !tc.noRoot {
				putRoot(t, card, piv.SlotSignature, tc.mutate)
			}
			token := openFake(t, card, pinConfig())
			args, slot := releaseArgs(), "82"
			if tc.args != nil {
				tc.args(args)
			}
			if tc.slot != "" {
				slot = tc.slot
			}

			_, err := token.GenerateIssued(args, slot, TouchAlways, false)
			wantErr(t, err, tc.want...)
			if len(card.generated) != 0 {
				t.Error("a key was generated")
			}
		})
	}
}

// Firmware before 5.3 cannot report key metadata.
func TestGenerateIssued_OldFirmware(t *testing.T) {
	card := newFakeCard(fakeSerial)
	card.version = piv.Version{Major: 5, Minor: 2, Patch: 4}
	putRoot(t, card, piv.SlotSignature, nil)
	token := openFake(t, card, pinConfig())

	if _, err := token.GenerateIssued(releaseArgs(), "82", TouchAlways, false); err != nil {
		t.Errorf("GenerateIssued() err = %v", err)
	}
}

func TestGenerateIssued_FailureAfterGenerating(t *testing.T) {
	for name, fail := range map[string]func(*fakeCard){
		"sign":  func(c *fakeCard) { c.signErr = errors.New("boom") },
		"store": func(c *fakeCard) { c.setCertErr = errors.New("boom") },
	} {
		t.Run(name, func(t *testing.T) {
			card := newFakeCard(fakeSerial)
			putRoot(t, card, piv.SlotSignature, nil)
			fail(card)
			token := openFake(t, card, pinConfig())

			_, err := token.GenerateIssued(releaseArgs(), "82", TouchAlways, false)
			wantErr(t, err, "slot 82", "boom", "rerun with overwrite")
		})
	}
}

// A slot that cannot be read may hold a key, so it must not count as empty.
func TestGenerateIssued_UnreadableSlot(t *testing.T) {
	for name, change := range map[string]func(*fakeCard){
		"metadata": func(c *fakeCard) { c.keyInfoErr = errors.New("boom") },
		"attestation": func(c *fakeCard) {
			c.version = piv.Version{Major: 5, Minor: 2, Patch: 4}
			c.attestErr = errors.New("boom")
		},
	} {
		t.Run(name, func(t *testing.T) {
			card := newFakeCard(fakeSerial)
			putRoot(t, card, piv.SlotSignature, nil)
			change(card)
			token := openFake(t, card, pinConfig())

			_, err := token.GenerateIssued(releaseArgs(), "82", TouchAlways, false)
			wantErr(t, err, "slot 82", "cannot check whether the slot is empty", "boom")
			if len(card.generated) != 0 {
				t.Error("a key was generated")
			}
		})
	}
}

// Renewing with overwrite must not lose the old key to a mistake that can be
// found first.
func TestGenerateIssued_OverwriteKeepsKeyOnError(t *testing.T) {
	managementKey := hex.EncodeToString(piv.DefaultManagementKey)
	for name, tc := range map[string]struct {
		cfg     Config
		mutate  func(*x509.Certificate)
		args    func(*certtool.Args)
		want    string
		retries int
	}{
		"wrong PIN": {cfg: Config{PIN: "654321", ManagementKey: managementKey}, want: "the PIN is incorrect, 2 attempts remain", retries: 2},
		"short PIN": {cfg: Config{PIN: "1", ManagementKey: managementKey}, want: "the PIN must be", retries: 3},
		"TLS only CA": {
			cfg:     pinConfig(),
			mutate:  func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} },
			want:    "code signing",
			retries: 3,
		},
		"bad arguments": {cfg: pinConfig(), args: func(a *certtool.Args) { a.EmailAddresses = []string{"a@example.com"} }, want: "cannot have email addresses", retries: 3},
	} {
		t.Run(name, func(t *testing.T) {
			card := newFakeCard(fakeSerial)
			putRoot(t, card, piv.SlotSignature, tc.mutate)
			slot, _ := piv.RetiredKeyManagementSlot(releaseSlot)
			putRoot(t, card, slot, nil)
			old := card.keys[releaseSlot]
			token := openFake(t, card, tc.cfg)
			args := releaseArgs()
			if tc.args != nil {
				tc.args(args)
			}

			_, err := token.GenerateIssued(args, "82", TouchAlways, true)
			wantErr(t, err, tc.want)
			if card.keys[releaseSlot] != old {
				t.Error("the old key was destroyed")
			}
			if card.retries != tc.retries || card.signs != 0 {
				t.Errorf("%d PIN attempts left and %d signatures, want %d and none", card.retries, card.signs, tc.retries)
			}
		})
	}
}

// Saying that a merely incorrect PIN is blocked would send people to the PUK.
func TestGenerateIssued_IncorrectPINIsNotBlocked(t *testing.T) {
	card := newFakeCard(fakeSerial)
	putRoot(t, card, piv.SlotSignature, nil)
	card.signErr = piv.AuthErr{Retries: 2}
	token := openFake(t, card, pinConfig())

	_, err := token.GenerateIssued(releaseArgs(), "82", TouchAlways, false)
	wantErr(t, err, "the PIN is incorrect, 2 attempts remain")
	if strings.Contains(err.Error(), "the PIN is blocked") || strings.Count(err.Error(), "the PIN is incorrect") != 1 {
		t.Errorf("err = %q, want it to say once that the PIN is incorrect, and not that it is blocked", err)
	}
}
