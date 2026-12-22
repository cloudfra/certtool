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

//go:build windows || (cgo && ((linux && !android) || (darwin && !ios) || freebsd || openbsd))

package yubikey

import (
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cloudfra/certtool/pkg/certtool"
	"github.com/go-piv/piv-go/v2/piv"
)

// The signer of a CA on the YubiKey also works as an SSH certificate authority.
func TestIssuer_SignsSSHCertificate(t *testing.T) {
	card := newFakeCard(fakeSerial)
	root := putRoot(t, card, piv.SlotSignature, nil)
	issuer, err := openFake(t, card, Config{PIN: fakePIN}).Issuer()
	if err != nil {
		t.Fatalf("Issuer() err = %v", err)
	}
	ca, err := ssh.NewSignerFromSigner(issuer.Signer)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(root.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	cert, err := certtool.SignSSHCertificate(&certtool.SSHCertificateArgs{
		CA:         ca,
		KeyID:      "alice@laptop",
		Principals: []string{"alice"},
		Validity:   time.Hour,
	}, pub)
	if err != nil {
		t.Fatalf("SignSSHCertificate() err = %v", err)
	}
	if err := (&ssh.CertChecker{}).CheckCert("alice", cert); err != nil {
		t.Errorf("CheckCert() err = %v", err)
	}
	if card.signs != 1 {
		t.Errorf("the YubiKey signed %d times, want 1", card.signs)
	}
}
