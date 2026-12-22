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
	"crypto/x509"
	"errors"
	"fmt"

	"software.sslmate.com/src/go-pkcs12"
)

func toPFX(cert *x509.Certificate, privateKey any, password string, legacy bool) ([]byte, error) {
	if legacy {
		return pkcs12.LegacyDES.Encode(privateKey, cert, nil, password)
	}
	return pkcs12.Modern.Encode(privateKey, cert, nil, password)
}

// reusedPFXProblem returns why the .pfx in data cannot be reused for cert and
// key, or "" when it holds them and opens with password. It may also hold the
// certificates of CAs.
func reusedPFXProblem(data []byte, cert *x509.Certificate, key crypto.Signer, password string) string {
	pfxKey, pfxCert, _, err := pkcs12.DecodeChain(data, password)
	if errors.Is(err, pkcs12.ErrIncorrectPassword) {
		return "does not open with the .pfx password of the spec"
	}
	if err != nil {
		return fmt.Sprintf("cannot be read: %v", err)
	}
	if !pfxCert.Equal(cert) {
		return "holds another certificate"
	}
	if k, ok := pfxKey.(interface{ Equal(crypto.PrivateKey) bool }); !ok || !k.Equal(key) {
		return "holds another key"
	}
	return ""
}
