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
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// exchange connects client to server over TLS and returns whether the session
// was resumed and the first error of either side.
func exchange(t *testing.T, server, client *tls.Config) (resumed bool, err error) {
	t.Helper()

	listener, err := tls.Listen("tcp", "127.0.0.1:0", server)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close() //nolint:errcheck // The test is over.

	served := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			served <- err
			return
		}
		defer conn.Close() //nolint:errcheck // The test is over.
		// Writing completes the handshake, which verifies the client.
		_, err = conn.Write([]byte("ok"))
		served <- err
	}()

	dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: client}
	conn, err := dialer.DialContext(t.Context(), "tcp", listener.Addr().String())
	if err != nil {
		return false, errors.Join(err, <-served)
	}
	defer conn.Close() //nolint:errcheck // The test is over.
	// Reading to the end receives the session ticket and a rejected client
	// certificate's alert.
	if _, err := io.ReadAll(conn); err != nil {
		return false, errors.Join(err, <-served)
	}
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		t.Fatalf("connection is a %T", conn)
	}
	return tlsConn.ConnectionState().DidResume, <-served
}

func serverTLS(t *testing.T, kp *KeyPair) *tls.Config {
	t.Helper()

	cert, err := tls.X509KeyPair(kp.PublicCertificate, kp.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
}

func TestSelfSignedServer(t *testing.T) {
	t.Parallel()
	args := &Args{CommonName: "studio", Hostnames: []string{"studio.example.com", "192.0.2.20"}, Validity: 48 * time.Hour}
	kp, pin, err := SelfSignedServer(args)
	if err != nil {
		t.Fatalf("SelfSignedServer() err = %v", err)
	}
	cert := parseCertificatePEM(t, kp.PublicCertificate)
	for _, name := range []string{"studio.example.com", "192.0.2.20", "localhost"} {
		if err := cert.VerifyHostname(name); err != nil {
			t.Errorf("VerifyHostname(%s) err = %v", name, err)
		}
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || cert.IsCA {
		t.Errorf("usages = %v, CA %t; want only a TLS server", cert.ExtKeyUsage, cert.IsCA)
	}
	if cert.PublicKeyAlgorithm != x509.ECDSA {
		t.Errorf("key = %v, want ECDSA by default", cert.PublicKeyAlgorithm)
	}
	if pin != Fingerprint(cert.Raw) || len(pin) != 64 || pin != strings.ToLower(pin) {
		t.Errorf("pin = %q, want the lower case hex SHA-256 of the certificate", pin)
	}
	if args.Usage != "" || args.KeyType != nil {
		t.Error("SelfSignedServer() changed the caller's Args")
	}
}

func TestSelfSignedServer_Errors(t *testing.T) {
	t.Parallel()
	for name, args := range map[string]*Args{
		"CA":            {CA: true},
		"code signing":  {CodeSigning: true},
		"client":        {Usage: UsageClient},
		"issuer":        {Issuer: newTestIssuer(t)},
		"parent":        {ParentKeyPair: &KeyPair{PublicCertificate: []byte("x")}},
		"bad host name": {Hostnames: []string{"not a name"}},
	} {
		if _, _, err := SelfSignedServer(args); err == nil {
			t.Errorf("SelfSignedServer() with %s err = nil, want an error", name)
		}
	}
}

func TestPinnedClientTLS(t *testing.T) {
	t.Parallel()
	kp, pin, err := SelfSignedServer(&Args{Hostnames: []string{"studio.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	_, otherPin, err := SelfSignedServer(&Args{Hostnames: []string{"studio.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	server := serverTLS(t, kp)

	var colons strings.Builder
	for i := 0; i < len(pin); i += 2 {
		if i > 0 {
			colons.WriteByte(':')
		}
		colons.WriteString(strings.ToUpper(pin[i : i+2]))
	}
	// openssl x509 -fingerprint -sha256 writes the second form.
	for _, p := range []string{pin, colons.String()} {
		client, err := PinnedClientTLS(p)
		if err != nil {
			t.Fatalf("PinnedClientTLS(%q) err = %v", p, err)
		}
		if _, err := exchange(t, server, client); err != nil {
			t.Errorf("connecting with pin %q err = %v", p, err)
		}
	}

	client, err := PinnedClientTLS(otherPin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exchange(t, server, client); err == nil || !strings.Contains(err.Error(), pin) {
		t.Errorf("connecting with the pin of another certificate err = %v, want one that names the server's", err)
	}
}

// VerifyPeerCertificate does not run on resumed sessions, so a pin checked
// there could be bypassed by a session made before the pin changed.
func TestPinnedClientTLS_ResumedSession(t *testing.T) {
	t.Parallel()
	kp, pin, err := SelfSignedServer(&Args{})
	if err != nil {
		t.Fatal(err)
	}
	server := serverTLS(t, kp)
	cache := tls.NewLRUClientSessionCache(1)
	client, err := PinnedClientTLS(pin)
	if err != nil {
		t.Fatal(err)
	}
	client.ServerName, client.ClientSessionCache = "studio", cache
	if _, err := exchange(t, server, client); err != nil {
		t.Fatal(err)
	}
	if resumed, err := exchange(t, server, client); err != nil || !resumed {
		t.Fatalf("second connection resumed %t, err = %v; want it resumed", resumed, err)
	}

	changed, err := PinnedClientTLS(strings.Repeat("00", 32))
	if err != nil {
		t.Fatal(err)
	}
	changed.ServerName, changed.ClientSessionCache = "studio", cache
	// Without this the test would also pass if the server had declined to
	// resume, which checks the pin of a full handshake instead.
	check, resumed := changed.VerifyConnection, false
	changed.VerifyConnection = func(cs tls.ConnectionState) error {
		resumed = cs.DidResume
		return check(cs)
	}
	if _, err := exchange(t, server, changed); err == nil || !resumed {
		t.Errorf("connecting with another pin: resumed %t, err = %v; want a resumed session that is refused", resumed, err)
	}
}

// One client configuration checks every connection it makes, not only the
// first.
func TestPinnedClientTLS_ServerChanges(t *testing.T) {
	t.Parallel()
	pinned, pin, err := SelfSignedServer(&Args{})
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := SelfSignedServer(&Args{})
	if err != nil {
		t.Fatal(err)
	}
	client, err := PinnedClientTLS(pin)
	if err != nil {
		t.Fatal(err)
	}
	client.ServerName, client.ClientSessionCache = "studio", tls.NewLRUClientSessionCache(1)
	for i, tc := range []struct {
		server  *KeyPair
		wantErr bool
	}{{pinned, false}, {other, true}, {pinned, false}, {other, true}} {
		if _, err := exchange(t, serverTLS(t, tc.server), client); (err != nil) != tc.wantErr {
			t.Errorf("connection %d err = %v, want an error %t", i, err, tc.wantErr)
		}
	}
}

func TestPinnedClientTLS_BadPin(t *testing.T) {
	t.Parallel()
	for pin, want := range map[string]string{
		"":                                  "SHA-256",
		"abcd":                              "SHA-256",
		strings.Repeat("zz", 32):            "SHA-256",
		"sha256:" + strings.Repeat("0", 64): "public key",
	} {
		if _, err := PinnedClientTLS(pin); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("PinnedClientTLS(%q) err = %v, want it to contain %q", pin, err, want)
		}
	}
}

func TestMutualTLS(t *testing.T) {
	t.Parallel()
	newCA := func(name string) *KeyPair {
		_, kp := generateCert(t, &Args{CA: true, CommonName: name})
		return kp
	}
	ca, otherCA := newCA("CA"), newCA("Other CA")
	leaf := func(parent *KeyPair, usage Usage) *KeyPair {
		_, kp := generateCert(t, &Args{ParentKeyPair: parent, Usage: usage, CommonName: string(usage)})
		return kp
	}

	server, err := MutualServerTLS(leaf(ca, UsageServer), ca.PublicCertificate)
	if err != nil {
		t.Fatalf("MutualServerTLS() err = %v", err)
	}
	for _, tc := range []struct {
		name     string
		identity *KeyPair
		cas      []byte
		wantErr  bool
	}{
		{"client", leaf(ca, UsageClient), ca.PublicCertificate, false},
		{"client of another CA", leaf(otherCA, UsageClient), ca.PublicCertificate, true},
		{"server certificate as a client", leaf(ca, UsageServer), ca.PublicCertificate, true},
		{"server of another CA", leaf(ca, UsageClient), otherCA.PublicCertificate, true},
	} {
		client, err := MutualClientTLS(tc.identity, tc.cas)
		if err != nil {
			t.Fatalf("MutualClientTLS() err = %v", err)
		}
		if _, err := exchange(t, server, client); (err != nil) != tc.wantErr {
			t.Errorf("connecting as a %s err = %v, want an error %t", tc.name, err, tc.wantErr)
		}
	}

	noCertificate, err := MutualClientTLS(leaf(ca, UsageClient), ca.PublicCertificate)
	if err != nil {
		t.Fatal(err)
	}
	noCertificate.Certificates = nil
	if _, err := exchange(t, server, noCertificate); err == nil {
		t.Error("a client without a certificate was accepted")
	}
}

// Without CAs, crypto/tls would silently trust every public CA.
func TestMutualTLS_BadCAs(t *testing.T) {
	t.Parallel()
	_, ca := generateCert(t, &Args{CA: true})
	_, leaf := generateCert(t, &Args{ParentKeyPair: ca})
	junk := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")})
	for name, cas := range map[string][]byte{
		"none":        nil,
		"not PEM":     []byte("junk"),
		"a key":       ca.PrivateKey,
		"broken":      append(append([]byte{}, ca.PublicCertificate...), junk...),
		"not a CA":    leaf.PublicCertificate,
		"text at end": append(append([]byte{}, ca.PublicCertificate...), "-----BEGIN"...),
	} {
		if _, err := MutualServerTLS(leaf, cas); err == nil {
			t.Errorf("MutualServerTLS() with CAs %s err = nil, want an error", name)
		}
		if _, err := MutualClientTLS(leaf, cas); err == nil {
			t.Errorf("MutualClientTLS() with CAs %s err = nil, want an error", name)
		}
	}
	both := append(append([]byte{}, ca.PublicCertificate...), ca.PublicCertificate...)
	if _, err := MutualServerTLS(leaf, both); err != nil {
		t.Errorf("MutualServerTLS() with two CAs err = %v", err)
	}
}

func TestNewToken(t *testing.T) {
	t.Parallel()
	a, b := NewToken(), NewToken()
	if len(a) != 64 || a == b {
		t.Errorf("NewToken() = %q then %q, want two different tokens of 64 hex digits", a, b)
	}
}
