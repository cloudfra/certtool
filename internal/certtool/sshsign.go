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
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cloudfra/certtool/internal/logging"
	"github.com/cloudfra/certtool/internal/safefile"
	certlib "github.com/cloudfra/certtool/pkg/certtool"
)

// validateSSHSign rejects options that --ssh-sign-key needs or would ignore,
// and --ssh-* options without it.
func validateSSHSign(args Args) error {
	defaults := DefaultArgs()
	if args.SSHSignKey == "" {
		if flag := firstSet([]flagUse{
			{"--ssh-ca-key", args.SSHCAKey != ""},
			{"--ssh-host", args.SSHHost},
			{"--ssh-principals", args.SSHPrincipals != ""},
			{"--ssh-key-id", args.SSHKeyID != ""},
			{"--ssh-extensions", args.SSHExtensions != defaults.SSHExtensions},
		}); flag != "" {
			return fmt.Errorf("%s needs --ssh-sign-key, the public key to sign", flag)
		}
		return nil
	}

	others := args
	others.SSHSignKey, others.SSHCAKey, others.SSHHost = "", "", false
	others.SSHPrincipals, others.SSHKeyID, others.SSHExtensions = "", "", defaults.SSHExtensions
	others.Validity, others.AgeIdentityFile = defaults.Validity, ""
	if args.YubiKey {
		others.YubiKey, others.YubiKeySerial, others.YubiKeySlot, others.YubiKeyPIN = false, "", defaults.YubiKeySlot, ""
	}
	switch {
	case others != defaults:
		return errors.New("--ssh-sign-key only takes the other --ssh-* options, --validity, --age-identity-file, and --yubikey with its serial number, slot, and PIN")
	case args.SSHCAKey != "" && args.YubiKey:
		return errors.New("--ssh-ca-key and --yubikey are mutually exclusive: each is the CA to sign with")
	case args.YubiKey && args.AgeIdentityFile != "":
		return errors.New("--age-identity-file decrypts --ssh-ca-key, so it does not apply to --yubikey")
	case args.SSHCAKey == "" && !args.YubiKey:
		return errors.New("--ssh-sign-key needs --ssh-ca-key, the private key of the SSH certificate authority, or --yubikey")
	case args.SSHPrincipals == "":
		return errors.New("--ssh-sign-key needs --ssh-principals, the login names or hosts the certificate is valid for")
	case args.SSHKeyID == "":
		return errors.New("--ssh-sign-key needs --ssh-key-id, the name of the certificate in the server's log")
	case args.SSHHost && args.SSHExtensions != defaults.SSHExtensions:
		return errors.New("--ssh-extensions does not apply to --ssh-host: only a user certificate has them")
	case args.Validity <= 0:
		return fmt.Errorf("--validity must be a positive duration, got %s", args.Validity)
	}
	return nil
}

func runSSHSign(ctx context.Context, args Args) error {
	pub, comment, err := readSSHPublicKey(args.SSHSignKey)
	if err != nil {
		return fmt.Errorf("--ssh-sign-key: %w", err)
	}
	var ca ssh.Signer
	if args.YubiKey {
		token, err := openYubiKey(ctx, args)
		if err != nil {
			return err
		}
		defer closeYubiKey(ctx, token)
		issuer, err := token.Issuer()
		if err != nil {
			return err
		}
		if ca, err = ssh.NewSignerFromSigner(issuer.Signer); err != nil {
			return err
		}
		warnFactoryDefaults(ctx, token)
	} else if ca, err = readSSHCAKey(args); err != nil {
		return fmt.Errorf("--ssh-ca-key: %w", err)
	}
	certArgs := &certlib.SSHCertificateArgs{
		CA:         ca,
		Host:       args.SSHHost,
		KeyID:      args.SSHKeyID,
		Principals: splitStrings(args.SSHPrincipals),
		Validity:   args.Validity,
	}
	if !args.SSHHost {
		// Not nil, which would select the default when the option is empty.
		certArgs.Extensions = append([]string{}, splitStrings(args.SSHExtensions)...)
	}
	cert, err := certlib.SignSSHCertificate(certArgs, pub)
	if err != nil {
		return err
	}

	// ssh and sshd look for the certificate of a key under this name.
	path := strings.TrimSuffix(args.SSHSignKey, ".pub") + "-cert.pub"
	line := bytes.TrimSpace(ssh.MarshalAuthorizedKey(cert))
	if comment != "" {
		line = append(line, " "+comment...)
	}
	if err := safefile.WritePublic(path, append(line, '\n')); err != nil {
		return err
	}
	trust := "the file that TrustedUserCAKeys in sshd_config names"
	if args.SSHHost {
		trust = "known_hosts"
	}
	logging.FromContext(ctx).Info("signed SSH key; add the line on standard output to "+trust+" to trust the CA", "cert", path, "key-id", cert.KeyId, "principals", cert.ValidPrincipals, "expires", time.Unix(int64(cert.ValidBefore), 0), "fingerprint", ssh.FingerprintSHA256(pub)) //nolint:gosec // The expiry was made from a time.
	fmt.Println(certlib.SSHTrustLine(cert))
	return nil
}

func readSSHPublicKey(path string) (key ssh.PublicKey, comment string, err error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, "", err
	}
	key, comment, _, rest, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return nil, "", fmt.Errorf("%s must hold an OpenSSH public key, such as id_ed25519.pub: %w", path, err)
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, "", fmt.Errorf("%s must hold one public key and nothing after it", path)
	}
	return key, comment, nil
}

func readSSHCAKey(args Args) (ssh.Signer, error) {
	enc, err := keyEncryption(args, nil)
	if err != nil {
		return nil, err
	}
	data, err := enc.ReadPrivateFile(args.SSHCAKey)
	if errors.Is(err, certlib.ErrNoAgeIdentity) {
		return nil, fmt.Errorf("%w; pass --age-identity-file or set %s", err, AgeIdentityEnv)
	}
	if errors.Is(err, certlib.ErrNoPrivateKeyPassword) {
		return nil, fmt.Errorf("%w; set the %s environment variable", err, PrivateKeyPasswordEnv)
	}
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(data)
	if _, ok := errors.AsType[*ssh.PassphraseMissingError](err); ok {
		return nil, fmt.Errorf("%s is protected with a passphrase, which certtool never asks for; encrypt the key with age instead", args.SSHCAKey)
	}
	if err != nil {
		return nil, fmt.Errorf("%s must hold a private key: %w", args.SSHCAKey, err)
	}
	return signer, nil
}
