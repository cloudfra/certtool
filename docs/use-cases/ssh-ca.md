# SSH certificate authority

With plain SSH keys, every client has to learn every host's key, and every server has to list every user's key. People answer "yes" to the unknown host question without checking. With an SSH certificate authority (CA), clients and servers only need to know the CA: a new host is trusted on the first connection, and a user's access ends when their certificate expires.

OpenSSH certificates are not X.509 certificates. Use a CA key made only for SSH, not one that signs TLS certificates, and separate CAs for hosts and users if different people run them.

## 1. Make the CA key

certtool makes the key together with a `.crt`, which SSH does not use. Encrypt the key with [age](encrypted-keys.md), because anyone who has it can log in anywhere:

```bash
certtool --common-name "SSH CA" --key-type ECDSA-256 --encrypt-to age1... \
  --public-certificate ssh-ca.crt --private-key ssh-ca.key   # writes ssh-ca.key.age
```

An unencrypted key from `ssh-keygen -t ed25519 -f ssh-ca` works too. certtool cannot read a key with a passphrase, because it never asks for one.

The key can also stay on a [YubiKey](yubikey-root-ca.md), where nobody can copy it. Give it a slot of its own, apart from a root CA in `9c`:

```bash
certtool --yubikey-generate-root --yubikey-slot 83 --common-name "SSH CA" --key-type ECDSA-256 \
  --validity 87600h --public-certificate ssh-ca.crt
```

Then use `--yubikey --yubikey-slot 83` in place of `--ssh-ca-key` and `--age-identity-file` below. Every signature needs the PIN from `CERTTOOL_YUBIKEY_PIN` and a touch, and works until the certificate in the slot expires.

## 2. Sign host keys

Copy the public key of a host, such as `/etc/ssh/ssh_host_ed25519_key.pub`, to the machine with the CA. The private key stays on the host. List every name and address that clients use for the host:

```bash
certtool --ssh-sign-key ssh_host_ed25519_key.pub --ssh-ca-key ssh-ca.key.age --age-identity-file backup.txt \
  --ssh-host --ssh-principals server1.example.com,192.0.2.5 --ssh-key-id server1 --validity 2160h
```

This writes `ssh_host_ed25519_key-cert.pub`. Copy it to `/etc/ssh` on the host, add this line to `sshd_config`, and reload sshd:

```text
HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub
```

certtool also prints the line that clients need in `~/.ssh/known_hosts`, or in `/etc/ssh/ssh_known_hosts` for everyone on a machine:

```text
@cert-authority server1.example.com,192.0.2.5 ecdsa-sha2-nistp256 AAAA...
```

One line can cover all hosts: replace the names with a pattern such as `*.example.com`. Do not use `*`, which would trust the CA for every host on the internet.

## 3. Sign user keys

The principals are the login names the user may use:

```bash
certtool --ssh-sign-key id_ed25519.pub --ssh-ca-key ssh-ca.key.age --age-identity-file backup.txt \
  --ssh-principals alice,deploy --ssh-key-id alice@laptop --validity 24h
```

This writes `id_ed25519-cert.pub`. The user keeps it next to `id_ed25519`, where `ssh` finds it.

certtool prints the public key of the CA. Save it on every server as `/etc/ssh/user_ca.pub`, and add this line to `sshd_config`:

```text
TrustedUserCAKeys /etc/ssh/user_ca.pub
```

The certificate permits a terminal and running commands, but no forwarding. To permit more, list everything it should have, such as `--ssh-extensions permit-pty,permit-port-forwarding`.

`--ssh-key-id` appears in the server's log at every login, so use a name that tells you whose key it is.

## 4. Check and renew

`ssh-keygen -L -f id_ed25519-cert.pub` shows what a certificate says. To renew it, run the same command again: it replaces the certificate and the key stays the same.

A certificate cannot be taken back without updating every server (`RevokedKeys` in `sshd_config`), so keep `--validity` short, above all for users. The default is a year.
