# certtool spec format

A spec is a YAML list of certificates. An entry with `children` is a CA that signs each child. Generate with `certtool --spec certs.yaml --output-dir certs`. To get a starting file, run `certtool --scenario web --organization Acme --hostnames api.example.com --export-spec certs.yaml` (see the scenarios at the end of this page), or `certtool --chain 1,2,1 --organization Acme --export-spec certs.yaml` for a bare hierarchy.

## Fields

| Field                                                                   | Description                                                                                                                                                                              |
| ----------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `commonName`                                                            | Required. Subject common name.                                                                                                                                                           |
| `certificateAuthority`                                                  | Must be `true` on an entry with `children`.                                                                                                                                              |
| `children`                                                              | Certificates signed by this entry.                                                                                                                                                       |
| `maxPathLen`                                                            | CAs only. CAs allowed below this one; defaults to the depth of CAs the spec puts below it, `-1` for no limit.                                                                            |
| `permittedDNSDomains`, `permittedIPRanges`                              | CAs only. Name constraints: the DNS domains and CIDR ranges certificates below the CA may use.                                                                                           |
| `keyType`                                                               | `RSA-2048`, `RSA-4096`, `ECDSA-256`, `ECDSA-384`.                                                                                                                                        |
| `validity`                                                              | Go duration, for example `8760h`. Default `8760h`.                                                                                                                                       |
| `hostnames`                                                             | DNS names and IP addresses added as SANs.                                                                                                                                                |
| `noLocalhost`                                                           | Leaf only: leave out the automatic `localhost` and `127.0.0.1`.                                                                                                                          |
| `emailAddresses`                                                        | Leaf only: email SANs for S/MIME and Git commit signing. Sets the email protection and TLS client usages and drops the automatic `localhost`/`127.0.0.1`.                                |
| `sshPublicKey`                                                          | Leaf only: also write `<filename>.key.pub` in OpenSSH format, for SSH, SFTP, and Git SSH signing.                                                                                        |
| `organization`, `organizationalUnit`, `country`, `locality`, `province` | Subject fields.                                                                                                                                                                          |
| `codeSigning`                                                           | `true` for a code signing certificate. Keep these at the top level of the spec: a child must have the same `codeSigning` value as its CA, so a TLS CA cannot hold code signing children. |
| `target`                                                                | Code signing profile: `windows7`, `windows10` (default), `windows11`, `linux`, `android` (RSA-4096 app signing keystore).                                                                |
| `pfx`                                                                   | TLS certificates only: also write a `.pfx` of the certificate and key, `modern` (AES-256) or `legacy` (3DES, for Windows 7/8 and older Apple systems).                                   |
| `pfxPasswordEnv`                                                        | Name of an environment variable holding the `.pfx` password, for `pfx` or code signing. Use this instead of `pfxPassword`, which stores the password in plain text.                      |
| `filename`                                                              | Output file name without extension. Directories, `..`, and absolute paths are rejected.                                                                                                  |

## Running again

Running the same spec again reuses certificates whose `.crt` and `.key` files already exist in `--output-dir`, so new entries extend the hierarchy under the existing CAs. A reused certificate must match the spec's common name and CA flag, be unexpired, and be signed by its parent; otherwise certtool stops and names the files to delete. `--overwrite` regenerates everything.

## Output names

Without `filename`, each file is named after the slugified common names on the path from the root, so a leaf `app.example.com` under `Root CA` becomes `root-ca-app-example-com.crt` and `.key`. Code signing entries for Windows targets also get a `.pfx`. Set `filename` on every entry when other tools need stable paths.

## Example

```yaml
- commonName: "Platform CA"
  certificateAuthority: true
  organization: "Acme"
  keyType: "ECDSA-384"
  validity: "43800h"
  filename: "platform-ca"
  children:
    - commonName: "api.internal.example.com"
      keyType: "ECDSA-256"
      validity: "2160h"
      hostnames:
        - api.internal.example.com
        - 10.0.0.12
      filename: "api"
    - commonName: "billing-client"
      keyType: "ECDSA-256"
      validity: "2160h"
      filename: "billing-client"
- commonName: "Acme Release Signing"
  codeSigning: true
  target: "windows10"
  organization: "Acme"
  filename: "release-sign"
```

This writes `platform-ca`, `api`, and `billing-client` as `.crt` and `.key` files, plus `release-sign.crt`, `release-sign.key`, and `release-sign.pfx`.

## With a YubiKey

`certtool --yubikey --spec certs.yaml --output-dir certs` signs every top-level entry with the root CA on the YubiKey instead of self-signing it. Leave the root out of the spec, because it already lives on the YubiKey. Code signing entries may then be top-level entries signed by the YubiKey root.

Ready-made, commented specs for Kubernetes, Active Directory, mTLS, databases, VPN, EAP-TLS, IoT, Kafka, Docker, Git and commit signing, SSH and SFTP keys, FTPS, iOS, Android, and more: `certtool --scenario NAME --export-spec -`, described at <https://github.com/cloudfra/certtool/blob/main/docs/scenarios.md>.
