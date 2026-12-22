# Certificate Spec

The `--spec` flag lets you define an entire certificate hierarchy in a single YAML file and generate all certificates in one pass.

```bash
certtool --spec certs.yaml --output-dir ./certs

# Sign the top-level certificates with a root CA on a YubiKey
certtool --yubikey --spec certs.yaml --output-dir ./certs
```

## Spec Format

A spec file is a YAML list of `CertificateSpec` entries. Each entry defines one certificate. Entries with `children` form a tree where the parent signs all child certificates.

### Fields

| Field                  | Type   | Required | Description                                                                                                                                                                                                                                                                                                      |
| ---------------------- | ------ | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `commonName`           | string | yes      | Subject common name (CN).                                                                                                                                                                                                                                                                                        |
| `certificateAuthority` | bool   |          | Must be `true` when the spec has `children`.                                                                                                                                                                                                                                                                     |
| `codeSigning`          | bool   |          | Generate a code signing certificate instead of TLS. A child must have the same value as its parent CA, so put code signing certificates at the top level.                                                                                                                                                        |
| `target`               | string |          | Platform profile for code signing (`windows7`, `windows10`, `windows11`, `linux`, `android`). Default: `windows10`.                                                                                                                                                                                              |
| `pfx`                  | string |          | TLS certificates only. Also write the certificate and key as a `.pfx` bundle, for systems that import one file (Windows, Java keystores, phones): `modern` (AES-256) or `legacy` (3DES with a SHA-1 MAC, for Windows 7 and 8 and older Apple systems). Code signing certificates get their `.pfx` from `target`. |
| `pfxPassword`          | string |          | Password for the `.pfx` bundle. Stored in plain text, so certtool warns about it; prefer `pfxPasswordEnv`.                                                                                                                                                                                                       |
| `pfxPasswordEnv`       | string |          | Name of an environment variable that holds the `.pfx` password, for `pfx` or code signing. It must be set when the spec is generated. `--export-spec` writes this instead of a password.                                                                                                                         |
| `keyType`              | string |          | Key algorithm and size (`RSA-2048`, `RSA-4096`, `ECDSA-256`, `ECDSA-384`).                                                                                                                                                                                                                                       |
| `validity`             | string |          | Go duration (e.g. `8760h` for 1 year, `87600h` for 10 years). Default: `8760h`.                                                                                                                                                                                                                                  |
| `organization`         | string |          | Subject organization (O).                                                                                                                                                                                                                                                                                        |
| `organizationalUnit`   | string |          | Subject organizational unit (OU).                                                                                                                                                                                                                                                                                |
| `country`              | string |          | Subject country (C).                                                                                                                                                                                                                                                                                             |
| `locality`             | string |          | Subject locality (L).                                                                                                                                                                                                                                                                                            |
| `province`             | string |          | Subject state/province (ST).                                                                                                                                                                                                                                                                                     |
| `hostnames`            | list   |          | DNS names and IPs added as SANs. A port suffix is removed; a wildcard must be the leftmost label with at least two labels after it (`*.example.com`).                                                                                                                                                            |
| `noLocalhost`          | bool   | `false`  | Leaf TLS certificates only. Leave out `localhost` and `127.0.0.1`, which are otherwise added. Use it for servers that are reached by name, and for client certificates.                                                                                                                                          |
| `emailAddresses`       | list   |          | Leaf TLS certificates only. Makes the certificate a person's, for S/MIME and Git commit signing: the addresses become SANs, the extended key usages are email protection and TLS client, and `localhost` and `127.0.0.1` are not added. The CAs above it allow email protection.                                 |
| `sshPublicKey`         | bool   | `false`  | Leaf certificates only. Also write the key's public half in OpenSSH format to `<filename>.key.pub`, for `authorized_keys`, `known_hosts`, SFTP, and Git SSH signing. OpenSSH reads the `.key` as it is. Rewritten on every run.                                                                                  |
| `filename`             | string |          | Override the output filename (without extension). Must be a plain file name: directories, `..`, and absolute paths are rejected so every file stays in `--output-dir`.                                                                                                                                           |
| `maxPathLen`           | int    |          | CAs only. How many CAs may sit below this one. Default: the number of CA levels below it in the spec, so `--chain 1,2,3` gives the root 1 and the intermediates 0. `-1` means no limit. Set it explicitly on a CA that may get more levels below it later; see [Planning for growth](#planning-for-growth).      |
| `permittedDNSDomains`  | list   |          | CAs only. DNS domains that certificates below the CA may use, as critical name constraints. `example.com` permits it and its subdomains; `.example.com` only its subdomains.                                                                                                                                     |
| `permittedIPRanges`    | list   |          | CAs only. IP ranges in CIDR notation, such as `10.0.0.0/8`, that certificates below the CA may use.                                                                                                                                                                                                              |
| `children`             | list   |          | Child specs signed by this certificate.                                                                                                                                                                                                                                                                          |

### Output filenames

By default, filenames are derived from the slugified common name path through the tree. For example, a leaf with CN `app.example.com` under a root with CN `Root CA` produces `root-ca-app-example-com.crt` and `root-ca-app-example-com.key`. Use the `filename` field to override.

## Examples

All example spec files are in [`pkg/certtool/testdata/`](../pkg/certtool/testdata/) and are used by the test suite.

### Simple CA chain

A root CA with a single leaf certificate for TLS.

```yaml
# testdata/simple-chain.yaml
- commonName: "Root CA"
  certificateAuthority: true
  keyType: "ECDSA-256"
  validity: "87600h"
  children:
    - commonName: "app.example.com"
      keyType: "ECDSA-256"
      validity: "8760h"
      hostnames:
        - app.example.com
        - localhost
```

```bash
certtool --spec simple-chain.yaml --output-dir ./certs
# Produces:
#   certs/root-ca.crt
#   certs/root-ca.key
#   certs/root-ca-app-example-com.crt
#   certs/root-ca-app-example-com.key
```

### Multiple services

A root CA issuing certificates for multiple services with custom filenames.

```yaml
# testdata/multi-service.yaml
- commonName: "Acme Corp Root CA"
  certificateAuthority: true
  keyType: "RSA-2048"
  validity: "87600h"
  organization: "Acme Corp"
  country: "US"
  children:
    - commonName: "api.acme.dev"
      keyType: "RSA-2048"
      validity: "8760h"
      hostnames:
        - api.acme.dev
        - api.acme.local
      filename: "api"
    - commonName: "web.acme.dev"
      keyType: "RSA-2048"
      validity: "8760h"
      hostnames:
        - web.acme.dev
      filename: "web"
    - commonName: "grpc.acme.dev"
      keyType: "RSA-2048"
      validity: "8760h"
      hostnames:
        - grpc.acme.dev
      filename: "grpc"
```

```bash
certtool --spec multi-service.yaml --output-dir ./certs
# Produces:
#   certs/acme-corp-root-ca.crt, certs/acme-corp-root-ca.key
#   certs/api.crt, certs/api.key
#   certs/web.crt, certs/web.key
#   certs/grpc.crt, certs/grpc.key
```

### Intermediate CA

A three-level hierarchy: root CA, intermediate CA, and leaf certificates.

```yaml
# testdata/intermediate-ca.yaml
- commonName: "Root CA"
  certificateAuthority: true
  keyType: "RSA-4096"
  validity: "87600h"
  children:
    - commonName: "Intermediate CA"
      certificateAuthority: true
      keyType: "RSA-2048"
      validity: "43800h"
      children:
        - commonName: "server.internal"
          keyType: "RSA-2048"
          validity: "8760h"
          hostnames:
            - server.internal
          filename: "server"
        - commonName: "db.internal"
          keyType: "RSA-2048"
          validity: "8760h"
          hostnames:
            - db.internal
          filename: "db"
```

```bash
certtool --spec intermediate-ca.yaml --output-dir ./certs
# Produces:
#   certs/root-ca.crt, certs/root-ca.key
#   certs/root-ca-intermediate-ca.crt, certs/root-ca-intermediate-ca.key
#   certs/server.crt, certs/server.key
#   certs/db.crt, certs/db.key
```

### Code signing

A code signing certificate for Windows 10/11.

```yaml
# testdata/code-signing.yaml
- commonName: "Acme Code Signing"
  codeSigning: true
  target: "windows10"
  organization: "Acme Corp"
  validity: "8760h"
  filename: "codesign"
```

```bash
certtool --spec code-signing.yaml --output-dir ./certs
# Produces:
#   certs/codesign.crt
#   certs/codesign.key
#   certs/codesign.pfx
```

### Mixed roots

Multiple independent trees in one file: a TLS hierarchy and a code signing certificate.

```yaml
# testdata/mixed-roots.yaml
- commonName: "TLS Root CA"
  certificateAuthority: true
  keyType: "ECDSA-256"
  validity: "87600h"
  children:
    - commonName: "frontend.example.com"
      keyType: "ECDSA-256"
      validity: "8760h"
      hostnames:
        - frontend.example.com
      filename: "frontend"
    - commonName: "backend.example.com"
      keyType: "ECDSA-256"
      validity: "8760h"
      hostnames:
        - backend.example.com
      filename: "backend"
- commonName: "Release Signing"
  codeSigning: true
  target: "windows10"
  validity: "8760h"
  filename: "release-sign"
```

```bash
certtool --spec mixed-roots.yaml --output-dir ./certs
# Produces:
#   certs/tls-root-ca.crt, certs/tls-root-ca.key
#   certs/frontend.crt, certs/frontend.key
#   certs/backend.crt, certs/backend.key
#   certs/release-sign.crt, certs/release-sign.key, certs/release-sign.pfx
```

### YubiKey root CA

With `--yubikey`, the root CA on a YubiKey signs every top-level entry instead of it being self-signed. Each entry still signs its own children. The spec itself is unchanged; leave the root out, because it is already on the YubiKey.

```yaml
# testdata/yubikey-intermediate.yaml
# Generate with: certtool --yubikey --spec yubikey-intermediate.yaml --output-dir ./certs
# The YubiKey root CA signs each top-level entry: an intermediate CA, which
# signs the leaf certificates, and a code signing certificate. The root itself
# stays on the YubiKey and is not part of the spec.
- commonName: "Acme Issuing CA"
  certificateAuthority: true
  organization: "Acme"
  keyType: "ECDSA-256"
  validity: "26280h"
  filename: "issuing-ca"
  children:
    - commonName: "api.internal.example.com"
      organization: "Acme"
      keyType: "ECDSA-256"
      validity: "2160h"
      hostnames:
        - api.internal.example.com
        - 10.0.0.12
      filename: "api"
    - commonName: "web.internal.example.com"
      organization: "Acme"
      keyType: "ECDSA-256"
      validity: "2160h"
      hostnames:
        - web.internal.example.com
      filename: "web"
    - commonName: "billing-client"
      organization: "Acme"
      keyType: "ECDSA-256"
      validity: "2160h"
      filename: "billing-client"
- commonName: "Acme Release Signing"
  codeSigning: true
  organization: "Acme"
  target: "windows10"
  validity: "8760h"
  filename: "release-sign"
```

```bash
certtool --yubikey --spec yubikey-intermediate.yaml --output-dir ./certs
# Produces:
#   certs/issuing-ca.crt, certs/issuing-ca.key         (signed by the YubiKey)
#   certs/api.crt, certs/api.key                        (signed by Acme Issuing CA)
#   certs/web.crt, certs/web.key                        (signed by Acme Issuing CA)
#   certs/billing-client.crt, certs/billing-client.key  (signed by Acme Issuing CA)
#   certs/release-sign.crt, certs/release-sign.key, certs/release-sign.pfx  (signed by the YubiKey)
```

The `--yubikey-*` flags select the YubiKey, slot, and PIN. See the [YubiKey root CA guide](use-cases/yubikey-root-ca.md) for setting up the YubiKey.

## Generating a hierarchy with --chain

For simple hierarchies you do not need a spec file. `--chain` takes the number of certificates in each layer, from the root down. The last layer is the leaf certificates and every earlier layer is a CA.

| Command           | Generates                                                                            |
| ----------------- | ------------------------------------------------------------------------------------ |
| `--chain 3`       | 3 standalone leaf certificates (no CA)                                               |
| `--chain 1,1`     | 1 root CA and 1 leaf                                                                 |
| `--chain 1,2,3`   | 1 root CA, 2 intermediate CAs, and 3 leaves under each intermediate (9 certificates) |
| `--chain 1,1,1,1` | 1 root CA, 2 stacked intermediate CAs, and 1 leaf                                    |
| `--chain 2,1,1`   | 2 independent trees, each with a root CA, an intermediate CA, and a leaf             |

```bash
certtool --chain 1,2,3 --common-name svc --organization Acme --output-dir ./certs
```

`--common-name` names the leaves (default: the `--organization` value) and `--organization` names the CAs. Every certificate gets a unique common name, so the output filenames never collide:

```text
certs/acme-root-ca.crt
certs/acme-root-ca-acme-intermediate-ca-1.crt
certs/acme-root-ca-acme-intermediate-ca-1-svc-1-1.crt
certs/acme-root-ca-acme-intermediate-ca-1-svc-1-2.crt
certs/acme-root-ca-acme-intermediate-ca-1-svc-1-3.crt
certs/acme-root-ca-acme-intermediate-ca-2.crt
certs/acme-root-ca-acme-intermediate-ca-2-svc-2-1.crt
...
```

Each certificate has a matching `.key` file. `--chain` and `--spec` cannot be combined; `--output-dir` applies to both.

### How certificates are named

| Rule                                                                                                                                                                                                            | Example                                                                                 |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| CAs are named `<organization> Root CA` and `<organization> Intermediate CA`.                                                                                                                                    | `Acme Root CA`                                                                          |
| When there is more than one intermediate tier, intermediates declare their depth. With a single tier the number is left out.                                                                                    | `Acme Intermediate 1 CA`, `Acme Intermediate 2 CA`                                      |
| Any layer with more than one certificate adds its 1-based position to the name. Positions from the root down are joined with dots, so the name shows the lineage. Layers with a single certificate add nothing. | `--chain 1,2,3` names the leaves `svc 1.1`, `svc 1.2`, `svc 1.3`, `svc 2.1`, and so on. |
| `--name-prefix` puts a prefix in front of every name. It is empty by default.                                                                                                                                   | `--name-prefix prod` gives `prod Acme Root CA`                                          |

If your `--common-name` would produce the same name as a generated CA (for example `--common-name "Acme Root CA"`), `certtool` reports an error instead of generating duplicate names.

```bash
# Keep two environments apart in one output directory
certtool --chain 1,1 --common-name svc --organization Acme --name-prefix prod --output-dir ./certs
certtool --chain 1,1 --common-name svc --organization Acme --name-prefix staging --output-dir ./certs
```

## Running a spec again

`--spec` and `--chain` reuse what is already in `--output-dir`. A certificate whose `.crt` and `.key` files both exist is kept, and only missing certificates are generated, signed by their existing or new parents. To extend a hierarchy, add entries to the spec and run it again:

```bash
certtool --spec certs.yaml --output-dir ./certs   # creates the root CA and api
# add a web entry under the root CA in certs.yaml, then:
certtool --spec certs.yaml --output-dir ./certs   # reuses the root CA and api, creates web
```

A reused certificate must still fit the spec. certtool stops with an error, before touching that certificate, when:

- only one of its `.crt` and `.key` files exists, or the key does not match the certificate;
- its common name or `certificateAuthority` differs from the spec;
- it is a CA whose name constraints (`permittedDNSDomains`, `permittedIPRanges`, or those inherited from its parent) or `maxPathLen` differ from what the spec gives it now. The default `maxPathLen` counts the CAs below it, so adding or removing a level of CAs changes it;
- its key is not of the spec's `keyType`, or of the key type of its code signing `target`. An entry that sets neither keeps the key it has;
- it is a leaf for other `hostnames` or `emailAddresses` than the spec lists. Order, case, ports, and `localhost` and `127.0.0.1` do not matter, unless the spec sets `noLocalhost`;
- it is for another purpose: TLS, email, or code signing;
- it has expired;
- it is not signed by its parent in the spec, for example because the parent's files were deleted and the parent was regenerated;
- its `.pfx` exists but does not open with the spec's password, or holds another certificate or key. After changing a password, delete the `.pfx`; it is built again from the existing key.

A reused entry's other fields, such as `validity` and `organization`, are not compared. To regenerate one certificate, delete its `.crt` and `.key` files, along with those of everything below it. To regenerate everything, pass `--overwrite`. A code signing entry whose `.pfx` is missing gets a new `.pfx` built from its existing key.

### Keep the output directory private

A CA found in `--output-dir` is used to sign, so anyone who can put files there can give you a CA whose key they know, and anyone who can read the keys there can use them. certtool warns when another user:

- can change the output directory;
- can change a private key or `.pfx` it reuses, or owns it;
- can read a private key or `.pfx` it reuses or has just written, unless it is encrypted with `--encrypt-to`. New files are private on Linux and macOS, but on Windows they get the permissions of the directory.

It looks at owners and mode bits, or at the access control list on Windows. Administrators, `root`, and a user's own group do not count as other users. Pass `--strict-dir` to stop instead of warning, for example in a script whose log nobody reads.

certtool never changes the permissions of a file it reuses, because a server may depend on them. To make a key private again, run `chmod 600` on it, or on Windows `icacls FILE /inheritance:r /grant:r "%USERNAME%:F"`. If someone who should not have the key could read it, regenerate it.

### Planning for growth

A CA's name constraints and `maxPathLen` are part of its signed certificate, so they cannot change while it is reused. Laying the hierarchy out for what may come later saves regenerating a CA, and redistributing the root, when it does:

- **New hostnames** need no planning. `permittedDNSDomains: [example.com]` permits `example.com` and every name below it, such as `api.example.com` or `new.eu.example.com`, so certificates for new hosts are just new entries. A CA with no constraints permits any name.
- **New domains** each get their own issuing CA. Keep the root's constraints broad, or leave them out, and give each domain an issuing CA constrained to it. A domain added later is a new issuing CA under the same root, which is reused, so clients keep trusting it. An issuing CA whose key leaks can then only issue for its own domain.
- **New levels of CAs** need an explicit `maxPathLen` on the CAs above them. The default counts the CA levels below a CA today, so adding a level later changes it and the CA can no longer be reused. Set `maxPathLen` to the most levels you expect, or `-1` for no limit.

```yaml
- commonName: Acme Root CA
  certificateAuthority: true
  # Room for an issuing CA and one more level below it.
  maxPathLen: 2
  filename: root
  children:
    - commonName: Acme example.com CA
      certificateAuthority: true
      permittedDNSDomains: [example.com]
      filename: example-com-ca
      children:
        - commonName: api.example.com
          hostnames: [api.example.com]
          filename: api
    # Added later: the root and the example.com CA are reused.
    - commonName: Acme example.org CA
      certificateAuthority: true
      permittedDNSDomains: [example.org]
      filename: example-org-ca
      children:
        - commonName: shop.example.org
          hostnames: [shop.example.org]
          filename: shop
```

To give an existing CA another domain, add it to the CA's `permittedDNSDomains`, delete the files of that CA and everything below it, and run the spec again.

## Starting from a scenario

`--scenario` writes a commented spec for a common situation to `--output-dir` and generates it; with `--export-spec` it only writes the spec. Scenarios cover web servers, local HTTPS, mutual TLS, gRPC, microservices, databases, Active Directory LDAPS, Kubernetes, VPNs, 802.1X EAP-TLS, IoT and MQTT, Kafka, Docker, Git servers and commit signing, SSH and SFTP keys, FTPS, iOS and Android apps, Android app signing, code signing, and TLS-inspecting proxies.

```bash
certtool --scenario active-directory --organization Acme --hostnames dc01.corp.example.com,dc02.corp.example.com --output-dir certs
# After editing certs/active-directory.yaml:
certtool --spec certs/active-directory.yaml --output-dir certs
```

[Scenarios](scenarios.md) describes each one and shows the spec it writes.

## Exporting a spec with --export-spec

`--export-spec <path>` writes the spec as YAML instead of generating certificates, or to standard output when the path is `-`. It works with `--scenario`, `--chain`, `--spec`, and plain flags, so you can start from a generated hierarchy and customize it.

```bash
certtool --chain 1,2,1 --common-name svc --organization Acme --export-spec certs.yaml
```

```yaml
- commonName: Acme Root CA
  certificateAuthority: true
  children:
    - commonName: Acme Intermediate CA 1
      certificateAuthority: true
      children:
        - commonName: svc 1
    - commonName: Acme Intermediate CA 2
      certificateAuthority: true
      children:
        - commonName: svc 2
```

Edit the file, for example to add `hostnames` to the leaves, then generate the certificates from it:

```bash
certtool --spec certs.yaml --output-dir ./certs
```

Exporting the flags of a single certificate is a quick way to see the field names:

```bash
certtool --hostnames example.com --export-spec single.yaml
```

```yaml
- commonName: cloudfra
  keyType: RSA-2048
  validity: 8760h0m0s
  organization: cloudfra
  organizationalUnit: gows
  country: US
  locality: Seattle
  province: WA
  hostnames:
    - example.com
```
