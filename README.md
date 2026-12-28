# Aruba Certificate Renewer

[![Python lint](https://github.com/lloydsmart/aruba-cert-renewer/actions/workflows/lint-python.yml/badge.svg)](https://github.com/lloydsmart/aruba-cert-renewer/actions/workflows/lint-python.yml)
[![Markdown lint](https://github.com/lloydsmart/aruba-cert-renewer/actions/workflows/lint-markdown.yml/badge.svg)](https://github.com/lloydsmart/aruba-cert-renewer/actions/workflows/lint-markdown.yml)
[![Actions lint](https://github.com/lloydsmart/aruba-cert-renewer/actions/workflows/lint-actions.yml/badge.svg)](https://github.com/lloydsmart/aruba-cert-renewer/actions/workflows/lint-actions.yml)
[![Container lint](https://github.com/lloydsmart/aruba-cert-renewer/actions/workflows/lint-container.yml/badge.svg)](https://github.com/lloydsmart/aruba-cert-renewer/actions/workflows/lint-container.yml)
[![Tests](https://github.com/lloydsmart/aruba-cert-renewer/actions/workflows/test-python.yml/badge.svg)](https://github.com/lloydsmart/aruba-cert-renewer/actions/workflows/test-python.yml)
[![Container tests](https://github.com/lloydsmart/aruba-cert-renewer/actions/workflows/test-container.yml/badge.svg)](https://github.com/lloydsmart/aruba-cert-renewer/actions/workflows/test-container.yml)
[![CodeQL](https://github.com/lloydsmart/aruba-cert-renewer/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/lloydsmart/aruba-cert-renewer/actions/workflows/github-code-scanning/codeql)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

Automates monitoring and staged renewal of HTTPS certificates on
ArubaOS-Switch devices such as the Aruba 2930M.

## Current Status

Stable releases promote the exact tested RC image without rebuilding it. The
signed stable tag binds the RC tag and registry digest; fresh qualification,
attestation verification, smoke tests and security scans run before promotion.
See [Releasing](docs/releasing.md) for the signed annotation and archive format.
The full test matrix covers Python 3.12, 3.14 and the container's Python 3.15 runtime.

Implemented:

- SSH connectivity to ArubaOS-Switch using Netmiko
- Mandatory strict SSH host-key verification using a dedicated trust file
- Active Web certificate discovery and expiry reporting
- Explicit CSR generation on one selected switch
- Read-only retrieval of an existing pending CSR
- Cryptographic CSR validation, including legacy WC.16.11 RSA/SHA-1
  proof-of-possession signatures
- Signing an existing CSR with an internal OPNsense CA
- Strict validation and safe output of the issued public certificate
- Pre-install cryptographic verification of issued certificates against the
  configured CA bundle
- Install-only activation of an already-issued certificate on a pending Aruba CSR
- Mandatory post-install HTTPS chain, hostname, and exact-certificate verification
- Explicit one-command renewal with collision-safe automatic certificate naming
- Sequential threshold-based renewal across all or one configured switch
- Hardened one-shot container packaging for unattended threshold renewal

The `--sign-csr` stage does **not** install or activate the resulting certificate
on the switch. Generation, retrieval/signing, and installation remain available
as explicit, independently invoked stages for debugging and recovery.
External scheduling and final network deployment remain planned work.

## Architecture

There is one user-facing orchestration command:
`src/aruba_cert_renewer.py`.

- ArubaOS-Switch communication uses SSH through Netmiko. The switch generates
  and retains the certificate private key.
- OPNsense communication uses its HTTPS JSON Trust API through the standard
  Python library. TLS server-certificate verification is always enabled.
- Post-install verification opens a new standard-library TLS connection to the
  configured switch host and verifies that same DNS or IP identity.
- `src/opnsense_client.py` contains only the narrowly scoped OPNsense HTTP/JSON
  interaction.

`opnsense.base_url` must be one explicit HTTPS origin: an ASCII DNS hostname,
strict IPv4 address, or bracketed IPv6 address, with an optional port from 1 to
65535. One trailing slash is accepted and removed. Raw Unicode hostnames are
rejected; the renewer performs no IDNA conversion or Unicode hostname
normalization. Whitespace, userinfo, other paths, query strings, and fragments
are rejected.
OPNsense API requests ignore environment and system proxy settings; their route
comes from this configured origin.
The client rejects duplicate keys anywhere in API JSON, validates CA lookup and
CSR-signing inputs before requests, and limits returned public certificate PEM to
64 KiB. It accepts up to 101 unique DNS/IP SANs, matching one switch host plus
100 configured additional SAN inputs.

The OPNsense client is restricted to these routes:

- `GET /api/trust/cert/ca_list`
- `POST /api/trust/cert/add`
- `POST /api/trust/cert/generate_file/<uuid>/crt`

> [!CAUTION]
> `/api/trust/cert/search` must never be used. Current OPNsense versions can
> expose stored private-key material through that endpoint. This project also
> never requests the `prv` or `pkcs12` download types.

## Transport and Terminal-Output Policy

All OPNsense API and Aruba live-verification HTTPS clients require TLS 1.2 or
newer. TLS 1.3 remains available when both endpoints support it. CA certificate
verification and normal DNS hostname or IP-address verification are mandatory;
the Aruba live check additionally requires exact DER equality with the expected
certificate.

Supported ArubaOS-S WC.16.11 devices have been verified to offer modern,
mutually supported SSH algorithms. The application therefore disables CBC and
3DES ciphers, MD5 and SHA-1 MACs, SHA-1 key exchange, and the SHA-1 `ssh-rsa`
signature algorithm. AES-CTR, HMAC-SHA2, ECDH-SHA2 and SHA-256 key exchange,
and RSA-SHA2 host-key signatures remain available. RSA host keys remain
supported; only their legacy SHA-1 signature algorithm is prohibited. DSA and
Aruba-specific X.509 SSH algorithms are not required or enabled by the
application.

The reviewed SSH dependency pair is Paramiko 5.1.0 with Netmiko 4.8.0.
Paramiko 5.1 can negotiate hybrid key exchange when both peers support it.
Switches offering only ECDH-SHA2 for key exchange remain supported.
GSSAPI and RSA/SHA-1 signatures remain disabled.
For RSA user authentication, Paramiko selects RSA/SHA-512
when the switch omits `server-sig-algs`. It can also negotiate RSA/SHA-256 when
advertised. Local synthetic SSH tests exercise these connections with strict
host-key verification. Live verification on the supported Aruba firmware remains
an operational check.

Some legacy ArubaOS-S WC.16.11 firmware emits RSA/SHA-1 PKCS#10 CSR
self-signatures. SHA-1 is accepted only inside CSR proof-of-possession
verification and should be removed when supported devices no longer require
it. Issued HTTPS certificates must use SHA-256 or stronger, and SSH SHA-1
algorithms remain independently disabled.

Operator-facing configured, device-derived, and error text visibly escapes C0
and C1 terminal controls. The same boundary is applied after debug log records
are formatted, preventing ANSI/control-sequence injection and forged log lines.
Deliberately emitted validated PEM CSR output remains unchanged.

Pre-authentication SSH textual input is bounded on the same TCP connection
used for normal Paramiko host-key checking and authentication: at most 255 raw
bytes per line (including its terminator), 99 preceding informational lines,
and 25,500 raw textual bytes in total. These are project resource ceilings,
not Aruba vendor maxima. Aruba CLI reads use cumulative raw-byte limits at the
Netmiko SSH channel.
Known Netmiko ANSI expansion is checked before it runs, and normalized CLI
text has a separate cumulative limit. Session setup has 32 KiB for each limit.
Each application operation uses its existing returned-output ceiling plus its
command echo, prompt and a 4 KiB framing allowance; certificate paste also
allows the public certificate's possible terminal echo. The returned-output
checks remain in place. Overflow closes the SSH transport and requires a new
connection. The CLI limits begin after Paramiko creates the shell channel.
Inbound SSH transport packets are limited to a `packet_length` field value of
256 KiB throughout the connection. A larger declared packet closes the
connection before a body read sized from that declaration. The field excludes
its own four bytes and MAC; this is a project resource policy, not an Aruba
maximum. Large CLI output can span multiple permitted packets. The raw and
processed CLI budgets above and the returned-output checks still limit
cumulative application output. SSH compression is currently not requested;
enabling it later requires review of decompressed-output resource policy.
These limits do not cap kernel/socket buffering, finite Paramiko
transport/window buffers, or total process RSS.

## Requirements

- Python 3.12 or later
- cryptography 50.0.1
- Netmiko 4.8.0

Install the development dependencies in a virtual environment:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes -r requirements.txt
python -m pip install --require-hashes -r requirements-dev.txt
```

No additional HTTP runtime dependency is needed.

Direct dependencies are maintained in `requirements.in`,
`requirements-dev.in`, `requirements-tools.in`, and `requirements-security.in`.
Their corresponding `.txt` files are generated locks containing exact
transitive versions and package hashes. The development lock is compiled with
the runtime lock as a constraint and is installed alongside it.

To regenerate the locks, create a clean Python 3.12 environment and install the
pinned lock-generation tools from their own lock:

```bash
python3.12 -m venv .venv-locks
source .venv-locks/bin/activate
python -m pip install --require-hashes -r requirements-tools.txt
./scripts/compile-requirements.sh
git diff -- requirements.txt requirements-dev.txt requirements-tools.txt \
  requirements-security.txt
```

A normal compilation preserves existing resolved versions and is suitable for
checking lock freshness. For an intentional full dependency refresh, run
`./scripts/compile-requirements.sh --upgrade`. Review all input and generated
lock changes before committing them.

## Automated Security Scanning

CI scans complete reachable Git history for secrets on every pull request and
push to `main`, and repeats the scan weekly. Run the same merge-aware,
full-history Gitleaks scan locally with:

```bash
./scripts/scan-secrets.sh
```

The dependency audit covers the committed runtime, development,
lock-generation, and security-scanner locks. Install the pinned scanner in a
Python 3.12 environment and run:

```bash
python -m pip install --require-hashes -r requirements-security.txt
./scripts/scan-dependencies.sh
```

Container CI scans the exact image produced by the smoke test. To scan an
already-built local image for HIGH and CRITICAL vulnerabilities:

```bash
upstream=$(awk '$1 == "FROM" { print $2 }' Dockerfile)
docker pull "$upstream"
./scripts/scan-container.sh aruba-cert-renewer:local "$upstream"
```

GitHub CodeQL default setup remains the static source-code scan. Release images
already receive an SPDX JSON SBOM plus build-provenance and SBOM attestations
bound to the published digest. No Gitleaks or CVE-specific Trivy suppressions
are enabled by default. The [common image policy](docs/container-image-policy.md)
blocks introduced HIGH/CRITICAL findings even without a fix and fixable inherited
findings without an exact, reviewed, unexpired exception. Its initial registry is
empty. Existing Debian findings remain inherited across a verified package
upgrade only when their other identity and advisory fields match unambiguously.
The report retains both versions; downgrades, new CVEs, and ambiguous matches
still block. The current Perl update therefore retains the visible, unfixed
`CVE-2026-9538` without misclassifying that pre-existing finding as newly added.
All four dependency locks are audited without advisory suppressions; the former
Paramiko exception and its remediation are documented in `SECURITY.md`. GitHub
native secret scanning and push protection are complementary repository settings
that maintainers should verify or enable separately where supported.

## Optional Local Commit Guard

Git deliberately does not enable repository-provided hooks automatically. After
cloning, a maintainer can enable this repository's local guard for that clone:

```bash
./scripts/setup-git-hooks.sh
```

This sets `core.hooksPath=.githooks` in the clone's repository-local Git
configuration. The tracked pre-commit hook rejects direct commits on `main` and
`master`, catching branch-selection mistakes before a push reaches GitHub.
GitHub repository protection remains authoritative; this hook is only a local
convenience. Git's explicit `git commit --no-verify` bypass should be reserved
for deliberate exceptional use.

## Docker

The container is a finite, one-shot job. With no command override, it runs
`--config /config/config.toml --renew-due`, processes configured switches
sequentially, prints the aggregate result, and exits with the application's
normal exit code. It contains no scheduler, daemon, web service, health check,
or inbound port. External scheduling and the final network deployment are
separate concerns.

Build the local image with:

```bash
docker build -t aruba-cert-renewer:local .
```

Production deployments must explicitly select a reviewed release image. Prefer
the published OCI manifest digest because it fixes the exact container object
that will run. Store the selection in the deployment's persistent `.env` file
or equivalent managed configuration, replacing the placeholder with the digest
for the intended release:

```dotenv
ARUBA_CERT_RENEWER_IMAGE=ghcr.io/lloydsmart/aruba-cert-renewer@sha256:<release-digest>
```

The `.env` file is ignored by this repository. A release version can instead be
selected with `ghcr.io/lloydsmart/aruba-cert-renewer:vX.Y.Z`, but version tags
provide a readable audit identity rather than intrinsic immutability.

Container CI and container publishing are deliberately separate. During normal
development, a relevant pull request or push to `main` builds the container,
runs the container smoke tests and scanner, and transfers the normalized archive
to a fresh runner for a disposable loopback registry publication test. Nothing is
published to GHCR, and pushes to `main` never update registry tags.

Publishing a GitHub Release with a tag such as `v1.2.3` is the explicit
promotion action; creating a Git tag alone does not publish an image. Release
tags must have the form `vMAJOR.MINOR.PATCH`, optionally followed by a
prerelease suffix such as `-rc.1`; build metadata using `+` is not supported.
The release tag must be an annotated tag signed by Lloyd's approved GPG key.
Every release runs the full read-only lint, Python 3.12/3.14 tests, lock freshness,
dependency and secret scans, plus Hadolint and Compose checks on its exact event
commit. A separate job authenticates the signed tag before the builder starts.
The publisher requires that independently authorized identity and checks the
current GitHub tag object again without checking out or executing repository
source. A bounded manifest binds the exact current run and attempt, candidate
archive bytes, independently derived image descriptors and SPDX subject before
registry login. Archive-byte, image-config, image-manifest, archive-index and
Syft-native manifest digests remain distinct. The
[release procedure](docs/releasing.md) documents the public key, immutable-alias
recovery matrix, signing commands, rejection cases and historical-workflow
limits. A successful stable release publishes:

```text
ghcr.io/lloydsmart/aruba-cert-renewer:vX.Y.Z
ghcr.io/lloydsmart/aruba-cert-renewer:sha-<full-source-commit>
ghcr.io/lloydsmart/aruba-cert-renewer:latest
```

The workflow inspects both version and source aliases before mutation and will
not repoint an existing one. It establishes or reuses one exact OCI manifest
digest, uploads provenance and SBOM attestations for it, and updates an eligible
`latest` only after both uploads succeed. Release publication therefore
ties together these identities:

```text
GitHub release/tag
        ↓
source commit
        ↓
sha-<full-source-commit> registry tag
        ↓
tested published OCI image
        ↓
OCI sha256 manifest digest
```

The builder smoke-tests the immutable local image ID and exports that image
for `linux/amd64`. Docker API 1.49 or later is required for these release and
container CI checks. Trivy and pinned Syft read the same verified candidate
archive.
A display-only source-name setting keeps the public package name stable; no
source-version override is supplied or trusted. Both independent validators accept
only one unambiguous image. They validate the config and every ordered layer,
reconstruct Syft's native manifest identity, and require the SPDX version,
checksum and OCI purl to identify that value. An OCI-layout archive must have
exactly one index descriptor selecting one image manifest; a multi-platform or
nested index is rejected rather than host-selected. Classic single-image Docker
archives are also accepted, but have no archive manifest or index digest to
claim. The registry must return one image manifest, never an index, with the
candidate config digest; where the archive carried an OCI manifest, its digest
must also be the selected registry digest.

Each reference serves a different purpose:

- `ghcr.io/lloydsmart/aruba-cert-renewer@sha256:<digest>` addresses the exact
  published OCI manifest. It is content-addressed, provides the strongest
  deployment immutability, and is the preferred production reference.
- `ghcr.io/lloydsmart/aruba-cert-renewer:vX.Y.Z` identifies the human-readable
  GitHub release and its source tag. It improves operational auditability, but
  remains a registry tag and is not intrinsically content-addressed. The
  participating release workflow refuses to repoint it after creation.
- `ghcr.io/lloydsmart/aruba-cert-renewer:sha-<full-source-commit>` identifies
  the exact source commit used for publication and makes source tracing easier.
  It is also not content-addressed, but the participating workflow refuses to
  repoint it after creation.
- `ghcr.io/lloydsmart/aruba-cert-renewer:latest` is a convenience pointer to
  the most recently completed eligible stable publication in this serialized
  workflow. It intentionally moves and is useful for discovery or testing, but
  is not the recommended unattended production reference. The workflow does
  not compare semantic versions or claim that the highest version wins.

Of these reference types, only the OCI digest is intrinsically content-addressed
and immutable. Version and source-commit tags improve auditability, and the
workflow enforces no-repoint behavior for its own participating jobs, without
providing a registry-level immutable-tag property or controlling external GHCR
writers.

A GitHub prerelease such as `v1.2.3-rc.1` publishes its version and SHA tags but
does not move `latest`. The version and source-commit tags remain useful
human-readable and auditable references even when production pins the digest.
No single reference proves every link in the publication chain: the version
names the selected release, the SHA tag exposes its source correlation, and the
digest fixes the container object deployed.

The release workflow queues same-tag runs and serializes all participating
publisher jobs for this package. Each concurrency group can retain up to 100
pending items; additional items are cancelled when that queue is full. Those
controls are not an atomic registry conditional write and do not prevent a
separate external writer from racing the inspection and update sequence.
Partial immutable-alias success is preserved; a later full rerun validates and
fills only a missing alias. A full rerun is a rebuild, not reuse of an earlier
attempt's artifact. If a rebuilt candidate at the same source SHA has a
different config identity, its existing source alias conflicts and is not
repointed, even when the version name is changed.

The release workflow has not by itself demonstrated that a package is already
available. Its first successful publication may create a GHCR package whose
visibility must then be checked and, for the intended deployment, manually set
to public in GitHub. The workflow does not administer package visibility and
does not use a personal access token.

Unraid and other unattended deployments should select a reviewed release
explicitly, preferably by OCI digest, rather than follow `latest`. Package
visibility and the platform's pull/recreate policy remain separate operational
concerns.

Treat an image upgrade as a reviewed configuration change:

1. Review and select the new GitHub release and its source commit.
2. Identify the OCI manifest digest that corresponds to that published release.
3. Update `ARUBA_CERT_RENEWER_IMAGE` in the persistent deployment configuration.
4. Pull the selected image and recreate or rerun the one-shot container through
   the external scheduler or deployment platform.

For a manual Compose run after the configuration and secrets are ready, the
last step can be performed with:

```bash
docker compose pull
docker compose run --rm aruba-cert-renewer
```

Because this container exits after one renewal pass, these commands do not
provide production scheduling. Updating the image is explicit and is not an
automatic consequence of a mutable tag moving.

The image runs as UID/GID `10001:10001`. A hardened, network-isolated help
check requires no deployment files:

```bash
docker run --rm \
  --network none \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  aruba-cert-renewer:local \
  --help
```

[`compose.example.yaml`](compose.example.yaml) shows the intended generic
mounts and runtime restrictions. Validate its syntax with:

```bash
ARUBA_CERT_RENEWER_IMAGE='ghcr.io/lloydsmart/aruba-cert-renewer:vX.Y.Z' \
  docker compose -f compose.example.yaml config
```

The version above is a syntax-validation placeholder, not a real release or the
preferred production reference. Omitting `ARUBA_CERT_RENEWER_IMAGE`
intentionally fails validation so copying the example cannot silently select an
image.

Automatic renewal and local state-changing commands use a per-switch Linux
`flock` held for the complete operation. The container requires a writable host
bind mount at `/run/aruba-cert-renewer-lifecycle`; the image contains only a
read-only mountpoint and does not create a private lock store. On Linux or
Unraid, provision the host directory before running a container:

```bash
install -d -m 0770 -o 0 -g 10001 /run/aruba-cert-renewer-lifecycle
```

The application creates persistent, zero-byte lock files in that directory.
They are normal and must not be removed between runs. `/run` is usually
ephemeral, so recreate the directory at host boot before scheduled renewals.
Every one-shot invocation for a deployment must mount the same host directory.
Use one external scheduler per switch; the lock prevents accidental overlap on
one host. Multi-host operation and distributed locking are unsupported. Do not
place the directory on an untrusted or shared path to simulate distributed
locking. If the store is missing, unsafe, or another operation holds the same
switch lock, the command fails closed with exit code 2 for that switch. A busy
switch is not contacted, and its renewal does not contact OPNsense.
If a protected check or command body otherwise completes, a close failure raises
`LifecycleLockReleaseError`; the command reports a post-operation lock-release
failure alongside the operation outcome. If the body raises, its exception takes
precedence, so a simultaneous close failure is not separately reported. Inspect
the reported switch and local lock state before retrying where operation state
is uncertain. No automatic retry, rollback, lock-file deletion, or cleanup is
attempted.

On Linux hosts, including Unraid, the Compose example mounts
`/etc/localtime:/etc/localtime:ro`. This read-only timezone database file lets
timezone-aware operator timestamps use the host's configured local timezone.
On a UK host, this means BST during daylight-saving time and GMT during winter.
The mount alone is sufficient for the image's local-time conversion; no `TZ`
environment variable or additional `tzdata` installation is required.
Without the mount, a container may legitimately use UTC. UTC output is not an
application error.

In the Unraid container template, add this path mapping:

```text
Name:           Host timezone
Container Path: /etc/localtime
Host Path:      /etc/localtime
Access Mode:    Read Only
```

The source must be a readable timezone database file on the Docker host.
On non-Linux hosts or Docker Desktop, the path may be unavailable or refer to
the Docker VM's timezone rather than the desktop host's timezone. Omit the
mapping to accept the container's default timezone, or bind an appropriate
timezone database file read-only at `/etc/localtime`. Recreate the container
after changing the host's configured timezone so it picks up the current file.

Do not start the example until local configuration, public CA, and secret files
have been created. The expected paths inside the container are:

- `/config/config.toml`
- `/config/known_hosts`
- `/config/internal-ca.crt.pem`
- `/run/secrets/opnsense_api_key`
- `/run/secrets/opnsense_api_secret`
- `/run/secrets/aruba_example_switch_password`

The real `config.toml`, public CA, and credential files are read-only mounts;
they are not baked into the image. A portable container configuration resolves
the public CA relative to `config.toml` and references the Aruba credential by
its absolute mounted path:

```toml
[ssh]
known_hosts_file = "known_hosts"

[verification]
ca_file = "internal-ca.crt.pem"

[[switches]]
name = "EXAMPLE-SWITCH"
host = "switch.example.com"
username = "cert-renewer"
password_file = "/run/secrets/aruba_example_switch_password"
```

For key-only switches, replace `password_file` with
`private_key_file = "/run/secrets/aruba_example_switch_key"` and replace the
password mount with the commented read-only key mount in `compose.example.yaml`.
For an encrypted key, also configure and mount `private_key_passphrase_file`.

All bind-mounted source files needed at runtime must be readable by container
UID `10001`, including `config.toml`, the dedicated `known_hosts` file, the
public CA certificate, and credential or secret files. The preferred
root-managed credential-file ownership and mode are `root:10001` and `0440`:

```bash
chown root:10001 secrets/opnsense_api_key
chmod 0440 secrets/opnsense_api_key
```

Alternatively, use owner `10001:10001` and mode `0400`. Apply the same pattern
to the OPNsense credentials and each Aruba password, SSH private key and
passphrase file. Keep configuration, trust, and secret mounts read-only. The lifecycle directory is the only writable
bind mount in the Compose example.

The Compose file is an example, not the final network deployment. A production
network policy should allow only required outbound Aruba SSH (TCP/22), Aruba
HTTPS (TCP/443), OPNsense HTTPS API, and environmental DNS/NTP access. No
inbound connectivity is required.

## Configuration

Copy the example configuration:

```bash
cp config.example.toml config.toml
```

Example:

```toml
[settings]
warning_days = 30

[ssh]
known_hosts_file = "known_hosts"

[csr]
organization = "Example Organization"
organizational_unit = "Infrastructure"
locality = "Example City"
state = "Example State"
country = "GB"
key_type = "rsa"
key_size = 2048

[opnsense]
base_url = "https://tank.example.com:8443"
ca = "internal-ca"
lifetime_days = 397
digest = "sha256"

[verification]
ca_file = "/etc/aruba-cert-renewer/internal-ca.crt.pem"

[[switches]]
name = "EXAMPLE-SWITCH"
host = "switch.example.com"
additional_sans = ["192.0.2.10"]
username = "cert-renewer"
password_file = "/run/secrets/aruba_example_switch_password"
```

`opnsense.ca` is the CA's human-readable description, not its refid. The tool
resolves it through `ca_list` and requires exactly one match.

`ssh.known_hosts_file` is required for every operation. It names the
application's dedicated OpenSSH-format host-key trust file; the user's general
`~/.ssh/known_hosts` is never used as a fallback. Relative paths are resolved
from the directory containing the active `config.toml`, not from the current
working directory, and absolute paths are supported. For a native deployment,
place `known_hosts` alongside `config.toml` or configure an absolute path. The
Compose example mounts the host's `./known_hosts` read-only at
`/config/known_hosts`, so the relative value above resolves correctly from
`/config/config.toml`.

Each switch requires only `name` and `host`. The host may be a DNS hostname,
IPv4 address, or IPv6 address. It is the SSH and live HTTPS connection target,
the certificate Common Name, and the primary SAN; it is included automatically
and does not need to be repeated in `additional_sans`. Optional
`additional_sans` may mix DNS names, IPv4 addresses, and IPv6 addresses.
Duplicate identities are removed without performing DNS resolution. The former
`fqdn` field has been removed and is rejected with a migration error.

Each switch can specify a `username` and either `password_file` or
`private_key_file`. Relative credential paths resolve against the directory
containing `config.toml`. Absolute paths support read-only container mounts.
Store passwords, private keys and passphrases outside TOML.

`verification.ca_file` is a PEM bundle containing one or more public CA
certificates trusted to issue switch HTTPS certificates. It is required by
`--install-certificate`, `--renew`, and `--renew-due`. Before installation, the
issued certificate is cryptographically path-validated against this bundle for
the switch's configured host identity. The file is securely opened and read
once, with a 1 MiB limit. Both pre-install verification and Python's normal
SSL trust machinery for live HTTPS use that captured content, even if the path
changes during the operation.
Relative paths are resolved relative to `config.toml`, not the process working
directory. Do not put a CA private key or real infrastructure certificate in
the repository.

`config.toml` is excluded from Git and should contain the real inventory. It
must never contain OPNsense API credentials.
It is securely opened and captured with a 1 MiB ceiling before TOML parsing.
This is an application resource limit, not an inventory or protocol limit.

### Security-Sensitive Local Files

The application applies one fail-closed metadata policy to `config.toml`,
`ssh.known_hosts_file`, `verification.ca_file`, the Aruba password, SSH key
and passphrase files, and both OPNsense `*_FILE` credential sources. Each path
must name a regular file whose owner UID is either root or the process's
effective UID. Group-write and world-write permission bits are forbidden;
owner-write and harmless read bits are allowed. The configured final path
component must not be a symbolic link.

For native execution, make the account running `aruba-cert-renewer` the owner
and use mode `0600` for configuration and secrets:

```bash
chown "$(id -u):$(id -g)" config.toml secrets/aruba_switch_password
chmod 0600 config.toml secrets/aruba_switch_password
```

Modes such as `0400`, `0440`, or `0640` are also accepted when ownership and
actual read access satisfy the policy; public CA and `known_hosts` inputs can
use these read-only/group-readable modes. A mode alone is not sufficient: for
example, `0440` is rejected when an unrelated UID owns the file.

The container runs as `10001:10001`. Use either owner `10001:10001` with mode
`0400`, or preferably owner `root`, group `10001`, and mode `0440` where the
host deployment model makes that convenient. Files must never be group- or
world-writable. Read-only bind mounts remain required and complement rather
than replace these application-level ownership, permission, regular-file, and
symlink checks.

The SSH library accepts `known_hosts` only as a pathname. For each SSH
connection, the application securely opens the configured source, captures at
most 256 KiB, and passes an unchanged copy in a private temporary file to
Netmiko/Paramiko. The library never receives the source pathname after capture.
Strict host-key verification remains mandatory, without system host-key
fallback. The verification CA is passed to SSL from its captured content.

## SSH Host-Key Enrollment and Rotation

SSH host-key verification is mandatory because SSH credentials and switch
commands must not be exposed to an unauthenticated or impersonated endpoint.
Every connection checks the identity for exactly the configured `switch.host`
against the dedicated `ssh.known_hosts_file`. An unknown key fails closed, and
a changed key fails closed, before authentication or Aruba command execution.
The application never learns, accepts, replaces, or rotates a host key
automatically.

For ArubaOS-S enrollment, collect a candidate key from a trusted administrative
workstation. For a switch configured as `switch.example.com`, an example is:

```bash
ssh-keyscan -T 5 -t rsa switch.example.com > known_hosts.candidate
ssh-keygen -E md5 -lf known_hosts.candidate
```

`ssh-keyscan` does **not** authenticate the key. Successful retrieval is not
evidence that the candidate belongs to the switch. Independently inspect the
switch over an already trusted management path or local console and run:

```text
show crypto host-public-key fingerprint
```

Compare the MD5 fingerprint printed by `ssh-keygen` with the switch's **SSHv2**
host-key fingerprint, labelled `host_ssh2.pub` in the command output. Only after
they match should the candidate entry be copied into the deployment
`known_hosts` file under the exact hostname or IP literal configured as
`switch.host`. Do not substitute a DNS-resolved IP address for a configured
hostname.

A legitimate host-key rotation is deliberately an operator action:

1. Expect monitoring and renewal to fail when the switch presents the changed
   key.
2. Independently verify the new fingerprint through a trusted management path
   or console.
3. Replace only that switch's entry in the deployment `known_hosts` file.
4. Rerun the renewer.

There is no automatic rotation, `accept-new`, trust-on-first-use, or interactive
host-key acceptance mode.

## Credentials

Aruba SSH credentials are resolved independently for every switch. A configured
`switches.username` takes precedence over `ARUBA_SSH_USERNAME`, followed by an
interactive prompt. For password login, a configured `switches.password_file`
takes precedence over `ARUBA_SSH_PASSWORD`, followed by a non-echoing prompt. The
prompts apply only to the default human mode; JSON mode reports a per-switch
configuration failure when a required credential is unavailable. The environment
variables therefore remain convenient global fallbacks:

```text
ARUBA_SSH_USERNAME
ARUBA_SSH_PASSWORD
```

Setting `switches.private_key_file` selects key-only authentication for every
SSH session to that switch. Supply a single RSA private key (at least 2048 bits,
including RSA 3072) in OpenSSH or PEM format, at most 64 KiB. For an encrypted
key, `switches.private_key_passphrase_file` supplies the local decryption
passphrase as one non-empty UTF-8 line (at most 16 KiB, optional LF or CRLF).
An unreadable key, incorrect passphrase, or rejected key fails that switch.
Key mode ignores `ARUBA_SSH_PASSWORD` and skips password prompts, SSH agents
and automatic key discovery.

The switch must grant the configured SSH user and public key direct manager
access (the `#` prompt). Netmiko requires manager privilege to disable paging
even for certificate inspection. A key login at the operator `>` prompt fails
during setup without issuing `enable` or supplying an enable password.
The SSH client key authenticates the renewer. The switch continues to generate
and retain the separate private key for its HTTPS certificate.

OPNsense API keys and secrets can be supplied directly through environment
variables, which is convenient for interactive or manual use:

```text
OPNSENSE_API_KEY
OPNSENSE_API_SECRET
```

For unattended containers, reference mounted secret files instead:

```text
OPNSENSE_API_KEY_FILE
OPNSENSE_API_SECRET_FILE
```

Each credential is resolved independently. Its `*_FILE` variable takes
precedence over the corresponding direct variable, so the key and secret may
use different source types. A configured file is authoritative: an empty,
invalid, unreadable, or malformed file fails closed and does not fall back to
the direct variable. Each secret file must contain exactly one non-empty UTF-8
line; either no terminator, one final LF, or one final CRLF is accepted.
Both direct environment values and file-backed credentials have a 16 KiB
resource ceiling measured in UTF-8 bytes. This limit does not define an
OPNsense token format. Credential values are never included in errors.

For example, Docker or another container runtime can mount secrets beneath
`/run/secrets`:

```sh
export OPNSENSE_API_KEY_FILE=/run/secrets/opnsense_api_key
export OPNSENSE_API_SECRET_FILE=/run/secrets/opnsense_api_secret
```

The OPNsense API key and secret are sent using HTTP Basic authentication over
verified HTTPS. Credentials and secret-file contents must never be placed in
`config.toml`, logged, or committed. OPNsense credentials are not accepted in
TOML or as command-line arguments.

## OPNsense Least-Privilege ACL

Install the bundled
[`ACL.xml`](examples/opnsense/ArubaCertRenewer/ACL/ACL.xml) on OPNsense at:

```text
/usr/local/opnsense/mvc/app/models/LloydSmart/ArubaCertRenewer/ACL/ACL.xml
```

After adding or changing the file, rebuild the ACL cache on OPNsense:

```sh
rm -f /var/lib/php/tmp/opnsense_acl_cache.json
```

Then refresh **System -> Access -> Privileges** and assign only
**API: Aruba Certificate Renewer** to the dedicated API user.

Do not grant the automation **System: Certificate Manager** or **All pages**
unless the same user independently needs those privileges for unrelated work.
In particular, **System: Certificate Manager** grants `api/trust/cert/*`, which
includes APIs capable of returning or exporting private keys.

## Usage

Activate the virtual environment, then run the certificate monitor:

```bash
source .venv/bin/activate
python src/aruba_cert_renewer.py
```

Use `--switch NAME` for one switch, `--config FILE` for another configuration
file, and `--debug` for detailed Netmiko connection logging.

Use `--output json` for one structured schema-version-1 result on stdout.
The default remains human-readable. The result records per-switch outcomes,
milestones, recovery needs, and validated public certificate metadata when
available; exit codes remain `0`, `1`, and `2` as described below. JSON mode
requires `--csr-output FILE` with `--generate-csr` or `--retrieve-csr` so the
CSR does not share stdout with the result. Debug logging is suppressed in JSON
mode. JSON mode never prompts for switch credentials. See the
[run-result contract](docs/run-result.md) for fields, examples,
aggregation, redaction, and failure boundaries.

Monitoring and `--renew-due` output records the local, timezone-aware start and
completion times of the actual check. Retained one-shot container logs therefore
show when the reported certificate state was observed, even when viewed later.

### Renew a Certificate Now

Run the complete, explicitly requested renewal for one switch:

```bash
python src/aruba_cert_renewer.py \
  --switch EXAMPLE-SWITCH \
  --renew
```

`--renew` renews immediately. It does not consult `settings.warning_days` to
decide whether renewal is due. Before changing anything, it performs a read-only
preflight that requires exactly one installed Web certificate and no pending Web
CSR. It selects the first unused certificate name for the current UTC date in
the form `webcert-YYYYMMDD-NN`, checking all certificate usages for collisions
and never deleting or overwriting an existing name.

The command then composes the same independently validated generation, signing,
installation, Aruba post-install verification, and mandatory live HTTPS
verification stages described below. It does not persist the intermediate CSR
or certificate to disk. The staged commands remain available for diagnosis and
recovery.

### Renew Certificates at the Warning Threshold

Check every configured switch sequentially and renew only certificates whose
remaining lifetime is less than or equal to `settings.warning_days`:

```bash
python src/aruba_cert_renewer.py --renew-due
```

For `--renew-due`, configure `0 <= settings.warning_days < opnsense.lifetime_days`.
The command rejects an impossible threshold before
switch or OPNsense access. A newly issued certificate must have strictly more
remaining validity than the warning window when validated after signing and
again before installation. Forced `--renew` and staged recovery retain their
existing certificate checks without this automatic minimum.

Add `--switch EXAMPLE-SWITCH` to consider only one switch. Healthy switches do
not contact OPNsense or perform renewal. Per-switch credential, monitoring, or
renewal failures are reported and do not prevent later switches from being
processed; any such error makes the command exit with code 2.

If a pending Web CSR already exists, both renewal modes fail closed without
resuming, replacing, or clearing it. Use the staged commands to inspect and
recover the pending state. `--generate-csr`, `--sign-csr`, and
`--install-certificate` use the same per-switch lock for their individual
invocations. Separate staged commands do not share a continuous lock; each
revalidates switch state. The tool performs no automatic cleanup, retry, or
rollback.

### Generate a CSR

CSR generation is an explicit switch modification. It requires one named switch
and a new, unused certificate name:

```bash
python src/aruba_cert_renewer.py \
  --generate-csr \
  --switch EXAMPLE-SWITCH \
  --certificate-name webcert2027 \
  --csr-output switch.csr.pem
```

The command discovers the active certificate's TA profile, creates a private key
and pending CSR on the switch, retrieves the CSR, and validates its signature,
subject, key type, and key size. Omit `--csr-output` to print the validated CSR.
The CSR subject must contain exactly one each of CN, O, OU, L, ST, and C, with
no other subject fields. CN is the configured host and is limited to 90 ASCII
characters; O, OU, L, and ST are limited to 100 characters each, and C is two
uppercase ASCII letters. Existing subject character restrictions still apply.
Only RSA-2048 and RSA/SHA-256 or the documented Aruba RSA/SHA-1 proof-of-possession
signatures are accepted. Arbitrary CSR attributes and requested extensions are
rejected. A single non-critical SAN request is accepted when it contains only
configured DNS/IP identities, includes the primary host, has no duplicates, and
has at most 101 identities. Other requested extensions are rejected.

The switch retains the private key associated with a pending CSR. Do not reboot
the switch while a CSR that you intend to sign and install is pending.

AOS-S WC.16.11.0015 has been observed generating RSA/SHA-1 PKCS#10 CSR
self-signatures. SHA-1 is accepted only to verify this switch proof of possession.
It is rejected for an issued HTTPS certificate.

### Retrieve a Pending CSR

Use the read-only retrieval operation after a CSR already exists:

```bash
python src/aruba_cert_renewer.py \
  --retrieve-csr \
  --switch EXAMPLE-SWITCH \
  --certificate-name webcert2027 \
  --csr-output switch.csr.pem
```

The tool confirms that the named entry is a pending Web CSR and performs the same
validation used after generation. It never enters configuration mode or creates,
replaces, installs, deletes, or saves switch state.

### Sign an Existing Pending CSR

Set the OPNsense environment credentials, then run:

```bash
python src/aruba_cert_renewer.py \
  --switch EXAMPLE-SWITCH \
  --sign-csr \
  --certificate-name webcert2027 \
  --certificate-output switch-2027.crt.pem
```

This operation:

1. Confirms that the named Aruba certificate is an existing pending Web CSR.
2. Retrieves and validates it without generating or replacing anything.
   The original validated PEM remains the staged output; signing sends a
   canonical PEM serialization of the same DER CSR to OPNsense.
3. Resolves the configured OPNsense CA description.
4. Requests a server certificate with exactly the configured DNS and IP SANs.
5. Retrieves only the public certificate.
6. Validates the key, exact subject/CN and configured DNS/IP SAN identities,
   Basic Constraints (CA=false), the exact serverAuth plus
   `1.3.6.1.5.5.8.2.2` EKU profile, Key Usage, exact requested lifetime,
   requested SHA-256/384/512 digest and supported signature OID, issuance
   freshness, and RSA key size.
7. Exclusively creates `--certificate-output` only after validation succeeds.

The command refuses to overwrite an existing output file. It does not install,
activate, or save the certificate on the Aruba switch.

The issued leaf must start within the preceding five minutes and may not be
future-dated when retrieved after signing. A later staged installation repeats
the static policy and current-validity checks against the pending CSR and
configured CA, without imposing the issuance-freshness window again.

### Install an Issued Certificate

Install an already-issued public certificate onto its existing pending CSR:

```bash
python src/aruba_cert_renewer.py \
  --switch EXAMPLE-SWITCH \
  --install-certificate \
  --certificate-name webcert2027 \
  --certificate-input switch-2027.crt.pem
```

The install stage reads one bounded ASCII PEM certificate from a regular file;
non-regular inputs are rejected without waiting for FIFO data. It retrieves and
validates the named pending CSR again, and validates the certificate against
that CSR and the configured switch identity. It then cryptographically verifies
the certificate's trust path against the complete `verification.ca_file` CA
bundle before entering configuration mode. It requires the expected Aruba
certificate-paste and replacement prompts; the replacement confirmation is
never sent for an unexpected prompt.

Installing a Web certificate replaces the switch's current Web certificate.
The tool confirms that the named entry changed from `CSR` to an installed Web
certificate without changing its TA profile. It does not issue `write memory`,
save, reboot, delete, clear, or CSR-generation commands during installation.

Live HTTPS verification is mandatory. The tool opens a new connection to the
configured `host` on TCP/443 and uses that same DNS name or IP address as
`server_hostname`; `additional_sans` never change the endpoint. Python's normal
CA and identity verification must succeed, and the live peer certificate's DER
bytes must exactly match the supplied certificate. The approximately 30-second
post-install window includes bounded DNS resolution, connection, TLS handshake,
certificate comparison, and retry delays. Transient connection failures, timeouts, and an
authenticated previous certificate may be retried during that window. Certificate
or hostname verification failures and other TLS handshake failures stop immediately.

The pre-install check authenticates the certificate that is about to be sent to
the switch. The post-install check remains a separate mandatory control because
it authenticates the certificate the switch is actually serving and confirms
that it exactly matches the installed certificate.

If an error occurs after installation is attempted, the certificate may already
be active. In particular, a failed live HTTPS check returns exit code `2` and
requires manual investigation. The tool does not automatically restore, delete,
regenerate, reboot, or otherwise roll back certificate state.

Failure to exit switch configuration mode after certificate confirmation also
reports that installation may already have changed the switch. If installation
fails first and leaving configuration mode fails as well, the original
installation error remains the reported cause. Neither failure retries the import.

### Staged Renewal Workflow

For debugging, recovery, or separately managed artifacts, the staged workflow
remains available:

1. Generate a pending CSR with `--generate-csr`.
2. Retrieve it with `--retrieve-csr`, or retrieve and sign it with `--sign-csr`.
3. Install the issued file with `--install-certificate`.
4. Let the install operation verify the live HTTPS service before treating the
   renewal as successful.

## Exit Codes

| Code | Meaning                                                              |
| ---: | -------------------------------------------------------------------- |
|  `0` | The operation succeeded; `--renew-due` switches are healthy/renewed  |
|  `1` | Read-only monitoring found an expired or renewal-due certificate     |
|  `2` | The requested operation failed or a switch could not be checked      |

## Safety

Monitoring and pending-CSR retrieval are read-only. CSR generation creates
pending switch state. Signing creates a public certificate object in OPNsense
but never retrieves a private key; the corresponding Aruba private key remains
on the switch. Installation explicitly replaces the current Web certificate but
does not save, clear, delete, reboot, or regenerate certificate state. Success is
reported only after mandatory verified HTTPS presents the exact installed
certificate.

## License

This project is licensed under the GNU General Public License v3.0. See
[LICENSE](LICENSE).

## Pull Request CI

Every pull request now receives the stable `Required CI gate`, combining the
Python matrix and lock freshness, lint, security scans, and applicable container
validation. Only explicitly recognized documentation-only edits may skip
containers. Failed, cancelled, missing, or unexpectedly skipped work blocks the
gate. Requiring that check in Aruba's repository protection is a separate,
pending settings change. See the [common CI gate policy](docs/ci-gate-policy.md).
