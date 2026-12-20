# pqc-inventory

A command-line scanner that finds where a system uses RSA, elliptic curves and Diffie-Hellman, and ranks what to replace first before quantum computers can break them. Written in Go, shipped as one static binary.

Most inventories stop at "RSA found". This one ranks each finding by **how long the thing it protects has to stay safe**, so a public API holding seven-year records comes out far ahead of an internal metrics feed using the same algorithm.

## Status

The first phase is complete: everything below works. It has been tested on fixtures, local servers, the Go source tree and one real Spring project, but not yet at scale.

![The HTML report: counts by level, what to do, and a searchable list of findings](examples/report.png)

That report, its CSV and its CBOM are in [`examples/`](examples/).

## Install

Build it from source with Go 1.26 or later:

```bash
make build                    # writes bin/pqc-inventory
./bin/pqc-inventory version
./bin/pqc-inventory scan --help
```

## Quick start

Try it on the test fixtures, or on any folder:

```bash
./bin/pqc-inventory scan --files testdata/certs
./bin/pqc-inventory scan --code testdata/repo
./bin/pqc-inventory scan --tls your-server.example:443 --ssh your-server.example
```

The full interface:

```bash
pqc-inventory scan \
  --code ./services \
  --files /etc/ssl --files /etc/nginx \
  --tls @endpoints.txt \
  --ssh @hosts.txt \
  --context context.yaml \
  --fail-on high
```

| Flag | Meaning | Default |
|---|---|---|
| `--code` | Source path to scan for crypto calls and libraries | |
| `--files` | Path to scan for certificates, keys and keystores | |
| `--tls`, `--ssh` | `host[:port]`, or `@file` with one per line | |
| `--context` | YAML file with owners, shelf life and exposure | |
| `--rules` | Directory of code rules added to the built-in ones, replacing any with the same ID | |
| `--out` | Directory for reports | `pqc-report` |
| `--format` | Reports to write: `cbom`, `html`, `csv` | all |
| `--fail-on` | Exit 1 at or above `critical`, `high`, `medium` or `low` | off |
| `--concurrency` | Most network probes in flight at once | 16 |
| `--rate` | Most new network probes per second | 20 |
| `--timeout` | Time limit for each network probe | 5s |

Repeat `--code`, `--files`, `--tls` or `--ssh` to give several targets.

**Exit codes:** `0` done, `1` a finding reached `--fail-on`, `2` the scan failed or was incomplete. CI can tell "found something" from "didn't work".

## How it works

```mermaid
flowchart LR
  T[Targets] --> C[Collectors<br/>code, deps, files, TLS, SSH]
  C --> K[Classify<br/>what is it, what breaks it]
  K --> S[Score<br/>how urgent is it here]
  X[context.yaml] --> S
  S --> O[Reports and exit code]
```

### Findings

A finding is one cryptographic fact at one location. A TLS endpoint gives several: its key exchange, its certificate and each cipher, each with its own status and score. IDs are derived from what was found and where, so they stay the same between runs.

Collectors run concurrently. If one target fails, the other results are kept and the scan is reported as incomplete.

### File collector

Files are recognised by content, not by name:

- **PEM and DER:** certificates, certificate requests, public and private keys, DH parameters. PEM is also found indented in YAML and escaped in JSON.
- **SSH:** private keys, `.pub`, `authorized_keys` and `known_hosts`.
- **Keystores:** PKCS#12 is opened only if it has no password. Java keystores are noted, not opened.

The same key has the same fingerprint wherever it's found, including inside an SSH key or a keystore. A private key counts as exposed if it's inside a Git working tree, or if its permissions and every folder above it let everyone read it.

Public root certificates are counted per algorithm instead of listed, and never go above `low` unless broken today. They're recognised by the usual Linux folders, or by a file holding 20 or more CA certificates. A company root added to one of those is counted with the rest.

Not scanned: files over 10 MB (2 MB for code), and `.git`, `.hg`, `.svn`, `node_modules`, `vendor` Python environment folders, and Maven, Cargo and Gradle build output, unless named as the target. Links to folders aren't followed.

### Code collector

Code is searched with regular expressions, so it runs fast, needs no compiler and works on code that doesn't build. The price is precision: it can't follow variables or tell dead code from live code. Matches in comments are skipped, though not inside multi-line strings or block comments without a leading `*`.

| | Covered |
|---|---|
| Languages | Go, Java, Kotlin, Python, JavaScript, TypeScript, C#, C, C++, PHP, Ruby, SQL |
| Config and scripts | nginx, Apache, `sshd_config`, shell, Dockerfile, YAML |
| Dependencies | `go.mod`, `pom.xml`, `build.gradle`, `package.json`, `requirements.txt`, `pyproject.toml` |

Besides cryptography calls it flags code that assumes a 40-character hash, which breaks when Git repositories move to SHA-256. Dependencies are listed as `info`, or `low` when the exact version is known to be too old for ML-KEM.

Rules, languages and the library list are YAML in [`rules/`](rules/). `--rules` adds your own, here for a new language:

```yaml
languages:
  rust: { extensions: [.rs], comments: ["//"] }

rules:
  - id: rust-rsa
    languages: [rust]
    pattern: 'RsaPrivateKey::new\([^,\n]+,\s*(\d{3,5})'
    algorithm: RSA
    parameter_group: 1        # capture group holding the key size or curve
    what: key generation

  - { id: go-hash, disabled: true }   # switch a built-in rule off
```

| Rule key | Meaning |
|---|---|
| `algorithm`, `algorithm_group` or `protocol` | What was found: a fixed name, a capture group, or a protocol version |
| `usage` | `key-exchange`, `encryption`, `signature` or `integrity`, when the algorithm doesn't settle it |
| `parameter_group`, `digest_group` | Capture groups with the key size or curve, and the hash |
| `key_size_from`, `curve_from` | Separate patterns searched in the next few lines |

### TLS collector

For each endpoint it reports:

- **The key exchange a modern client gets**, and whether the server supports a post-quantum group
- **Protocol versions** from SSL 3.0 to TLS 1.3
- **Weak choices still accepted:** RC4, DES, 3DES, RSA key exchange, and Diffie-Hellman with its size
- **The certificate chain**, with expired certificates marked

To test a group, it sends a TLS 1.3 ClientHello that offers only that group and no key share. A server that supports it has to answer with a HelloRetryRequest naming it, so each question takes one round trip and no cryptography. A "no" for X25519MLKEM768 is confirmed with a real handshake.

Expect about 20 short connections per endpoint, which will show up in the server's logs. Certificates are recorded, not verified. Give single hosts only: address ranges and wildcards are refused. STARTTLS isn't supported. **Only scan servers you run or have permission to test.**

### SSH collector

An SSH server lists everything it supports in its first message, before anyone logs in. The scanner sends its banner (`SSH-2.0-pqc-inventory_<version>`, so it can be recognised in logs), reads that message and disconnects: one connection per server.

It reports the key exchange and cipher a current OpenSSH client would get, every type of host key, and old methods still accepted, such as `diffie-hellman-group1-sha1`, `ssh-rsa` signatures, 3DES and RC4. RSA host key sizes aren't known, because the key itself is only sent later.

### Reports

Every scan prints a table and writes three files to `pqc-report/`, or wherever `--out` says:

| File | For |
|---|---|
| `report.html` | People. Counts by level, what to do, totals per owner, and every finding with its reason and fix, with search and filters |
| `findings.csv` | Spreadsheets. One row per finding |
| `cbom.json` | Other tools. A CycloneDX 1.6 CBOM |

**The HTML report opens in your browser** when you run a scan from a terminal on a desktop. Use `--open=false` to stop that. It never opens in CI, over SSH, or when the output goes to a file. The page is one file that makes no network requests, so it can be emailed or archived.

In the CBOM, each algorithm, certificate, key, protocol version and library is one component, with every place it was seen as an occurrence. The same key found on a server and on disk is joined by its public key fingerprint. Risk, score, quantum status and owner are `pqc-inventory:` properties. It's tested against the official CycloneDX schema.

The reports list your weak spots, so they're readable only by you. If the scan was incomplete, they're still written and say so.

### Classification

Names are matched without case or punctuation, and OIDs are read straight from DER. `RS256`, `SHA256withRSA` and `1.2.840.113549.1.1.11` are the same entry, and ML-DSA, SLH-DSA and ML-KEM are recognised even where `crypto/x509` can't parse the key. Unrecognised names are kept and reported as `unknown`.

| Status | Meaning | Examples |
|---|---|---|
| `vulnerable` | Broken by Shor's algorithm | RSA, ECDSA, ECDH, Ed25519, X25519, DH, DSA |
| `weakened` | Reduced strength, fixed by a larger size | AES-128, SHA-224, SHA-1 outside signatures |
| `resistant` | Classical, and stays strong | AES-256, ChaCha20, SHA-256, SHA-3, HMAC-SHA-256 |
| `pq-safe` | Post-quantum or hybrid | ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768 |
| `unknown` | Can't be judged from what was seen | AES with no key size |

Some things are already exploitable without a quantum computer, and are `critical` whatever their score:

- MD5, and SHA-1 in signatures
- DES, 3DES and RC4
- RSA, DSA or DH keys under 2048 bits
- SSL, TLS 1.0, TLS 1.1 and SSH 1
- Unencrypted private keys in a repository or readable by everyone, except under `testdata/`

### Scoring

The score is Mosca's inequality turned into a number:

```text
urgency = min(1, (years it must stay safe + years to migrate) / years to a quantum computer)
score   = 100 × weight × urgency × exposure

weight   = 1.0 vulnerable | 0.3 weakened
exposure = 1.0 internet   | 0.7 partner  | 0.4 internal
```

Encryption and key exchange are judged by how long the data must stay **secret**, because traffic recorded today can be decrypted later. Signatures are judged by how long they're **trusted**. A key that could do either uses the longer. Certificates are trusted until they expire, unless the context file says otherwise.

| Score | Level |
|---|---|
| 60 and up | `high` |
| 30 to 59 | `medium` |
| Under 30 | `low` |

`weakened` findings never go above `low`, `resistant` and `pq-safe` ones are `info`, and findings in test code drop one level.

Two systems using the same kind of key exchange:

| System | Secret for | Migration | Exposure | Score |
|---|---|---|---|---|
| Payments API | 7 years | 3 years | internet | **100, high** |
| Internal metrics | 1 year | 3 years | internal | **16, low** |

## Context file

The context file supplies what a scanner can't see. The first matching system wins.

```yaml
systems:
  - match: { host: "payments-api.*" }
    owner: team-payments
    data_shelf_life_years: 7
    exposure: internet

  - match: { path: "pki/root-ca/**" }
    owner: team-security
    trust_lifetime_years: 20
    exposure: internal
    minimum_level: high

defaults:
  migration_years: 3
  years_to_crqc: 10      # a planning assumption, not a prediction
```

| Key | Where | Meaning | Built-in value |
|---|---|---|---|
| `match.host` | system | Host glob for TLS and SSH; `*` matches anything, and the port is optional | |
| `match.path` | system | Path glob for code and files; `*` stays in one folder, `**` crosses them | |
| `owner` | system | Who fixes it | |
| `minimum_level` | system | Lowest level for `vulnerable` findings: `low`, `medium` or `high` | |
| `data_shelf_life_years` | both | How long data must stay secret | 5 |
| `trust_lifetime_years` | both | How long signatures are relied on | 5 |
| `exposure` | both | `internet`, `partner` or `internal` | `partner` |
| `migration_years` | defaults | How long a fix takes | 3 |
| `years_to_crqc` | defaults | Years until a quantum computer can break RSA | 10 |

Built-in values are marked as assumed. Misspelt keys stop the scan, and a system that matches nothing gives a warning. Paths match as they appear in findings, so run the scan from the folder the patterns are written for.

## Safety rules

The output is a map of a system's weak points, so every collector has to follow these:

- **No private key material in output, logs or errors.** Keys are identified by the SHA-256 fingerprint of their public key.
- **Only listed targets are probed**, with rate and concurrency limits that can't be turned off.
- **Read-only.** Probes never authenticate.
- **No other network calls.** No telemetry and no update checks.

## Development

```bash
make test            # go test -race ./...
make lint            # go vet and golangci-lint v2
make -j3 check       # lint, tests, and cross-builds for Linux, macOS and Windows
make examples        # rewrite the sample report
make -j3 release     # archives for every platform and checksums, in dist/
```

```text
cmd/pqc-inventory/    CLI
internal/model/       findings, algorithms, risk levels
internal/classify/    algorithm table, OID parsing, flags, advice
internal/ruleset/     loads rules, languages and libraries
internal/score/       context file, matching, scoring
internal/material/    describes keys and certificates
internal/report/      terminal table, HTML and CSV
internal/cbom/        CycloneDX CBOM
internal/scanner/     collector interface, runner, one package per collector
rules/                built-in rules (YAML)
examples/             sample report and context file
testdata/repo/        sample project with one example per rule
testdata/certs/       throwaway keys and certificates, made by go generate
```

A collector implements one interface:

```go
type Scanner interface {
    Name() string
    Scan(ctx context.Context, target model.Target) ([]model.Finding, error)
}
```

To release, commit, tag the commit (`git tag v0.1.0`) and run `make -j3 release`. It refuses to build from uncommitted changes. The archives have SHA-256 checksums but aren't signed, so macOS and Windows may warn about a downloaded copy.

The build must work with `CGO_ENABLED=0`, so cgo dependencies aren't accepted.

### Design decisions

Code comments refer to these by number.

| ADR | Decision |
|---|---|
| 0001 | One static Go binary, no cgo |
| 0002 | Output is a CycloneDX 1.6 CBOM, not a custom format |
| 0003 | Record public-key fingerprints, never key material |
| 0004 | Rank by how long something must stay safe, not by algorithm alone |
| 0005 | Test TLS groups one at a time with a HelloRetryRequest; read SSH's KEXINIT and disconnect |
| 0006 | One finding per cryptographic fact |
| 0007 | Cap `weakened` at `low`, allow a minimum level per system, group public trust stores |
| 0008 | Undescribed systems score `medium`, and assumed values are listed |
| 0009 | Probe old TLS versions and ciphers with our own ClientHello instead of zcrypto |
| 0010 | Build releases with the Makefile, not goreleaser |
