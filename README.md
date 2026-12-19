# pqc-inventory

A cryptographic inventory and post-quantum readiness scanner, written in Go. **Early build: the CLI skeleton works, the scanners don't yet.**

It finds RSA, ECC and Diffie-Hellman in code, files and TLS and SSH endpoints, ranks each finding by how long the data it protects must stay secret, and writes a CycloneDX 1.6 CBOM, an HTML report and a CI exit code.

- Design: [docs/design.md](docs/design.md)
- Decisions: [docs/adr/](docs/adr/)
- Open questions: [docs/rfc.md](docs/rfc.md)
- Build plan: [PLAN.md](PLAN.md)
- Background research: [docs/research/](docs/research/)
- Write-up: https://hirefrank.vercel.app/solutions/pqc-inventory
