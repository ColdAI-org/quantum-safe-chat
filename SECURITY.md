# Security

## Reporting a weakness

Please report it privately through a [GitHub security advisory](https://github.com/ColdAI-org/quantum-safe-chat/security/advisories/new), not a public issue. We answer within a few days and credit reporters who want it.

## Status

The cryptography comes from well-known libraries (Signal's libsignal, Cryspen's libcrux, RustCrypto, dalek, rustls with aws-lc-rs); the way Cold Quantum composes them is its own and has not had an external audit yet. The scope is in [docs/PROTOCOL.md](docs/PROTOCOL.md#audit-scope).

## What it protects, and what it does not hide

[docs/PROTOCOL.md](docs/PROTOCOL.md) has the full threat model: every layer, every algorithm, and, just as plainly, what a direct device-to-device design cannot hide (IP addresses from the contacts you talk to, that you use the DHT, when you are online).
