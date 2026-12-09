<p align="center">
  <img src="docs/assets/hero.svg" alt="Quantum-safe chat: two devices exchange messages directly inside layers of hybrid post-quantum encryption, with no server in between" width="100%">
</p>

<h3 align="center">The most secure post‑quantum messaging infrastructure. Built on Hedera.</h3>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-7fdbff?style=flat-square"></a>
  <img alt="ML-KEM-1024, FIPS 203" src="https://img.shields.io/badge/ML--KEM--1024-FIPS%20203%20%C2%B7%20category%205-7fdbff?style=flat-square">
  <img alt="ML-DSA-87 and SLH-DSA" src="https://img.shields.io/badge/signatures-Ed25519%20%2B%20ML--DSA--87%20%2B%20SLH--DSA-a78bfa?style=flat-square">
  <img alt="Signal PQXDH and Triple Ratchet" src="https://img.shields.io/badge/libsignal-PQXDH%20%C2%B7%20Triple%20Ratchet-6ee7b7?style=flat-square">
  <img alt="Handles on the Hedera Consensus Service" src="https://img.shields.io/badge/Hedera-Consensus%20Service-fbbf24?style=flat-square">
</p>

<p align="center">
  <a href="https://coldai-org.github.io/quantum-safe-chat/"><b>Website</b></a> ·
  <a href="#four-layers-around-every-message">The layers</a> ·
  <a href="#why-we-call-it-the-most-secure">Why it is secure</a> ·
  <a href="#no-servers">No servers</a> ·
  <a href="#built-on-hedera">Built on Hedera</a> ·
  <a href="#run-it">Run it</a> ·
  <a href="https://github.com/ColdAI-org/quantum-safe-hbar">quantum‑safe‑hbar</a>
</p>

---

**Harvest now, decrypt later.** Anyone who records encrypted traffic today can keep it until a large quantum computer can break the elliptic curves that protect almost every message sent on the internet. What you write today has to stay private for decades.

**Quantum‑safe chat** is the messaging infrastructure inside [Cold Quantum](https://coldai.org): devices that find each other without servers and talk directly, with **hybrid post‑quantum cryptography at every layer**. Every key exchange pairs **ML‑KEM‑1024** (FIPS 203, NIST category 5) with X25519, every identity signs with **three unrelated families at once**, and every message travels through **Signal's PQXDH and Triple Ratchet**, sealed in an envelope that hides even who sent it.

## Four layers around every message

<p align="center"><img src="docs/assets/layers.svg" alt="A message inside four layers: a Signal session, a sealed ML-KEM-1024 envelope, a hello signed with three signature families, and QUIC with TLS 1.3 restricted to post-quantum key exchange" width="100%"></p>

| Layer | What it does | Algorithms |
|---|---|---|
| **1 · Connection** | Devices connect directly over QUIC. TLS 1.3 offers and accepts **only** hybrid post‑quantum key exchange; a classical‑only peer cannot connect. | X25519 + ML‑KEM‑1024, plus HQC‑256 as a switchable third layer |
| **2 · Proof** | Certificates are throwaway. Each side signs the TLS exporter with its device key, which binds the connection to its identity. No certificate authority is trusted. | Ed25519 + ML‑DSA‑87 + SLH‑DSA‑SHA2‑256f, all three required |
| **3 · Envelope** | Every message is sealed to the recipient device, with the sender's identity inside, and padded to a size bucket. | X25519 + ML‑KEM‑1024 (+ HQC‑256), XChaCha20‑Poly1305 |
| **4 · Session** | Signal's protocol, through libsignal: PQXDH for the first contact, then the Triple Ratchet (Double Ratchet + SPQR, an ML‑KEM ratchet). Prekey bundles and the first message are **signed post‑quantum** on top. | ML‑KEM‑1024 prekeys, X25519, AES‑256, HMAC‑SHA256 |

## Why we call it the most secure

Every claim below is checkable in this repository.

* **Post‑quantum at every layer, not just one.** The connection, the envelope and the session each use ML‑KEM‑1024 with X25519. Recording the traffic today and breaking one layer later is not enough.
* **NIST's highest security level throughout.** ML‑KEM‑1024, ML‑DSA‑87, SLH‑DSA‑256 and HQC‑256 are all category 5. Libsignal's SPQR ratchet uses ML‑KEM‑768 inside, and always runs inside the category‑5 envelope and connection.
* **Three signature families on every key.** Identities and devices sign with **elliptic curves (Ed25519), lattices (ML‑DSA‑87) and hash functions (SLH‑DSA)** together, and a signature counts only if all three verify. A forger has to break all three kinds of mathematics.
* **Two independent ML‑DSA implementations.** A signature is accepted only if Cryspen's libcrux (large parts formally verified) **and** RustCrypto's `ml-dsa` both accept it, so a bug in one cannot let a forgery through.
* **Post‑quantum authenticated from the first message.** PQXDH alone authenticates with elliptic curves; here the first message also carries a hybrid signature over it, so even the handshake's authentication survives a quantum computer.
* **The sender is hidden.** Sealed envelopes put the sender's identity inside the encryption, so nothing on the network or in the DHT can tell who is writing to whom.
* **No servers, no phone numbers, no accounts.** Nothing to subpoena, breach or shut down. Identities are a 256‑bit seed and a 24‑word recovery phrase.
* **Forward secrecy and healing.** The Triple Ratchet gives every message fresh keys: old messages stay safe if a key leaks, and new ones recover after a compromise.

<p align="center"><img src="docs/assets/signatures.svg" alt="Ed25519, ML-DSA-87 and SLH-DSA feed an AND gate: breaking the elliptic curve alone leaves the forgery rejected" width="100%"></p>

## No servers

<p align="center"><img src="docs/assets/message-flow.svg" alt="Find through a sealed DHT record, connect with post-quantum TLS, prove with three signatures, seal in an ML-KEM-1024 envelope, deliver and acknowledge" width="100%"></p>

* **Finding devices.** Each device publishes a small sealed record in the public BitTorrent DHT under a key that rotates every hour, derived from a secret only its contacts hold. The DHT learns nothing about who you are.
* **Getting through routers.** When a dial fails, the caller leaves a sealed *knock* at the contact's door; the contact dials back while the caller keeps dialling, and both routers open (UDP hole punching).
* **On the same network,** rotating beacons find contacts in about a second. **Offline,** the Bluetooth mesh protocol carries the same sealed envelopes hop by hop, with unlinkable recipient tags.
* **Delivery.** Messages wait encrypted in the sender's outbox until the receiving device confirms each one.

## Built on Hedera

Unique **@handles** live on the **Hedera Consensus Service**, a public ledger nobody can rewrite:

* A claim for a handle is signed by the account's **three root keys** (Ed25519 + ML‑DSA‑87 + SLH‑DSA‑SHA2‑256s) and published on an HCS topic with no admin key and no submit key.
* Hedera's consensus **orders every claim**, so the first valid claim for a handle wins, with no registrar to trust.
* **Every device downloads the claims from a public mirror node and checks all three signatures itself.** Nobody, ColdAI included, can forge or reassign a handle.

The `cq-hedera` crate holds the registry and the mirror‑node client. The post‑quantum HBAR wallet that sits next to the messenger is [**quantum‑safe‑hbar**](https://github.com/ColdAI-org/quantum-safe-hbar).

## Run it

You need:

* Rust 1.93 or newer.
* `protoc`, the Protocol Buffers compiler, which libsignal needs to build: `sudo apt install protobuf-compiler` on Debian or Ubuntu, `brew install protobuf` on macOS.
* Git 2.30 or newer, because this repository names its history with SHA‑256 rather than Git's default SHA‑1.

```sh
git clone https://github.com/ColdAI-org/quantum-safe-chat
cd quantum-safe-chat
cargo run --release -p hello-quantum
```

Two devices create identities, connect over post‑quantum QUIC, prove themselves with three signature families, and talk through PQXDH and the Triple Ratchet in sealed envelopes. Every step prints what protects it:

```
1. Identities: three signature families, all required
   Root keys sign with Ed25519 (64 B) + ML-DSA-87 (4,627 B) + SLH-DSA-SHA2-256s (29,792 B).
   Each device key is certified by its root and signs with Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256f (49,856 B).
3. Connect: QUIC and TLS 1.3 with post-quantum key exchange only
   No certificate authority: each side signs the TLS exporter with its device keys (the post-quantum hello).
4. First message: PQXDH, a post-quantum signed handshake, a sealed envelope
   Bob reads: "hello Bob, no servers involved"
6. What an attacker gets
   Replaying the first message: refused (its ratchet keys are single-use).
   Flipping one bit of a message: refused (authenticated encryption).
```

Then the whole test suite, including a classical‑only TLS client being refused, impostors refused, the HQC layer negotiated, and devices finding each other on a private DHT:

```sh
cargo test --release
```

## Crates

| Crate | What it is |
|---|---|
| [`cq-core`](crates/cq-core) | Identity (the 256‑bit seed, 24 words), hybrid signatures and KEM, sealed envelopes, padding, the passphrase‑encrypted `.coldkey` backup |
| [`cq-session`](crates/cq-session) | libsignal's PQXDH and Triple Ratchet, with post‑quantum signed prekeys and handshakes |
| [`cq-p2p`](crates/cq-p2p) | QUIC with post‑quantum TLS 1.3, the signed hello, Mainline DHT records and knocks, LAN beacons |
| [`cq-mesh`](crates/cq-mesh) | The Bluetooth mesh protocol: framing, fragments, hop limit, rotating tags |
| [`cq-hedera`](crates/cq-hedera) | @handles on the Hedera Consensus Service, through public mirror nodes |
| [`cq-tokens`](crates/cq-tokens), [`cq-api`](crates/cq-api), [`cq-server`](crates/cq-server) | An optional self‑hosted relay with anonymous (blind‑signature) tokens; the apps do not need it |
| [`hello-quantum`](examples/hello-quantum) | The demo above |

The full threat model, every algorithm, and what a direct design cannot hide are in [docs/PROTOCOL.md](docs/PROTOCOL.md).

## What it does not hide

Being honest about this is part of the design: contacts you connect to see your IP address (use a VPN if that matters), DHT nodes see that your device publishes sealed records, and contacts can tell when your device is online. DHT records must be Ed25519‑signed (BEP 44), so a quantum attacker could forge one to misdirect a connection attempt, but not read anything: the post‑quantum hello refuses any device that is not the contact.

## Security

The building blocks are well known (libsignal, libcrux, RustCrypto, dalek, rustls with aws‑lc‑rs); how Cold Quantum composes them has not had an external audit yet. Please report weaknesses privately through a [security advisory](https://github.com/ColdAI-org/quantum-safe-chat/security/advisories/new), see [SECURITY.md](SECURITY.md).

## License

[AGPL‑3.0](LICENSE), as libsignal requires. Copyright © 2026 ColdAI LLC.
