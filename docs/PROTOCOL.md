# The protocol

How quantum-safe chat protects a message from the moment it is typed until the other device confirms it, and what it cannot hide. This is the infrastructure inside [Cold Quantum](https://coldai.org), the post-quantum messenger by ColdAI.

## What it protects

| Threat | Protection |
|---|---|
| Someone records your traffic today and decrypts it with a quantum computer later | Every key exchange is hybrid post-quantum at NIST's highest level: ML-KEM-1024 (FIPS 203) together with X25519, at both the connection layer and the message layer, plus HQC-256 (code-based) as a switchable third layer. Breaking one is not enough. |
| A server operator reads, logs or hands over your messages | There is no server. Devices connect directly. |
| A man in the middle on the network | Connections are authenticated by your identity keys (Ed25519 + ML-DSA-87 + SLH-DSA signatures over the TLS session), not by certificate authorities. Compare safety codes to rule out a swapped contact link. |
| Someone steals a message key | The Triple Ratchet gives forward secrecy and post-compromise security: old messages stay safe, and new ones heal after a compromise. |
| Someone copies the app's files from your device | The vault is encrypted with a 256-bit key that lives in the platform keystore (Keychain, Android Keystore, DPAPI, libsecret). |
| Someone steals your backup key file | It is encrypted with your passphrase through Argon2id (128 MiB, 3 passes) and XChaCha20-Poly1305. The generated passphrase has 12 words (132 bits), enough to keep more than 64 bits of work even against a quantum search. |
| A sign-up that identifies you | There is none: no phone number, no email, nothing on any server. |


## Cryptography

| Layer | Algorithms |
|---|---|
| Identity (root) | Ed25519 **and** ML-DSA-87 **and** SLH-DSA-SHA2-256s. All three must verify, so an attacker has to break three schemes built on unrelated mathematics. |
| Device keys | Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256f signatures (all three must verify; about 54 KB together), and X25519 + ML-KEM-1024 sealing (+ HQC-256 when switched on). |
| Connections | QUIC with TLS 1.3. The only key exchanges offered or accepted are X25519 + ML-KEM-1024 and, with the HQC switch on, X25519 + ML-KEM-1024 + HQC-256 (TLS groups from the private-use range: both ends run Cold Quantum). Certificates are throwaway; each side then signs the TLS exporter with its device key (`cq/v1/peer-hello`), which binds the connection to your identity. |
| Messages | libsignal: PQXDH session setup with ML-KEM-1024 prekeys, and the Triple Ratchet (Double Ratchet plus SPQR, a sparse ML-KEM-768 ratchet). Every message also travels in a sealed envelope, X25519 + ML-KEM-1024 (+ HQC-256), that hides the sender. |
| Files | A fresh 256-bit key per file, XChaCha20-Poly1305, hash checked before decrypting. The key travels only inside an encrypted message. |
| Storage | One SQLite vault; every record encrypted with XChaCha20-Poly1305; lookups by keyed hash under a separate key, so even record names are hidden. |
| Recovery | 24 words = 256 bits of entropy (BIP-39 list). Every key is derived from it with domain-separated KDFs. |
| @handles | Claims signed by all three root signatures and recorded in order on the Hedera Consensus Service. The first valid claim wins, and every device checks the signatures itself. |
| Bluetooth mesh | Each packet sealed to the recipient with X25519 + ML-KEM-1024 (+ HQC-256); rotating, unlinkable recipient tags; TTL 7. |

**Security levels.** Every post-quantum scheme is at NIST category 5, the highest: ML-KEM-1024, ML-DSA-87, SLH-DSA-256s/f and HQC-256; LMS uses full 256-bit SHA-256 hashes. The one exception is SPQR inside libsignal's ratchet (ML-KEM-768, category 3), which always runs inside a category-5 envelope and, on the network, a category-5 connection.

**Two families everywhere.** Signatures combine lattices (ML-DSA) with hash-based schemes (SLH-DSA on devices and identities, LMS in the [quantum-safe HBAR wallet](https://github.com/ColdAI-org/quantum-safe-hbar)). Key exchange combines lattices (ML-KEM) with elliptic curves (X25519), and with codes (HQC) once switched on.

**HQC-256** is NIST's backup to ML-KEM (FIPS 207, still a draft; NIST expects the final standard in 2027). It is built in but off by default: a switch in the app, or `coldd --hqc`. It adds about 22 KB to each new connection and 14 KB to each message.

**Two implementations for ML-DSA.** Keys and signatures come from Cryspen's libcrux, large parts of which are formally verified (hax and F*). A signature is accepted only if libcrux *and* RustCrypto's `ml-dsa` both verify it,. libcrux versions before 0.0.9 accepted some invalid ML-DSA signatures (RUSTSEC-2026-0077, RUSTSEC-2026-0125); Cold Quantum pins 0.0.12, and a bug like that would now have to exist in both implementations to matter.

Symmetric primitives use 256-bit keys, which keep 128-bit security against Grover's algorithm.


## Finding each other without servers

* **Contact links.** People exchange contact links (`coldquantum://add/…`) or QR codes. A link carries the contact's identity keys and a *locator* secret that only lets its holder find their device.
* **The DHT.** Each device publishes a small sealed record in the public BitTorrent DHT (BEP 44) under a key derived from that secret, which rotates every hour. Only people with the link can find or read it, and nobody can link one hour's record to the next. Each record is published under two independent keys.
* **Knocks.** When a dial fails because both devices sit behind routers, the caller leaves a sealed *knock* at the contact's door (another rotating DHT item, sealed with X25519 and a key from the link). The contact dials back while the caller keeps dialling, and the packets going out on both sides open both routers.
* **The local network.** On the same Wi-Fi, rotating beacons find contacts in about a second.
* **Bluetooth mesh.** `cq-mesh` carries the same sealed envelopes over multi-hop Bluetooth with rotating, unlinkable recipient tags and a hop limit of seven.
* **@handles on Hedera.** A unique @handle is a claim published on a Hedera Consensus Service topic and signed by all three root keys (Ed25519, ML-DSA-87, SLH-DSA-SHA2-256s). Hedera orders the claims, the first valid claim for a handle wins, and every device checks every signature itself, so nobody, ColdAI included, can forge or reassign a handle.

## What it does not hide

Being honest about this is part of the design.

* **Your IP address, from contacts you talk to.** A direct connection means the other device sees your IP address, like on a phone call. Use a VPN if that matters.
* **Your IP address, from anyone who knows your @handle.** A @handle makes your device findable: anyone who knows it can look up your device and connect while you are online. Without a handle, only people with your contact link can find you, so share links like a phone number.
* **Knocks.** When a direct dial fails, a device leaves a knock asking the contact to dial back. A knock holds only the knocker's addresses, account ID and device number, lasts five minutes, and must fit a 1000-byte DHT item, too small for ML-KEM. It is sealed with X25519 *and* a key derived from the secret in the contact's link, so reading one takes both a quantum computer and that link. Message contents are never in a knock.
* **DHT records are signed with Ed25519.** The BitTorrent DHT requires Ed25519 for mutable records (BEP 44). Records hold only sealed addresses, so a quantum attacker who forged one could misdirect connection attempts, not read anything (the post-quantum hello refuses any device that is not your contact). Each record is published under two independent keys, and contacts also learn your addresses from the signed hello of every connection, so they rarely need the DHT.
* **That you use the DHT.** To be findable, your device publishes small sealed records in the public BitTorrent DHT. Their keys rotate every hour and their contents can only be read with your contact secret, but DHT nodes see the IP address that publishes them, and a network observer could recognise the traffic pattern.
* **When you are online, to your contacts.** They can tell whether your device answers.
* **A compromised device.** Malware with control of an unlocked phone or computer can read what you can read. Use a device passcode and keep the system up to date.


## Audit scope

Nothing here has had an external audit yet. This is what we hand auditors:

### Core cryptography (`crates/cq-core`)

* `sig.rs`: device signatures Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256f, root signatures Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s; all must verify. ML-DSA-87 is checked by libcrux *and* RustCrypto `ml-dsa`, and both must accept.
* `kem.rs`: X25519 + ML-KEM-1024 (+ HQC-256 behind a switch), the combiner (shared secrets in, ciphertexts and public key bound into the info string), and the downgrade check that a ciphertext without the HQC part never opens under the HQC mode.
* `envelope.rs`, `keyfile.rs` (Argon2id + XChaCha20-Poly1305, 12-word passphrases), `identity.rs`, `prekeys.rs`.

### Networking and sessions

* `crates/cq-p2p`: the custom TLS 1.3 key exchange groups in `kx.rs` (private-use code points 0xFE10 and 0xFE11; secrets concatenated as in the IETF hybrids); the hello that binds each connection to the device keys through the TLS exporter; DHT records (BEP 44 needs Ed25519; two independent record keys); knocks (X25519 plus a PSK from the contact link); notes between a person's own devices, which share the store subscription (sealed under a key from the recovery key, per-device entries merged by check time); LAN beacons.
* `crates/cq-session`: the libsignal integration (PQXDH with ML-KEM-1024 prekeys, Triple Ratchet) and the post-quantum signed handshake.
* `crates/cq-mesh`: Bluetooth framing and rotating recipient tags.

