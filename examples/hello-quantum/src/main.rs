//! Two devices, one post-quantum conversation, and nothing in between.
//!
//!     cargo run --release -p hello-quantum
//!
//! Alice and Bob each create an identity, connect directly over QUIC with
//! post-quantum TLS, prove who they are with three signature families, and
//! talk through Signal's PQXDH and Triple Ratchet inside sealed ML-KEM-1024
//! envelopes. Every step prints what it did and what protects it.

use anyhow::{Context, Result, bail};
use cq_core::identity::MasterSeed;
use cq_core::kem::{MLKEM1024_CT_LEN, MLKEM1024_EK_LEN};
use cq_core::sig::{DeviceSigningKey, ED25519_SIG_LEN, MLDSA87_SIG_LEN, SLH256F_SIG_LEN, SLH256S_SIG_LEN};
use cq_p2p::{Event, Identity, Node, Peer};
use cq_session::{DeviceBundle, LocalDevice, MemoryBackend, Messenger};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// One side of the conversation: its session state and what it publishes.
struct Device {
    messenger: Messenger<MemoryBackend>,
    bundle: DeviceBundle,
    mailbox: String,
}

fn step(n: u32, title: &str) {
    println!("\n\x1b[1;36m{n}. {title}\x1b[0m");
}

fn say(s: impl AsRef<str>) {
    println!("   {}", s.as_ref());
}

fn kb(n: usize) -> String {
    if n >= 10_000 { format!("{:.1} KB", n as f64 / 1000.0) } else { format!("{} bytes", num(n)) }
}

/// 49856 -> "49,856".
fn num(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A new identity (a 256-bit seed, shown as 24 words) with one device.
fn create(name: &str) -> Result<(Device, Identity)> {
    let seed = MasterSeed::generate();
    let words = seed.recovery_phrase().split_whitespace().count();
    let root = seed.root_key();
    let local = LocalDevice::create(&root, 1)?;
    let identity = Identity {
        root: local.root.clone(),
        certificate: local.certificate.clone(),
        signing: DeviceSigningKey::from_seed(*local.signing.seed()),
    };
    let certificate = local.certificate.to_bytes();
    let account = hex::encode(&local.account_id[..6]);
    let mut messenger = Messenger::new(local, MemoryBackend::default());
    let (prekeys, one_time) = messenger.generate_prekeys(1, 1, 100, 1)?;
    let bundle = DeviceBundle { device_id: 1, certificate, prekeys, one_time: one_time.into_iter().next() };
    say(format!("{name}: account {account}…  restorable from {words} words"));
    Ok((Device { messenger, bundle, mailbox: hex::encode(cq_core::rand::array::<16>()) }, identity))
}

/// Answer the node's events the way an app would, and pass envelopes on.
fn listen(mut events: mpsc::Receiver<Event>, who: &'static str) -> mpsc::UnboundedReceiver<(Peer, Vec<u8>)> {
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(e) = events.recv().await {
            match e {
                Event::Connected { peer, .. } => {
                    say(format!(
                        "{who} accepted a device that signed the TLS session with its certified keys (account {}…)",
                        hex::encode(&peer.key().0[..6])
                    ));
                }
                Event::Envelope { from, data, accept } => {
                    let _ = accept.send(true);
                    let _ = tx.send((from, data));
                }
                Event::Blob { accept, .. } => {
                    let _ = accept.send(false);
                }
                Event::BundleRequest { reply, .. } => {
                    let _ = reply.send(None);
                }
            }
        }
    });
    rx
}

async fn next(rx: &mut mpsc::UnboundedReceiver<(Peer, Vec<u8>)>) -> Result<Vec<u8>> {
    let (_, data) = tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .context("nothing arrived within 20 seconds")?
        .context("the node stopped")?;
    Ok(data)
}

#[tokio::main]
async fn main() -> Result<()> {
    let started = Instant::now();
    println!("\x1b[1mhello-quantum\x1b[0m: a post-quantum conversation between two devices, with no server.");

    step(1, "Identities: three signature families, all required");
    let (mut alice, alice_id) = create("Alice")?;
    let (mut bob, bob_id) = create("Bob")?;
    say(format!(
        "Root keys sign with Ed25519 ({} B) + ML-DSA-87 ({} B) + SLH-DSA-SHA2-256s ({} B).",
        num(ED25519_SIG_LEN),
        num(MLDSA87_SIG_LEN),
        num(SLH256S_SIG_LEN)
    ));
    say(format!(
        "Each device key is certified by its root and signs with Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256f ({} B).",
        num(SLH256F_SIG_LEN)
    ));
    say("A forgery needs elliptic curves, lattices and hash functions all broken.");

    step(2, "Prekeys: PQXDH with ML-KEM-1024, signed post-quantum");
    say(format!(
        "Bob's bundle carries an ML-KEM-1024 prekey ({}-byte key) next to X25519, signed by his device's three keys.",
        num(MLKEM1024_EK_LEN)
    ));
    say("Alice checks the bundle's signatures and the device certificate before she uses it.");

    step(3, "Connect: QUIC and TLS 1.3 with post-quantum key exchange only");
    let (alice_node, alice_events) = Node::bind(alice_id, "127.0.0.1:0".parse()?)?;
    let (bob_node, bob_events) = Node::bind(bob_id, "127.0.0.1:0".parse()?)?;
    let mut alice_inbox = listen(alice_events, "Alice");
    let mut bob_inbox = listen(bob_events, "Bob");
    let bob_addr = bob_node.local_addr()?;
    say(format!("Bob listens on {bob_addr}. The only key exchanges offered or accepted: X25519 + ML-KEM-1024 (+ HQC-256)."));
    say("No certificate authority: each side signs the TLS exporter with its device keys (the post-quantum hello).");

    step(4, "First message: PQXDH, a post-quantum signed handshake, a sealed envelope");
    let bob_root = bob.messenger.device.root.clone();
    let alice_root = alice.messenger.device.root.clone();
    let first = alice.messenger.encrypt(&bob_root, Some(&bob.bundle), 1, &bob.mailbox, b"hello Bob, no servers involved")?;
    say(format!(
        "{} on the wire: the Signal PQXDH message and Alice's three signatures over it, sealed to Bob's device with X25519 + ML-KEM-1024 ({}-byte ciphertext) so not even the sender shows.",
        kb(first.len()),
        num(MLKEM1024_CT_LEN)
    ));
    alice_node.deliver(bob_node.key(), &[bob_addr], &first).await?;
    let got = bob.messenger.decrypt(&bob.mailbox, &next(&mut bob_inbox).await?)?;
    if got.new_session_from.is_none() || got.sender_account != alice.messenger.device.account_id {
        bail!("Bob could not prove who wrote");
    }
    say(format!("Bob reads: \x1b[1m\"{}\"\x1b[0m", String::from_utf8_lossy(&got.plaintext)));
    say("He checked Alice's three signatures on the handshake before trusting the session.");

    step(5, "Replies: the Triple Ratchet (Double Ratchet + SPQR, an ML-KEM ratchet)");
    let reply = bob.messenger.encrypt(&alice_root, None, 1, &alice.mailbox, b"hi Alice, straight from my device")?;
    // Over the connection Alice opened: Bob does not need her address.
    bob_node.deliver(alice_node.key(), &[], &reply).await?;
    let got = alice.messenger.decrypt(&alice.mailbox, &next(&mut alice_inbox).await?)?;
    say(format!("Alice reads: \x1b[1m\"{}\"\x1b[0m ({} on the wire)", String::from_utf8_lossy(&got.plaintext), kb(reply.len())));
    for i in 1..=3 {
        let text = format!("message {i}: new keys every time");
        let e = alice.messenger.encrypt(&bob_root, None, 1, &bob.mailbox, text.as_bytes())?;
        alice_node.deliver(bob_node.key(), &[bob_addr], &e).await?;
        let got = bob.messenger.decrypt(&bob.mailbox, &next(&mut bob_inbox).await?)?;
        say(format!("Bob reads: \"{}\"", String::from_utf8_lossy(&got.plaintext)));
    }
    say("Every message uses fresh keys: old messages stay safe if a key leaks, and the session heals afterwards.");

    step(6, "What an attacker gets");
    if bob.messenger.decrypt(&bob.mailbox, &first).is_ok() {
        bail!("a replayed message was accepted");
    }
    say("Replaying the first message: refused (its ratchet keys are single-use).");
    let mut tampered = reply.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 1;
    if alice.messenger.decrypt(&alice.mailbox, &tampered).is_ok() {
        bail!("a tampered message was accepted");
    }
    say("Flipping one bit of a message: refused (authenticated encryption).");
    if alice.messenger.decrypt("another-mailbox", &reply).is_ok() {
        bail!("an envelope opened for the wrong mailbox");
    }
    say("Opening an envelope addressed elsewhere: refused (sealed to one device and mailbox).");

    alice_node.shutdown().await;
    bob_node.shutdown().await;
    println!(
        "\n\x1b[1;32mDone in {:.1} s.\x1b[0m Nothing left either device unencrypted, and no server was involved.",
        started.elapsed().as_secs_f64()
    );
    Ok(())
}
