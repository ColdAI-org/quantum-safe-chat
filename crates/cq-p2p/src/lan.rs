//! Finding contacts on the same Wi-Fi with no server: devices broadcast a
//! short beacon carrying a rotating tag that only their contacts recognise,
//! plus the port to connect to.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

pub const LAN_PORT: u16 = 47_474;
pub const TAG_PERIOD: u64 = 600;
const VERSION: u8 = 1;
const LEN: usize = 1 + 16 + 2;

pub fn tag(secret: &[u8; 32], epoch: u64) -> [u8; 16] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("any key length");
    mac.update(b"cq/v1/lan-tag");
    mac.update(&epoch.to_be_bytes());
    mac.finalize().into_bytes()[..16].try_into().expect("16 bytes")
}

pub fn beacon(secret: &[u8; 32], now: u64, port: u16) -> Vec<u8> {
    let mut b = Vec::with_capacity(LEN);
    b.push(VERSION);
    b.extend_from_slice(&tag(secret, now / TAG_PERIOD));
    b.extend_from_slice(&port.to_be_bytes());
    b
}

pub fn parse(b: &[u8]) -> Option<([u8; 16], u16)> {
    if b.len() != LEN || b[0] != VERSION {
        return None;
    }
    Some((b[1..17].try_into().ok()?, u16::from_be_bytes([b[17], b[18]])))
}

/// Whether `t` came from the device holding `secret` (allowing clock skew).
pub fn matches(secret: &[u8; 32], t: &[u8; 16], now: u64) -> bool {
    let e = now / TAG_PERIOD;
    [e.saturating_sub(1), e, e + 1].iter().any(|&x| tag(secret, x).iter().zip(t).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0)
}

/// UDP socket for beacons.
pub struct Lan {
    socket: tokio::net::UdpSocket,
}

impl Lan {
    /// Listen for beacons on `port`. Several Cold Quantum programs on one
    /// computer (say the desktop app and a bot) can share the port; each one
    /// gets every broadcast.
    pub async fn bind(port: u16) -> std::io::Result<Self> {
        use socket2::{Domain, Protocol, Socket, Type};
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        s.set_reuse_address(true)?;
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
        s.set_reuse_port(true)?;
        s.set_broadcast(true)?;
        s.set_nonblocking(true)?;
        s.bind(&SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port).into())?;
        Ok(Self { socket: tokio::net::UdpSocket::from_std(s.into())? })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Send a beacon to everyone on the local network (or to `to`).
    pub async fn announce(&self, beacon: &[u8], to: Option<SocketAddr>) -> std::io::Result<()> {
        let dest = to.unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), LAN_PORT));
        self.socket.send_to(beacon, dest).await.map(|_| ())
    }

    /// Next beacon received: (tag, address to connect to).
    pub async fn recv(&self) -> std::io::Result<([u8; 16], SocketAddr)> {
        let mut buf = [0u8; 64];
        loop {
            let (n, from) = self.socket.recv_from(&mut buf).await?;
            if let Some((t, port)) = parse(&buf[..n]) {
                return Ok((t, SocketAddr::new(from.ip(), port)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn contacts_recognise_beacons_others_do_not() {
        let secret = [3u8; 32];
        let now = cq_core::now_unix();
        let listener = Lan::bind(0).await.unwrap();
        let sender = Lan::bind(0).await.unwrap();
        let to = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), listener.local_addr().unwrap().port());
        sender.announce(&beacon(&secret, now, 50_123), Some(to)).await.unwrap();
        let (t, addr) = listener.recv().await.unwrap();
        assert!(matches(&secret, &t, now));
        assert!(!matches(&[4u8; 32], &t, now));
        assert!(!matches(&secret, &t, now + 5 * TAG_PERIOD));
        assert_eq!(addr.port(), 50_123);
    }

    #[tokio::test]
    async fn two_programs_on_one_computer_share_the_beacon_port() {
        let first = Lan::bind(0).await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = Lan::bind(port).await.unwrap();
        assert_eq!(second.local_addr().unwrap().port(), port);
    }
}
