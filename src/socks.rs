//! SOCKS5 client (outbound, for upstream lanes) + small helpers shared by
//! the inbound SOCKS5 server in `proxy.rs`. Stdlib only.

use std::io::{self, Read, Write};
use std::net::TcpStream;

pub fn io_err(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

/// Encode a target address in SOCKS5 wire format (domain preferred, so DNS
/// happens at the upstream — this is also the anti DNS-leak behaviour).
pub fn encode_addr(host: &str, port: u16) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let bytes = host.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err(io_err("invalid host length for socks5"));
        }
        out.push(0x03);
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// Perform a SOCKS5 CONNECT handshake over an already-connected stream to the
/// upstream server. Supports no-auth and username/password.
pub fn socks5_connect(
    stream: &mut TcpStream,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
) -> io::Result<()> {
    let has_pass = !username.is_empty() || !password.is_empty();
    let greeting: &[u8] = if has_pass {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream.write_all(greeting)?;

    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp)?;
    if resp[0] != 0x05 {
        return Err(io_err("bad socks greeting reply"));
    }
    match resp[1] {
        0x00 => {}
        0x02 => {
            if !has_pass {
                return Err(io_err("upstream requires auth but none configured"));
            }
            if username.len() > 255 || password.len() > 255 {
                return Err(io_err("socks5 username/password exceeds 255 bytes"));
            }
            let mut req = vec![0x01, username.len() as u8];
            req.extend_from_slice(username.as_bytes());
            req.push(password.len() as u8);
            req.extend_from_slice(password.as_bytes());
            stream.write_all(&req)?;
            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp)?;
            if auth_resp[1] != 0x00 {
                return Err(io_err("socks5 username/password rejected"));
            }
        }
        _ => return Err(io_err("no acceptable socks5 auth method")),
    }

    let mut req = vec![0x05, 0x01, 0x00];
    req.extend_from_slice(&encode_addr(host, port)?);
    stream.write_all(&req)?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head)?;
    if head[0] != 0x05 {
        return Err(io_err("bad socks5 reply version"));
    }
    if head[1] != 0x00 {
        return Err(io_err(&format!("socks5 connect failed, code {}", head[1])));
    }
    // Skip bound address.
    let mut tail = Vec::new();
    match head[3] {
        0x01 => tail.resize(4 + 2, 0),
        0x04 => tail.resize(16 + 2, 0),
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            tail.resize(len[0] as usize + 2, 0);
        }
        other => return Err(io_err(&format!("unknown socks5 atyp {other}"))),
    }
    stream.read_exact(&mut tail)?;
    Ok(())
}

pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_domain_addr() {
        let v = encode_addr("example.com", 443).unwrap();
        assert_eq!(v[0], 0x03);
        assert_eq!(v[1], 11);
        assert_eq!(&v[v.len() - 2..], &[0x01, 0xBB]);
    }

    #[test]
    fn encodes_ipv4_addr() {
        let v = encode_addr("127.0.0.1", 40000).unwrap();
        assert_eq!(v[0], 0x01);
        assert_eq!(&v[1..5], &[127, 0, 0, 1]);
    }

    #[test]
    fn base64_roundtrip_shape() {
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64_encode(b"a"), "YQ==");
    }

    #[test]
    fn rejects_credentials_over_255_bytes() {
        use std::io::Write;
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut greet = [0u8; 4];
            let _ = s.read_exact(&mut greet);
            let _ = s.write_all(&[0x05, 0x02]);
        });
        let mut client = TcpStream::connect(addr).unwrap();
        let long_user = "a".repeat(256);
        let res = socks5_connect(&mut client, "example.com", 443, &long_user, "pw");
        assert!(res.is_err());
        server.join().unwrap();
    }
}
