use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpStream, UdpSocket};
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(3);
fn name(r: &[u8], start: usize) -> (String, usize) {
    let mut off = start;
    let mut next = None;
    let mut s = String::new();
    for _ in 0..128 {
        let n = usize::from(r[off]);
        off += 1;
        match n {
            0 => return (s, next.unwrap_or(off)),
            1..=63 => {
                s.push_str(std::str::from_utf8(&r[off..off + n]).unwrap());
                s.push('.');
                off += n;
            }
            192..=255 => {
                next.get_or_insert(off + 1);
                off = (n & 63) * 256 + usize::from(r[off]);
            }
            _ => panic!(),
        }
    }
    panic!()
}
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let host = &args[0];
    let addr = std::env::var("DNS_SERVER").unwrap_or_else(|_| "127.0.0.1:31953".to_string());
    let refused = args.get(3).is_some_and(|s| s == "deny");
    let ty: u16 = match args[1].as_str() {
        "A" => 1,
        "AAAA" => 28,
        _ => panic!(),
    };
    let tcp = args[2] == "+tcp";
    let mut q = vec![42, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for lab in host.split('.') {
        q.push(lab.len() as u8);
        q.extend(lab.as_bytes());
    }
    q.push(0);
    q.extend(ty.to_be_bytes());
    q.extend([0, 1]);
    let mut buf = [0; 1536];
    let len = if tcp {
        let mut s = TcpStream::connect_timeout(&addr.parse().unwrap(), WAIT).unwrap();
        s.set_read_timeout(Some(WAIT)).unwrap();
        s.write_all(&(q.len() as u16).to_be_bytes()).unwrap();
        s.write_all(&q).unwrap();
        let mut n = [0; 2];
        s.read_exact(&mut n).unwrap();
        let n = u16::from_be_bytes(n) as usize;
        s.read_exact(&mut buf[..n]).unwrap();
        n
    } else {
        let s = UdpSocket::bind("0.0.0.0:0").unwrap();
        s.connect(addr).unwrap();
        s.set_read_timeout(Some(WAIT)).unwrap();
        s.send(&q).unwrap();
        if refused {
            s.set_read_timeout(Some(Duration::from_millis(220)))
                .unwrap();
            assert!(matches!(
                s.recv(&mut buf).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ));
            return;
        }
        s.recv(&mut buf).unwrap()
    };
    let r = &buf[..len];
    assert_eq!(&r[..2], &q[..2]);
    assert_eq!(
        (r[2] & 0x82, r[3] & 15),
        (0x80, if refused { 5 } else { 0 })
    );
    assert_eq!(&r[4..6], &[0, 1]);
    assert_eq!(&r[12..q.len()], &q[12..]);
    if refused {
        assert_eq!(&r[6..8], &[0, 0]);
        return;
    }
    let mut at = q.len();
    let read = |pos: usize| u16::from_be_bytes([r[pos], r[pos + 1]]);
    let mut owner = format!("{host}.");
    for _ in 0..read(6) {
        let (label, p) = name(r, at);
        assert_eq!(owner, label);
        assert_eq!(read(p + 2), 1);
        let len = read(p + 8) as usize;
        let data = &r[p + 10..p + 10 + len];
        match read(p) {
            1 if ty == 1 => println!("{}", Ipv4Addr::from(<[u8; 4]>::try_from(data).unwrap())),
            28 if ty == 28 => println!("{}", Ipv6Addr::from(<[u8; 16]>::try_from(data).unwrap())),
            5 => {
                let (target, end) = name(r, p + 10);
                assert_eq!(end, p + 10 + len);
                println!("{target}");
                owner = target;
            }
            _ => panic!(),
        }
        at = p + 10 + len;
    }
}
