//! Standalone UDP driver for history-load.sh. No external resolver or dependencies.
#![forbid(unsafe_code)]

use std::io::Write;
use std::net::UdpSocket;
use std::time::{Duration, Instant};
use std::{env, fs, thread};

const CLIENTS: usize = 8;
const WARMUP: usize = 128;

fn run(start: usize, samples: &mut [u64]) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect("127.0.0.1:1053").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    // A question for <unique eight hex digits>.load.test.
    let mut query = *b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x0800000000\x04load\x04test\0\0\x01\0\x01";
    let mut buf = [0; 512];
    for (offset, sample) in samples.iter_mut().enumerate() {
        let index = start + offset;
        query[..2].copy_from_slice(&(index as u16).to_be_bytes());
        write!(&mut query[13..21], "{index:08x}").unwrap();
        let sent = Instant::now();
        socket.send(&query).unwrap();
        let len = socket.recv(&mut buf).unwrap();
        *sample = sent.elapsed().as_nanos() as u64;
        let reply = &buf[..len];
        assert_eq!(reply[..2], query[..2]);
        assert_eq!(reply[2..12], [0x81, 0x83, 0, 1, 0, 0, 0, 1, 0, 0]);
        assert_eq!(reply[12..query.len()], query[12..]);
        let soa = &reply[query.len()..];
        assert_eq!(soa[..10], [192, 12, 0, 6, 0, 1, 0, 0, 0, 10]);
        assert_eq!(
            usize::from(u16::from_be_bytes([soa[10], soa[11]])),
            soa.len() - 12
        );
    }
}

fn main() {
    let mut args = env::args().skip(1);
    let pid: u32 = args.next().unwrap().parse().unwrap();
    let count: usize = args.next().unwrap().parse().unwrap();
    assert!((1024..=1_000_000).contains(&count) && count.is_multiple_of(4 * CLIENTS));
    let mut samples = vec![0; count];
    run(0, &mut [0; WARMUP]);
    let mut elapsed = Duration::ZERO;
    for (quarter, batch) in samples.chunks_mut(count / 4).enumerate() {
        let base = WARMUP + quarter * batch.len();
        let start = Instant::now();
        thread::scope(|scope| {
            for (client, times) in batch.chunks_mut(count / (4 * CLIENTS)).enumerate() {
                scope.spawn(move || run(base + client * times.len(), times));
            }
        });
        elapsed += start.elapsed();
        let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let rss = status
            .lines()
            .find(|line| line.starts_with("VmRSS:"))
            .unwrap();
        println!("queries={} {rss}", base + batch.len() - WARMUP);
    }
    samples.sort_unstable();
    let us = |p: usize| samples[(count * p).div_ceil(100) - 1] as f64 / 1000.0;
    println!(
        "clients={CLIENTS} warmup={WARMUP} qps={:.0} p50_us={:.1} p95_us={:.1} p99_us={:.1}",
        count as f64 / elapsed.as_secs_f64(),
        us(50),
        us(95),
        us(99)
    );
}
