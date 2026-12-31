#![forbid(unsafe_code)]

use std::env;
use std::fs::File;
use std::hint::black_box;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use adwardo_filter::{
    Answer, Decision, Engine, Error, ListId, ListKind, Query, RecordType, Update,
};

const PRIMARY: ListId = 1;
const ALLOW: ListId = 2;
const CUSTOM: ListId = 3;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn input(key: &str) -> Result<File> {
    Ok(File::open(
        env::var_os(key).ok_or_else(|| format!("missing {key}"))?,
    )?)
}

fn load(engine: &Engine, index: ListId, kind: ListKind, key: &str) -> Result<Update> {
    Ok(engine.replace(index, kind, input(key)?)?)
}

fn print_stats(engine: &Engine) -> Result<(u64, u64, u64)> {
    let (mut accepted, mut skipped, mut bytes) = (0, 0, 0);
    for list in engine.stats()? {
        eprintln!("{list:?}");
        accepted += list.counts.accepted;
        skipped += list.counts.skipped + list.counts.invalid;
        bytes += u64::from(list.bytes);
    }
    Ok((accepted, skipped, bytes))
}

fn canonical(decision: Decision) -> String {
    match decision {
        Decision::None => "none".into(),
        Decision::Allow(_) => "allow".into(),
        Decision::Block(_) => "block".into(),
        Decision::Rewrite { answer, .. } => match answer {
            Answer::Rcode(code) => format!("rcode:{code}"),
            Answer::Cname(target) => format!("cname:{}", target.trim_end_matches('.')),
            Answer::Records(records) => format!("records:{records:?}"),
            Answer::Addresses(ips) => {
                let mut values: Vec<_> = ips.iter().map(ToString::to_string).collect();
                values.sort_unstable();
                values.dedup();
                format!("ips:{}", values.join(","))
            }
        },
    }
}

fn tags(line: &str) -> Vec<&str> {
    line.split('\t')
        .nth(4)
        .unwrap_or("")
        .split(',')
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse<'a>(line: &'a str, tags: &'a [&'a str]) -> Result<Query<'a>> {
    let mut fields = line.split('\t');
    let name = fields.next().unwrap_or("");
    let record_type = match fields.next() {
        Some(ty) if !ty.is_empty() => ty.parse()?,
        _ => RecordType::A,
    };
    let client_ip = fields
        .next()
        .filter(|s| !s.is_empty())
        .map(str::parse)
        .transpose()?;
    let client_name = fields.next().filter(|s| !s.is_empty());
    fields.next();
    if fields.next().is_some() {
        return Err("extra query fields".into());
    }
    Ok(Query {
        name,
        record_type,
        client_ip,
        client_name,
        tags,
    })
}

fn check(engine: &Engine) -> Result<()> {
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    for line in BufReader::new(input("RF_QUERIES")?).lines() {
        let line = line?;
        let tags = tags(&line);
        let query = parse(&line, &tags)?;
        let answer = engine.lookup(&query)?;
        if !matches!(answer, Decision::None) && !engine.may_match(query.name)? {
            return Err(format!("missed candidate for {}", query.name).into());
        }
        writeln!(stdout, "{}", canonical(answer))?;
    }
    stdout.flush()?;
    Ok(())
}

fn percentile(sorted: &[u128], p: usize) -> u128 {
    sorted[(sorted.len() * p).div_ceil(100) - 1]
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

fn speed(
    engine: &Engine,
    build_ms: f64,
    accepted: u64,
    skipped: u64,
    queries: &[Query<'_>],
) -> Result<()> {
    let pass = || -> Result<()> {
        for query in queries {
            black_box(engine.lookup(black_box(query))?);
        }
        Ok(())
    };

    let start = Instant::now();
    pass()?;
    let cold_ms = ms(start.elapsed());
    let start = Instant::now();
    for _ in 0..10 {
        pass()?;
    }
    let qps = 10.0 * queries.len() as f64 / start.elapsed().as_secs_f64();
    let mut times = Vec::with_capacity(queries.len());
    for query in queries {
        let start = Instant::now();
        black_box(engine.lookup(black_box(query))?);
        times.push(start.elapsed().as_nanos());
    }
    times.sort_unstable();
    let p50 = percentile(&times, 50);
    let p95 = percentile(&times, 95);
    let p99 = percentile(&times, 99);
    println!(
        "{{\"build_ms\":{build_ms},\"qps\":{qps},\"p50_ns\":{p50},\"p95_ns\":{p95},\"p99_ns\":{p99},\"cold_ms\":{cold_ms},\"accepted\":{accepted},\"skipped\":{skipped}}}"
    );
    Ok(())
}

fn sentinel(engine: &Engine) -> bool {
    match engine
        .lookup(&Query::new("sentinel.test", RecordType::A))
        .expect("sentinel lookup")
    {
        Decision::Block(source) if source.id == PRIMARY => true,
        Decision::None => false,
        unexpected => panic!("unexpected sentinel decision {unexpected:?}"),
    }
}

fn resident_bytes() -> Result<String> {
    if cfg!(target_os = "linux") {
        let status = std::fs::read_to_string("/proc/self/status")?;
        let kib = status
            .lines()
            .find_map(|line| line.strip_prefix("VmRSS:"))
            .and_then(|line| line.split_whitespace().next())
            .ok_or("missing Linux resident memory metric")?
            .parse::<u64>()?;
        Ok((kib * 1024).to_string())
    } else {
        Ok("null".into())
    }
}

fn lifecycle(
    engine: &Engine,
    build_ms: f64,
    initial_bytes: u64,
    queries: &[Query<'_>],
) -> Result<()> {
    assert!(sentinel(engine));
    let before = engine.stats()?;
    let start = Instant::now();
    let same = load(engine, PRIMARY, ListKind::Block, "RF_LIST")?;
    let unchanged_ms = ms(start.elapsed());
    assert!(!same.changed);
    assert_eq!(before, engine.stats()?);

    let start = Instant::now();
    let small = load(engine, ALLOW, ListKind::Allow, "RF_ALLOW_NEXT")?;
    let small_ms = ms(start.elapsed());
    assert!(small.changed);
    assert!(sentinel(engine));
    let after_small = engine.stats()?;
    assert_eq!(
        after_small.iter().find(|s| s.id == PRIMARY),
        Some(&same.stats)
    );
    let small_peak = initial_bytes + u64::from(small.stats.bytes);

    let file = input("RF_NEXT")?;
    let ready = Barrier::new(2);
    let active = AtomicBool::new(true);
    let (updated, duration, reads, mut samples) = thread::scope(|scope| {
        let reader = scope.spawn(|| {
            let mut reads = 0u64;
            let mut stride = 1u64;
            let mut latencies = Vec::with_capacity(65536);
            let mut saw_new = false;
            ready.wait();
            while active.load(Ordering::Acquire) {
                let query = &queries[reads as usize % queries.len()];
                let start = Instant::now();
                black_box(engine.lookup(black_box(query)).expect("concurrent query"));
                let elapsed = start.elapsed().as_nanos();
                if reads.is_multiple_of(256) {
                    let blocked = sentinel(engine);
                    assert!(
                        !blocked || !saw_new,
                        "reader returned to a retired snapshot"
                    );
                    saw_new |= !blocked;
                }
                // Thin the entire sample uniformly to keep bounded memory.
                if latencies.len() == 65536 {
                    latencies = latencies.into_iter().step_by(2).collect();
                    stride *= 2;
                }
                if reads.is_multiple_of(stride) {
                    latencies.push(elapsed);
                }
                reads += 1;
            }
            (reads, latencies)
        });
        ready.wait();
        let start = Instant::now();
        let updated = engine.replace(PRIMARY, ListKind::Block, file);
        let duration = start.elapsed();
        active.store(false, Ordering::Release);
        let (reads, times) = reader.join().expect("concurrent reader failed");
        (updated, duration, reads, times)
    });
    let updated = updated?;
    assert!(updated.changed);
    assert!(reads > 0, "no concurrent reads");
    assert!(!sentinel(engine));
    let replace_ms = ms(duration);
    let update_qps = reads as f64 / duration.as_secs_f64();
    samples.sort_unstable();
    let update_p50_ns = percentile(&samples, 50);
    let update_p95_ns = percentile(&samples, 95);
    let update_p99_ns = percentile(&samples, 99);
    drop(samples);
    let after = engine.stats()?;
    assert_eq!(after.iter().find(|s| s.id == ALLOW), Some(&small.stats));
    assert!(matches!(
        engine.replace(PRIMARY, ListKind::Block, b"! empty\n".as_slice()),
        Err(Error::EmptyList(_))
    ));
    assert_eq!(after, engine.stats()?);
    assert!(!sentinel(engine));

    let rss_before_bytes = resident_bytes()?;
    for i in 0..1_000_000 {
        let name = format!("unique-{i}.stream.test");
        black_box(engine.lookup(&Query::new(&name, RecordType::A))?);
    }
    let rss_after_bytes = resident_bytes()?;
    let (accepted, skipped, live_bytes) = print_stats(engine)?;
    let peak_live_bytes = small_peak.max(live_bytes + u64::from(same.stats.bytes));
    println!(
        "{{\"build_ms\":{build_ms},\"unchanged_ms\":{unchanged_ms},\"small_ms\":{small_ms},\"replace_ms\":{replace_ms},\"reads_during_update\":{reads},\"update_qps\":{update_qps},\"update_p50_ns\":{update_p50_ns},\"update_p95_ns\":{update_p95_ns},\"update_p99_ns\":{update_p99_ns},\"rss_before_bytes\":{rss_before_bytes},\"rss_after_bytes\":{rss_after_bytes},\"live_bytes\":{live_bytes},\"peak_live_bytes\":{peak_live_bytes},\"accepted\":{accepted},\"skipped\":{skipped}}}"
    );
    Ok(())
}

fn main() -> Result<()> {
    let Ok(mode) = env::var("RF_MODE") else {
        // cargo test --all-targets also executes harness-free benches.
        return Ok(());
    };
    let start = Instant::now();
    let engine = Engine::open(env::var_os("RF_DIR").ok_or("missing RF_DIR")?)?;
    load(&engine, PRIMARY, ListKind::Block, "RF_LIST")?;
    if mode == "lifecycle" || env::var_os("RF_ALLOW").is_some() {
        load(&engine, ALLOW, ListKind::Allow, "RF_ALLOW")?;
    }
    if mode != "lifecycle" && env::var_os("RF_CUSTOM").is_some() {
        load(&engine, CUSTOM, ListKind::Custom, "RF_CUSTOM")?;
    }
    let build_ms = ms(start.elapsed());
    let (accepted, skipped, bytes) = print_stats(&engine)?;
    if mode == "check" {
        return check(&engine);
    }
    const MAX_BYTES: u64 = 16 * 1024 * 1024;
    let mut text = String::new();
    if mode == "lifecycle" && env::var_os("RF_QUERIES").is_none() {
        text.push_str("sentinel.test");
    } else {
        input("RF_QUERIES")?
            .take(MAX_BYTES + 1)
            .read_to_string(&mut text)?;
    }
    if text.len() as u64 > MAX_BYTES || text.lines().count() > 131_072 || text.is_empty() {
        return Err("expected 1 to 131072 queries in at most 16 MiB".into());
    }
    let all_tags: Vec<_> = text.lines().map(tags).collect();
    let queries = text
        .lines()
        .zip(&all_tags)
        .map(|(line, tags)| parse(line, tags))
        .collect::<Result<Vec<_>>>()?;
    match mode.as_str() {
        "speed" => speed(&engine, build_ms, accepted, skipped, &queries),
        "lifecycle" => lifecycle(&engine, build_ms, bytes, &queries),
        _ => Err("unknown RF_MODE".into()),
    }
}
