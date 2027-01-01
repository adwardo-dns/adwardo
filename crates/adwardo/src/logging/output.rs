//! A stalled pipe must never block a runtime worker or prevent shutdown.
use std::io::{self, Write};
use std::sync::{OnceLock, mpsc};
use std::time::Duration;

enum Record {
    Line(Vec<u8>),
    Finish(mpsc::SyncSender<()>),
}

static OUTPUT: OnceLock<mpsc::SyncSender<Record>> = OnceLock::new();

pub(super) fn start() -> io::Result<()> {
    let (tx, rx) = mpsc::sync_channel(64);
    std::thread::Builder::new()
        .name("stderr".into())
        .stack_size(128 * 1024)
        .spawn(move || {
            let mut stderr = io::stderr();
            for record in rx {
                match record {
                    Record::Line(bytes) => {
                        let _ = stderr.write_all(&bytes);
                    }
                    Record::Finish(done) => {
                        let _ = done.send(());
                        break;
                    }
                }
            }
        })?;
    OUTPUT.set(tx).expect("logging initialized twice");
    Ok(())
}

pub fn finish() {
    if let Some(output) = OUTPUT.get() {
        let (tx, rx) = mpsc::sync_channel(1);
        if output.try_send(Record::Finish(tx)).is_ok() {
            let _ = rx.recv_timeout(Duration::from_millis(250));
        }
    }
}

pub(super) struct Writer;

impl Write for Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // The formatter hands us a complete line. Drop it if the queue is full.
        let _ = OUTPUT.get().unwrap().try_send(Record::Line(buf.to_vec()));
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
