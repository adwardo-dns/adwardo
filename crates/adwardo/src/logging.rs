//! Service diagnostics only. Standalone commands keep their own output.
use std::error::Error;
use std::fmt;
use std::io;
use std::sync::Mutex;
use std::time::Duration;

use adwardo_dns::{Stats, UpstreamReport};
use tokio::time::Instant;
use tracing::Level;
use tracing_subscriber::{filter, layer::SubscriberExt};

mod output;
pub use output::finish;

pub fn init() -> io::Result<()> {
    let (level, invalid) = match std::env::var("ADWARDO_LOG_LEVEL").as_deref() {
        Ok("error") => (Level::ERROR, false),
        Ok("warn") => (Level::WARN, false),
        Ok("info") | Err(std::env::VarError::NotPresent) => (Level::INFO, false),
        Ok("debug") => (Level::DEBUG, false),
        _ => (Level::INFO, true),
    };
    output::start()?;
    tracing::subscriber::set_global_default(subscriber(level, || output::Writer))
        .expect("service logging initialized twice");
    if invalid {
        tracing::warn!(target: "adwardo", event = "invalid_log_level", "Invalid ADWARDO_LOG_LEVEL, using info");
    }
    Ok(())
}

fn subscriber(
    level: Level,
    writer: impl for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Send + Sync + 'static,
) -> impl tracing::Subscriber + Send + Sync {
    tracing_subscriber::registry()
        .with(filter::filter_fn(move |meta| {
            meta.target() == "adwardo" && *meta.level() <= level
        }))
        .with(
            tracing_subscriber::fmt::layer()
                .compact()
                .with_writer(writer)
                .log_internal_errors(false),
        )
}

const WINDOW: Duration = Duration::from_secs(60);

// Keys come exclusively from the fixed service event and reason vocabulary.
// A new URL, HTTP status, filter ID or request can never create another group.
const MAX_GROUPS: usize = 256;
static REPEATS: Mutex<Vec<Repeat>> = Mutex::new(Vec::new());

struct Repeat {
    operation: &'static str,
    reason: &'static str,
    until: Instant,
    suppressed: u64,
}

impl Repeat {
    fn suppress(
        groups: &mut Vec<Self>,
        operation: &'static str,
        reason: &'static str,
        now: Instant,
    ) -> bool {
        if let Some(group) = groups
            .iter_mut()
            .find(|g| g.operation == operation && g.reason == reason)
        {
            if group.until <= now && group.suppressed == 0 {
                group.until = now + WINDOW;
                return false;
            }
            group.suppressed += 1;
            return true;
        }
        // Leave headroom for every current combination, even on a busy router.
        if groups.len() == MAX_GROUPS {
            return true;
        }
        groups.push(Self {
            operation,
            reason,
            until: now + WINDOW,
            suppressed: 0,
        });
        false
    }

    fn expire(groups: &mut Vec<Self>, now: Instant, mut next: Instant) -> Instant {
        groups.retain_mut(|group| {
            if group.until <= now {
                if group.suppressed == 0 {
                    return false;
                }
                let operation = group.operation;
                let reason = group.reason;
                let suppressed = std::mem::take(&mut group.suppressed);
                if operation == "publication_warning" {
                    tracing::warn!(target: "adwardo", event = "repeated_failures", operation, reason, suppressed,
                        "Suppressed repeated publication warnings");
                } else {
                    tracing::error!(target: "adwardo", event = "repeated_failures", operation, reason, suppressed,
                        "Suppressed repeated management failures");
                }
                group.until = now + WINDOW;
            }
            next = next.min(group.until);
            true
        });
        next
    }
}

fn upstream(report: UpstreamReport) {
    if report.failed_attempts > 0 {
        tracing::warn!(target: "adwardo", event = "upstream_failures",
            failed_attempts = report.failed_attempts, timeouts = report.timeouts,
            transport_errors = report.failed_attempts - report.timeouts,
            retry_successes = report.retry_successes, fallback_successes = report.fallback_successes,
            exhausted = report.exhausted, "Upstream DNS exchanges failed");
    }
    if report.recoveries > 0 {
        tracing::info!(target: "adwardo", event = "upstream_recovered", recoveries = report.recoveries,
            "Previously failing upstreams answered");
    }
}

pub async fn report(stats: &Stats) {
    let mut sample = Instant::now() + WINDOW;
    let mut next = sample;
    loop {
        // A newly created group is never due before the next DNS sample.
        tokio::time::sleep_until(next).await;
        let now = Instant::now();
        if now >= sample {
            upstream(stats.take_upstream_report());
            sample = now + WINDOW;
        }
        next = Repeat::expire(&mut REPEATS.lock().unwrap(), now, sample);
    }
}

pub fn refreshed(trigger: &'static str, changed: bool) {
    if changed {
        tracing::info!(target: "adwardo", event = "filter_refreshed", trigger, "Filters updated");
    } else {
        tracing::debug!(target: "adwardo", event = "filter_unchanged", trigger, "Filters unchanged");
    }
}

// This is the entire error payload allowed across the configuration writer.
// Keep the original CLI diagnostic separate, never format it in a service event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Failure {
    stage: &'static str,
    reason: &'static str,
    filter_id: Option<u64>,
    status: Option<u16>,
}

#[derive(Debug)]
struct Diagnostic {
    failure: Failure,
    message: String,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for Diagnostic {}

impl Failure {
    pub fn new(stage: &'static str, reason: &'static str) -> Self {
        Self {
            stage,
            reason,
            filter_id: None,
            status: None,
        }
    }

    pub fn io(stage: &'static str, error: &io::Error) -> Self {
        use io::ErrorKind::*;
        let reason = match error.kind() {
            NotFound => "file_missing",
            PermissionDenied => "permission_denied",
            AlreadyExists => "already_exists",
            ReadOnlyFilesystem => "read_only",
            StorageFull | QuotaExceeded => "disk_full",
            OutOfMemory => "insufficient_memory",
            AddrInUse => "address_in_use",
            AddrNotAvailable => "address_unavailable",
            TimedOut => "timeout",
            ConnectionRefused => "connection_refused",
            InvalidData => "invalid_data",
            _ => "io_error",
        };
        Self::new(stage, reason)
    }

    pub fn identify(stage: &'static str, error: &(dyn Error + 'static)) -> Option<Self> {
        if let Some(diagnostic) = error.downcast_ref::<Diagnostic>() {
            return Some(diagnostic.failure);
        }
        if let Some(error) = error.downcast_ref::<io::Error>() {
            // The DNS settings validators use InvalidInput for routine HTTP 400s.
            return (error.kind() != io::ErrorKind::InvalidInput).then(|| Self::io(stage, error));
        }
        if let Some(error) = error.downcast_ref::<adwardo_filter::Error>() {
            use adwardo_filter::Error::*;
            return Some(match error {
                Io(error) => Self::io(stage, error),
                EmptyList(_) => Self::new(stage, "no_usable_rules"),
                Limit("regular expression memory") => Self::new(stage, "regex_memory_limit"),
                Limit(_) => Self::new(stage, "resource_limit"),
                Poisoned => Self::new(stage, "internal_error"),
                InvalidName | InvalidRecordType => return None,
            });
        }
        None
    }

    pub fn at(stage: &'static str, error: &(dyn Error + 'static)) -> Self {
        Self::identify(stage, error).unwrap_or_else(|| Self::new(stage, "operation_failed"))
    }

    pub fn diagnostic(self, message: impl Into<String>) -> crate::Error {
        Box::new(Diagnostic {
            failure: self,
            message: message.into(),
        })
    }

    pub fn context(stage: &'static str, error: crate::Error) -> crate::Error {
        if error.is::<Diagnostic>() {
            return error;
        }
        Self::at(stage, error.as_ref()).diagnostic(error.to_string())
    }

    pub fn filter(id: u64, stage: &'static str, error: crate::Error) -> crate::Error {
        let mut failure = Self::at(stage, error.as_ref());
        failure.filter_id = Some(id);
        let prefix = if stage == "open_filter" {
            "cannot open "
        } else {
            ""
        };
        failure.diagnostic(format!("{prefix}filter {id} ({error})"))
    }

    pub fn http(status: u16) -> crate::Error {
        let mut failure = Self::new("download", "http_status");
        failure.status = Some(status);
        failure.diagnostic(format!("list request returned HTTP {status}"))
    }

    fn suppressed(self, operation: &'static str) -> bool {
        Repeat::suppress(
            &mut REPEATS.lock().unwrap(),
            operation,
            self.reason,
            Instant::now(),
        )
    }

    pub fn published(self) {
        if self.suppressed("publication_warning") {
            return;
        }
        tracing::warn!(target: "adwardo", event = "publication_warning",
            stage = self.stage, reason = self.reason, published = true,
            "Change took effect, but directory sync or cleanup failed");
    }

    pub fn fatal(error: &(dyn Error + 'static)) {
        let failure = Self::identify("startup", error)
            .unwrap_or_else(|| Self::new("configuration", "invalid_configuration"));
        match failure.stage {
            "dns_bind" | "http_bind" => failure.emit(
                "listener_failed",
                "startup",
                None,
                "Listener startup failed",
            ),
            "serve" => failure.emit(
                "server_failed",
                "runtime",
                None,
                "Server stopped unexpectedly",
            ),
            _ => failure.emit("startup_failed", "startup", None, "Startup failed"),
        }
    }

    pub fn refresh(self, trigger: &'static str) {
        self.emit(
            "filter_refresh_failed",
            trigger,
            Some(true),
            "Filter refresh failed",
        );
    }

    pub fn reload(self) {
        self.emit(
            "reload_failed",
            "sighup",
            Some(true),
            "Configuration reload failed",
        );
    }

    pub fn save(self) {
        self.emit(
            "settings_save_failed",
            "manual",
            Some(true),
            "Settings save failed",
        );
    }

    pub fn read(self) {
        self.emit(
            "operation_failed",
            "manual",
            None,
            "Management operation failed",
        );
    }

    fn emit(
        self,
        event: &'static str,
        trigger: &'static str,
        retained_previous: Option<bool>,
        message: &'static str,
    ) {
        if self.suppressed(event) {
            return;
        }
        tracing::error!(target: "adwardo", event, trigger, stage = self.stage, filter_id = self.filter_id,
            reason = self.reason, status = self.status, retained_previous, "{message}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Seek;

    #[test]
    fn repeats_are_grouped_by_operation_and_cause_until_a_quiet_minute() {
        let start = Instant::now();
        let mut groups = Vec::new();
        let mut output = tempfile::tempfile().unwrap();
        let log = subscriber(Level::DEBUG, output.try_clone().unwrap());
        tracing::subscriber::with_default(log, || {
            let refresh = "filter_refresh_failed";
            let missing = "file_missing";
            assert!(!Repeat::suppress(&mut groups, refresh, missing, start));
            for _ in 0..10_000 {
                assert!(Repeat::suppress(&mut groups, refresh, missing, start));
            }
            let later = start + Duration::from_secs(5);
            assert!(!Repeat::suppress(
                &mut groups,
                refresh,
                "http_status",
                later
            ));
            assert!(!Repeat::suppress(
                &mut groups,
                "reload_failed",
                missing,
                later
            ));
            assert_eq!(groups.len(), 3);
            let minute = start + WINDOW;
            assert_eq!(Repeat::expire(&mut groups, later, later + WINDOW), minute);
            assert_eq!(output.metadata().unwrap().len(), 0);
            assert_eq!(
                Repeat::expire(&mut groups, minute, minute + WINDOW),
                later + WINDOW
            );
            assert!(Repeat::suppress(&mut groups, refresh, missing, minute));
            Repeat::expire(&mut groups, later + WINDOW, minute + WINDOW);
            assert_eq!(groups.len(), 1);
            Repeat::expire(&mut groups, minute + WINDOW, minute + WINDOW * 2);
            Repeat::expire(&mut groups, minute + WINDOW * 2, minute + WINDOW * 3);
            assert!(groups.is_empty());
            let next = minute + WINDOW * 2;
            assert!(!Repeat::suppress(&mut groups, refresh, missing, next));
            // An error arriving before a delayed timer can start a fresh window.
            assert!(!Repeat::suppress(
                &mut groups,
                refresh,
                missing,
                next + WINDOW
            ));
        });
        output.rewind().unwrap();
        let text = io::read_to_string(output).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains(r#"event="repeated_failures" operation="filter_refresh_failed" reason="file_missing" suppressed=10000"#));
        assert!(lines[1].ends_with("suppressed=1"));
    }

    #[test]
    fn idle_samples_are_silent_and_recoveries_are_separate_from_failures() {
        let mut output = tempfile::tempfile().unwrap();
        let log = subscriber(Level::INFO, output.try_clone().unwrap());
        tracing::subscriber::with_default(log, || {
            upstream(UpstreamReport::default());
            upstream(UpstreamReport {
                failed_attempts: 5,
                timeouts: 4,
                retry_successes: 1,
                fallback_successes: 2,
                exhausted: 1,
                recoveries: 0,
            });
            upstream(UpstreamReport::default());
            upstream(UpstreamReport {
                recoveries: 2,
                ..Default::default()
            });
        });
        output.rewind().unwrap();
        let text = io::read_to_string(output).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains(r#"event="upstream_failures" failed_attempts=5 timeouts=4 transport_errors=1 retry_successes=1 fallback_successes=2 exhausted=1"#));
        assert!(lines[1].contains(r#"event="upstream_recovered" recoveries=2"#));
    }

    #[test]
    fn only_service_fields_reach_stderr_even_at_debug() {
        let mut output = tempfile::tempfile().unwrap();
        let log = subscriber(Level::DEBUG, output.try_clone().unwrap());
        tracing::subscriber::with_default(log, || {
            tracing::error!(target: "hyper", "private dependency diagnostic");
            tracing::debug!(target: "ureq", "private request");
            let error = Failure::new("download", "request_failed").diagnostic("private\nforged");
            let error = Failure::filter(7, "download", error);
            let failure = Failure::at("subscription", error.as_ref());
            failure.refresh("scheduled");
            for id in 8..1_008 {
                Failure {
                    filter_id: Some(id),
                    ..failure
                }
                .refresh("manual");
            }
            Failure::io("sync_config_directory", &io::ErrorKind::StorageFull.into()).published();
            refreshed("scheduled", false);
        });
        output.rewind().unwrap();
        let text = io::read_to_string(output).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(!text.contains("private") && !text.contains("forged"));
        assert!(lines[0].contains(r#"event="filter_refresh_failed" trigger="scheduled""#));
        assert!(lines[0].contains(r#"filter_id=7 reason="request_failed" retained_previous=true"#));
        assert!(lines[1].contains(r#"WARN adwardo: Change took effect"#));
        assert!(
            lines[1].contains(r#"stage="sync_config_directory" reason="disk_full" published=true"#)
        );
        assert!(!lines[1].contains("retained_previous"));
        assert!(lines[2].contains(r#"event="filter_unchanged""#));
    }
}
