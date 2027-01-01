//! Service diagnostics only. Standalone commands keep their own output.
use std::error::Error;
use std::fmt;
use std::io;

use tracing::Level;
use tracing_subscriber::{filter, layer::SubscriberExt};

pub fn init() {
    let (level, invalid) = match std::env::var("ADWARDO_LOG_LEVEL").as_deref() {
        Ok("error") => (Level::ERROR, false),
        Ok("warn") => (Level::WARN, false),
        Ok("info") | Err(std::env::VarError::NotPresent) => (Level::INFO, false),
        Ok("debug") => (Level::DEBUG, false),
        _ => (Level::INFO, true),
    };
    tracing::subscriber::set_global_default(subscriber(level, io::stderr))
        .expect("service logging initialized twice");
    if invalid {
        tracing::warn!(target: "adwardo", event = "invalid_log_level", "Invalid ADWARDO_LOG_LEVEL, using info");
    }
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

    pub fn published(self) {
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
        tracing::error!(target: "adwardo", event, trigger, stage = self.stage, filter_id = self.filter_id,
            reason = self.reason, status = self.status, retained_previous, "{message}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Seek;

    #[test]
    fn only_service_fields_reach_stderr_even_at_debug() {
        let mut output = tempfile::tempfile().unwrap();
        let log = subscriber(Level::DEBUG, output.try_clone().unwrap());
        tracing::subscriber::with_default(log, || {
            tracing::error!(target: "hyper", "private dependency diagnostic");
            tracing::debug!(target: "ureq", "private request");
            let error = Failure::new("download", "request_failed").diagnostic("private\nforged");
            let error = Failure::filter(7, "download", error);
            Failure::at("subscription", error.as_ref()).refresh("scheduled");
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
