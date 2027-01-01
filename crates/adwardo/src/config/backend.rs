//! Keep the shared load, edit and publication paths independent of YAML layout.
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use hyper::body::Bytes;
use ring::digest::Digest;

use super::{
    Config, EditError, Mode, Paths, Platform, Prepared, editor, glinet, load, parse, persistence,
};
use EditError::ReadOnly;

pub(super) enum Purpose {
    Check,
    Startup,
    Read,
}

impl Platform {
    pub(super) fn check_target(self, stat: &Metadata, directory: &Path) -> Result<(), EditError> {
        if self == Self::GlInet {
            let directory = directory
                .metadata()
                .map_err(EditError::io("check_directory"))?;
            if stat.mode() & 0o022 != 0 || stat.uid() != directory.uid() {
                return Err(ReadOnly);
            }
        }
        Ok(())
    }

    pub(super) fn consumes(self, path: &str) -> bool {
        self == Self::GlInet && glinet::consumes(path)
    }

    pub(super) fn check_key(self, path: &str) -> crate::Result<()> {
        match self {
            Self::Native => Ok(()),
            Self::GlInet => glinet::check_key(path),
        }
    }

    pub(super) fn quoted_warning(self, path: &str) -> Option<&'static str> {
        match self {
            Self::Native => None,
            Self::GlInet => glinet::quoted_warning(path),
        }
    }

    pub(super) fn decode(self, raw: &str, purpose: Purpose) -> crate::Result<Config> {
        match self {
            Self::Native => parse(raw),
            Self::GlInet => glinet::project(
                raw,
                matches!(purpose, Purpose::Check),
                matches!(purpose, Purpose::Startup),
            ),
        }
    }
}

pub fn settings(paths: &Paths, expected: Digest, clients: bool) -> Result<Bytes, EditError> {
    match paths.platform {
        Platform::GlInet => glinet::settings(paths, expected, clients),
        Platform::Native if clients => editor::read_clients(&paths.config, expected),
        Platform::Native => editor::read(&paths.config, expected),
    }
}

/// Reuse verified subscriptions during settings edits. Refreshes are explicit.
pub fn stage_edit(
    paths: &Paths,
    live: &Prepared,
    body: &[u8],
) -> Result<Option<(Prepared, String)>, EditError> {
    let expected = live.revision.ok_or(ReadOnly)?;
    let change = match paths.platform {
        Platform::GlInet => glinet::patch(paths, expected, body)?,
        Platform::Native => editor::patch(&paths.config, expected, body)?,
    };
    let Some((config, raw)) = change else {
        return Ok(None);
    };
    let next = load(
        paths,
        config,
        Some(persistence::revision(&raw)),
        Some(live),
        None,
        Mode::Edit,
    )
    .map_err(|e| EditError::rejected("load_settings", e))?;
    Ok(Some((next, raw)))
}

pub fn publish_edit(paths: &Paths, expected: Digest, raw: &str) -> Result<(), EditError> {
    persistence::publish(&paths.config, raw, Some((paths.platform, expected)))
}
