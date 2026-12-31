//! The firmware proxy also forwards anonymous requests. Verify each request
//! against the router's own record so logout takes effect immediately.
#[cfg(any(test, target_os = "linux"))]
use std::{fs::File, io, os::unix::fs::MetadataExt, time::SystemTime};

use hyper::{HeaderMap, StatusCode, header::COOKIE};
#[cfg(any(test, target_os = "linux"))]
use rustix::fs::{Mode, OFlags};

fn token(headers: &HeaderMap) -> Option<&str> {
    let mut found = None;
    for cookies in headers.get_all(COOKIE) {
        for pair in cookies.to_str().ok()?.split(';') {
            let (name, value) = pair.trim_start().split_once('=')?;
            if name.is_empty() || name.contains([' ', '\t', ',']) || value.contains(',') {
                return None;
            }
            if name == "Admin-Token" {
                if found.is_some()
                    || !(1..=128).contains(&value.len())
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                {
                    return None;
                }
                found = Some(value);
            }
        }
    }
    found
}

#[cfg(not(target_os = "linux"))]
pub(super) fn verify(_: &str) -> bool {
    false
}

#[cfg(target_os = "linux")]
pub(super) fn verify(token: &str) -> bool {
    let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let Ok(dir) = rustix::fs::open("/tmp", flags, Mode::empty()) else {
        return false;
    };
    let tmpfs = rustix::fs::fstatfs(&dir).is_ok_and(|s| s.f_type == 0x0102_1994);
    if !tmpfs {
        return false;
    }
    fresh(&File::from(dir), 0, token, SystemTime::now()).unwrap_or(false)
}

#[cfg(any(test, target_os = "linux"))]
fn fresh(dir: &File, owner: u32, token: &str, now: SystemTime) -> io::Result<bool> {
    use std::io::Read;

    let parent = dir.metadata()?;
    if !parent.is_dir()
        || parent.uid() != owner
        || (parent.mode() & 0o022 != 0 && parent.mode() & 0o1000 == 0)
    {
        return Ok(false);
    }

    // O_PATH lets us reject devices and pipes without opening them for I/O.
    #[cfg(target_os = "linux")]
    let access = OFlags::PATH;
    #[cfg(not(target_os = "linux"))]
    let access = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY;
    let record = File::from(rustix::fs::openat(
        dir,
        format!("gl_token_{token}"),
        access | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let info = record.metadata()?;
    if !info.is_file()
        || info.dev() != parent.dev()
        || info.uid() != owner
        || info.nlink() != 1
        // Spitz Plus 4.10.0 uses 0644. Only the owner may write the record.
        || !matches!(info.mode() & 0o7777, 0o400 | 0o600 | 0o644)
    {
        return Ok(false);
    }
    #[cfg(target_os = "linux")]
    let record = {
        // Reopen the pinned inode, never a second lookup in the shared directory.
        use std::os::fd::AsRawFd;
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOATIME;
        File::from(rustix::fs::open(
            format!("/proc/self/fd/{}", record.as_raw_fd()),
            flags,
            Mode::empty(),
        )?)
    };
    let mut bytes = [0; 4];
    (&record).read_exact(&mut bytes)?;
    let stamp = u32::from_ne_bytes(bytes);
    Ok(stamp != 0
        && now
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|time| time.as_secs().checked_sub(u64::from(stamp)))
            .is_some_and(|age| age < 3600))
}

pub(crate) async fn authenticate(
    headers: &HeaderMap,
    verify: impl FnOnce(&str) -> bool + Send + 'static,
) -> Result<(), StatusCode> {
    let valid = match token(headers).map(str::to_owned) {
        Some(token) => tokio::task::spawn_blocking(move || verify(&token))
            .await
            .unwrap_or(false),
        None => false,
    };
    valid.then_some(()).ok_or(StatusCode::UNAUTHORIZED)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use hyper::header::HeaderValue;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::{Duration, UNIX_EPOCH};
    pub(crate) const NOW: u32 = 1_800_000_000;
    pub(crate) const COOKIE_PAIR: &str = "Admin-Token=F1_x-y";

    pub(crate) fn fixture() -> (tempfile::TempDir, File, u32) {
        let tmp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let dir = File::open(tmp.path()).unwrap();
        let uid = dir.metadata().unwrap().uid();
        (tmp, dir, uid)
    }

    pub(crate) fn check_record(dir: &File, uid: u32, value: &str) -> bool {
        let now = UNIX_EPOCH + Duration::from_secs(u64::from(NOW));
        fresh(dir, uid, value, now).unwrap_or(false)
    }
    #[test]
    fn exactly_one_safe_admin_cookie() {
        let mut headers = HeaderMap::new();
        for invalid in [
            "admin-token=abc",
            "Admin-Token",
            "Admin-Token=",
            "Admin-Token =abc",
            "Admin-Token=abc; Admin-Token=abc",
            "Admin-Token=abc, Admin-Token=b",
            "Admin-Token=../../foo",
            "Admin-Token=a%2fb",
            "Admin-Token=a b",
            "Admin-Token=\"abc\"",
            &format!("Admin-Token={}", "a".repeat(129)),
        ] {
            headers.insert(COOKIE, invalid.parse().unwrap());
            assert_eq!(token(&headers), None);
        }
        headers.insert(
            COOKIE,
            HeaderValue::from_static("lang=en; Admin-Token=F1_x-y; page=one"),
        );
        assert_eq!(token(&headers), Some("F1_x-y"));
        headers.append(COOKIE, HeaderValue::from_static(COOKIE_PAIR));
        assert_eq!(token(&headers), None);
        headers.insert(
            COOKIE,
            HeaderValue::from_bytes(b"Admin-Token=a\xff").unwrap(),
        );
        assert_eq!(token(&headers), None);
    }

    #[test]
    fn record_requires_a_trusted_file_and_fresh_timestamp() {
        let (tmp, dir, uid) = fixture();
        let path = tmp.path().join("gl_token_test");
        let now = UNIX_EPOCH + Duration::from_secs(u64::from(NOW));
        let valid = || fresh(&dir, uid, "test", now).unwrap_or(false);
        assert!(!valid());
        fs::write(&path, [1, 2, 3]).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!valid());
        for (stamp, expected) in [
            (0, false),
            (NOW + 1, false),
            (NOW - 3600, false),
            (NOW - 3599, true),
            (NOW, true),
        ] {
            fs::write(&path, stamp.to_ne_bytes()).unwrap();
            assert_eq!(valid(), expected);
        }
        assert!(!fresh(&dir, uid ^ 1, "test", now).unwrap());
        assert!(!fresh(&dir, uid, "test", UNIX_EPOCH - Duration::from_secs(1)).unwrap());
        for mode in [0o400, 0o600, 0o644] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(valid(), "rejected {mode:04o}");
        }
        for mode in [
            0o640, 0o604, 0o620, 0o602, 0o664, 0o646, 0o666, 0o700, 0o1644,
        ] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(!valid(), "accepted {mode:04o}");
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o770)).unwrap();
        assert!(!valid());
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o1770)).unwrap();
        assert!(valid());
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let other = tmp.path().join("other");
        fs::hard_link(&path, &other).unwrap();
        assert!(!valid());
        fs::remove_file(&path).unwrap();
        symlink(&other, &path).unwrap();
        assert!(!valid());
        fs::remove_file(&path).unwrap();
        rustix::fs::mkfifoat(&dir, "gl_token_test", Mode::RUSR | Mode::WUSR).unwrap();
        assert!(!valid());
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(!valid());
    }
}
