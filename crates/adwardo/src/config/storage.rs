use std::collections::BTreeMap;
#[cfg(any(test, target_os = "linux"))]
use std::fs;
use std::fs::{File, Metadata};
use std::io::{self, Cursor, Read, Seek};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use adwardo_filter::{Engine, ListChecker, ListKind, ListReport, estimated_memory};
use rustix::fs::{Access, access};

use crate::{Result, logging::Failure};

#[cfg(any(test, target_os = "linux"))]
const MIB: u64 = 1 << 20;

// Keep the open descriptor through staging. A rename can't redirect a checked
// input, and an in-place edit must not silently publish a truncated list.
pub(super) enum Input {
    Local {
        file: File,
        stat: Metadata,
        remaining: u64,
    },
    Custom(Cursor<String>),
}

impl Input {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::options()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
            .open(path)?;
        let stat = file.metadata()?;
        if !stat.is_file() {
            return Err("filter must be a regular file".into());
        }
        Ok(Self::Local {
            file,
            remaining: stat.len(),
            stat,
        })
    }

    fn len(&self) -> u64 {
        match self {
            Self::Local { stat, .. } => stat.len(),
            Self::Custom(data) => data.get_ref().len() as u64,
        }
    }

    fn rewind(&mut self) -> io::Result<()> {
        match self {
            Self::Local {
                file,
                stat,
                remaining,
            } => {
                *remaining = stat.len();
                file.rewind()
            }
            Self::Custom(data) => data.rewind(),
        }
    }
}

impl Read for Input {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Local {
                file,
                stat,
                remaining,
            } => {
                let n = file.read(buf)?;
                *remaining = remaining
                    .checked_sub(n as u64)
                    .ok_or_else(|| io::Error::other("filter grew while being read"))?;
                if n == 0 {
                    let end = file.metadata()?;
                    if *remaining != 0
                        || stat.len() != end.len()
                        || stat.modified()? != end.modified()?
                    {
                        return Err(io::Error::other("filter changed while being read"));
                    }
                }
                Ok(n)
            }
            Self::Custom(data) => data.read(buf),
        }
    }
}

enum Pending {
    Local(Input),
    Stored(File),
}

#[derive(Default)]
pub struct Checks {
    pub lists: BTreeMap<u64, ListReport>,
    pub checker: ListChecker,
}

#[derive(Default)]
pub(super) struct Plan<'a> {
    checks: Option<&'a mut Checks>,
    space: Option<Space>,
    pending: Vec<(u64, ListKind, Pending)>,
}

impl<'a> Plan<'a> {
    pub fn new(checks: Option<&'a mut Checks>) -> Self {
        Self {
            checks,
            ..Self::default()
        }
    }

    pub fn download_limit(&mut self, engine: &Engine) -> Result<u64> {
        let space = Space::get(&mut self.space, engine)?;
        let limit = if space.tmpfs {
            space.scratch.min(space.ram)
        } else {
            space.scratch
        };
        Ok(limit / space.block * space.block)
    }

    pub fn add_stored(
        &mut self,
        engine: &Engine,
        id: u64,
        kind: ListKind,
        mut file: File,
        fresh: bool,
    ) -> Result<()> {
        // A verified, unchanged subscription already uses the exact same inode.
        // Rechecking all its bytes would read it twice more on every 304.
        if !fresh && engine.uses_file(id, kind, &file)? {
            return Ok(());
        }
        file.rewind()?;
        // A cached file already occupies its space. Charge a new download once.
        let bytes = if fresh { file.metadata()?.len() } else { 0 };
        self.queue(engine, id, kind, bytes, Pending::Stored(file))
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn add(
        &mut self,
        engine: &Engine,
        id: u64,
        kind: ListKind,
        mut input: Input,
    ) -> Result<()> {
        let bytes = input.len();
        if bytes > u64::from(u32::MAX) {
            return Err("filter exceeds the 32-bit file offset limit".into());
        }
        if engine.matches_bytes(id, kind, &mut input)? {
            return Ok(());
        }
        // An identical reload works even if no space remains or the directory is gone.
        input.rewind()?;
        self.queue(engine, id, kind, bytes, Pending::Local(input))
    }

    fn queue(
        &mut self,
        engine: &Engine,
        id: u64,
        kind: ListKind,
        bytes: u64,
        mut input: Pending,
    ) -> Result<()> {
        let reader: &mut dyn Read = match &mut input {
            Pending::Local(reader) => reader,
            Pending::Stored(file) => file,
        };
        // Check the whole startup budget even though the offline check
        // itself never stages a local file or keeps a lookup index.
        let space = Space::get(&mut self.space, engine)?;
        if let Some(checks) = self.checks.as_deref_mut() {
            if bytes != 0 {
                access(engine.scratch_dir(), Access::WRITE_OK | Access::EXEC_OK)
                    .map_err(|e| format!("cannot write to scratch directory ({e})"))?;
            }
            space.reserve_file(bytes)?;
            let report = checks.checker.check(id, kind, reader)?;
            space.reserve_ram(report.estimated_memory)?;
            checks.lists.insert(id, report);
            return Ok(());
        }
        space.reserve(bytes, reader)?;
        if let Pending::Local(reader) = &mut input {
            reader.rewind()?;
        }
        self.pending.push((id, kind, input));
        Ok(())
    }

    pub fn install(self, engine: Engine) -> Result<Engine> {
        for (id, kind, input) in self.pending {
            match input {
                Pending::Local(reader) => {
                    // Only the private fork drops its reference after the byte comparison.
                    engine.remove(id)?;
                    engine.replace(id, kind, reader)
                }
                Pending::Stored(file) => engine.install_file(id, kind, file),
            }
            .map_err(|e| Failure::filter(id, "install_filter", e.into()))?;
        }
        Ok(engine)
    }
}

struct Space {
    scratch: u64,
    block: u64,
    ram: u64,
    tmpfs: bool,
}

impl Space {
    fn get<'a>(slot: &'a mut Option<Self>, engine: &Engine) -> Result<&'a mut Self> {
        if slot.is_none() {
            *slot = Some(Self::available(engine.scratch_dir())?);
        }
        Ok(slot.as_mut().unwrap())
    }

    fn available(path: &Path) -> Result<Self> {
        let fs = rustix::fs::statvfs(path)?;
        let block = fs.f_frsize.max(1);
        #[cfg(target_os = "linux")]
        let (ram, tmpfs) = {
            const TMPFS_MAGIC: i64 = 0x0102_1994;
            let info = fs::read_to_string("/proc/meminfo")?;
            let host = field(&info, "MemAvailable:").ok_or("missing MemAvailable")? * 1024;
            let groups = match fs::read_to_string("/proc/self/cgroup") {
                Ok(groups) => groups,
                Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
                Err(e) => return Err(e.into()),
            };
            let ram = available_ram(Path::new("/sys/fs/cgroup"), &groups, host)?;
            // Leave room for buffers, allocator overhead and concurrent queries.
            (
                ram.saturating_sub(2 * MIB),
                rustix::fs::statfs(path)?.f_type as i64 == TMPFS_MAGIC,
            )
        };
        #[cfg(not(target_os = "linux"))]
        let (ram, tmpfs) = (u64::MAX, false);
        Ok(Self {
            scratch: fs.f_bavail.saturating_mul(block),
            block,
            ram,
            tmpfs,
        })
    }

    fn reserve_file(&mut self, bytes: u64) -> Result<()> {
        let file = bytes.div_ceil(self.block) * self.block;
        if file > self.scratch {
            return Err(
                Failure::new("storage_check", "disk_full").diagnostic(format!(
                    "insufficient scratch space (need {file} bytes, {} available)",
                    self.scratch
                )),
            );
        }
        let backing = if self.tmpfs { file } else { 0 };
        if backing > self.ram {
            return Err(Failure::new("storage_check", "insufficient_memory")
                .diagnostic("insufficient RAM for tmpfs backing file"));
        }
        self.scratch -= file;
        self.ram -= backing;
        Ok(())
    }

    fn reserve(&mut self, bytes: u64, input: impl Read) -> Result<()> {
        self.reserve_file(bytes)?;
        if self.ram == u64::MAX {
            return Ok(());
        }
        self.reserve_ram(estimated_memory(input)?)
    }

    fn reserve_ram(&mut self, ram: u64) -> Result<()> {
        if ram > self.ram {
            return Err(
                Failure::new("storage_check", "insufficient_memory").diagnostic(format!(
                    "insufficient RAM (estimated {ram} bytes, {} available)",
                    self.ram
                )),
            );
        }
        self.ram -= ram;
        Ok(())
    }
}

#[cfg(any(test, target_os = "linux"))]
fn field(text: &str, name: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let mut words = line.split_ascii_whitespace();
        (words.next()? == name).then_some(())?;
        words.next()?.parse().ok()
    })
}

#[cfg(any(test, target_os = "linux"))]
fn available_ram(root: &Path, groups: &str, mut ram: u64) -> Result<u64> {
    let Some(path) = groups.lines().find_map(|line| line.strip_prefix("0::/")) else {
        return Ok(ram);
    };
    let mut dir = root.to_path_buf();
    for component in Path::new(path).components() {
        if let std::path::Component::Normal(name) = component {
            dir.push(name);
        }
    }
    // Both the process cgroup and any visible ancestor can impose the limit.
    while dir.starts_with(root) {
        match fs::read_to_string(dir.join("memory.max")) {
            Ok(limit) if limit.trim() != "max" => {
                let max: u64 = limit.trim().parse()?;
                let current: u64 = fs::read_to_string(dir.join("memory.current"))?
                    .trim()
                    .parse()?;
                let stat = fs::read_to_string(dir.join("memory.stat"))?;
                // Linux includes tmpfs in file pages. Only credit disk cache.
                let cache = field(&stat, "file")
                    .unwrap_or_default()
                    .saturating_sub(field(&stat, "shmem").unwrap_or(u64::MAX));
                ram = ram.min(max.saturating_sub(current.saturating_sub(cache)));
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        if !dir.pop() {
            break;
        }
    }
    Ok(ram)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn custom(text: &str) -> Input {
        Input::Custom(Cursor::new(text.to_owned()))
    }

    fn space(scratch: u64, ram: u64, tmpfs: bool) -> Space {
        Space {
            scratch,
            block: 4096,
            ram,
            tmpfs,
        }
    }

    #[test]
    fn preflights_the_whole_group_before_staging_and_excludes_unchanged_files() {
        let dir = tempfile::tempdir().unwrap();
        let live = Engine::open(dir.path()).unwrap();
        let old = format!("{}old.test\n", "! heading\n".repeat(8192));
        live.replace(1, ListKind::Block, old.as_bytes()).unwrap();
        let stats = live.stats().unwrap();
        let next = live.fork().unwrap();
        let mut plan = Plan {
            space: Some(space(4096, MIB, false)),
            ..Plan::default()
        };
        plan.add(&next, 2, ListKind::Allow, custom("new.test"))
            .unwrap();
        plan.add(&next, 1, ListKind::Block, custom(&old)).unwrap();
        assert_eq!(plan.pending.len(), 1);
        let err = plan
            .add(&next, 3, ListKind::Custom, custom("another.test"))
            .unwrap_err();
        assert!(err.to_string().contains("scratch space"));
        assert_eq!(next.stats().unwrap(), stats);
        assert_eq!(live.stats().unwrap(), stats);
        assert!(
            !live
                .matches_bytes(1, ListKind::Allow, old.as_bytes())
                .unwrap()
        );
        assert!(
            !live
                .matches_bytes(1, ListKind::Block, &old.as_bytes()[..old.len() - 1])
                .unwrap()
        );
        assert!(
            !live
                .matches_bytes(1, ListKind::Block, format!("{old}x").as_bytes())
                .unwrap()
        );
    }

    #[test]
    fn offline_preflight_charges_the_startup_budget_without_staging() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::open(dir.path()).unwrap();
        let ram = estimated_memory(b"name.test".as_slice()).unwrap();
        for (disk, memory, error) in [
            (4096, 2 * ram, Some("scratch space")),
            (8192, 2 * ram - 1, Some("insufficient RAM")),
            (8192, 2 * ram, None),
        ] {
            let mut checks = Checks::default();
            let mut plan = Plan::new(Some(&mut checks));
            plan.space = Some(space(disk, memory, false));
            plan.add(&engine, 9, ListKind::Block, custom("name.test"))
                .unwrap();
            let result = plan.add(&engine, 0, ListKind::Custom, custom("other.test"));
            if let Some(message) = error {
                assert!(result.unwrap_err().to_string().contains(message));
            } else {
                result.unwrap();
            }
            assert!(plan.is_empty());
            assert!(engine.stats().unwrap().is_empty());
            assert_eq!(checks.lists.len(), if error.is_some() { 1 } else { 2 });
        }
    }

    #[test]
    fn memory_counts_aliases_and_tmpfs_blocks() {
        let aliases = b"0.0.0.0 a b c d e f g h\n";
        let index = estimated_memory(aliases.as_slice()).unwrap();
        assert!(index >= 8 * 8);
        let bytes = aliases.len() as u64;
        space(4096, index, false)
            .reserve(bytes, aliases.as_slice())
            .unwrap();
        assert!(
            space(4096, index - 1, false)
                .reserve(bytes, aliases.as_slice())
                .is_err()
        );
        assert!(
            space(4096, 4096 + index - 1, true)
                .reserve(bytes, aliases.as_slice())
                .is_err()
        );
        space(4096, 4096 + index, true)
            .reserve(bytes, aliases.as_slice())
            .unwrap();
        let small = estimated_memory(b"/pattern/\n".as_slice()).unwrap();
        let large = estimated_memory(b"/^x[ab]{0,500}z$/\n".as_slice()).unwrap();
        assert!(small > index && small < 256 * 1024 && large > small);
        assert!(estimated_memory(b"||ads*.test^\n".as_slice()).unwrap() > index);
        let mut disk = space(4096, u64::MAX, false);
        let mut data = b"not read".as_slice();
        disk.reserve(data.len() as u64, &mut data).unwrap();
        assert_eq!(disk.scratch, 0);
        assert_eq!(data, b"not read");
    }

    #[test]
    fn cgroup_accounts_for_tmpfs_and_visible_parents() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let child = root.join("daemon");
        fs::create_dir(&child).unwrap();
        let groups = "0::/daemon\n";
        assert_eq!(available_ram(root, groups, 800).unwrap(), 800);
        fs::write(child.join("memory.max"), "max\n").unwrap();
        fs::write(root.join("memory.max"), "1000\n").unwrap();
        fs::write(root.join("memory.current"), "900\n").unwrap();
        fs::write(root.join("memory.stat"), "file 700\nshmem 500\n").unwrap();
        assert_eq!(available_ram(root, groups, 800).unwrap(), 300);
        assert_eq!(available_ram(root, groups, 200).unwrap(), 200);
        fs::write(child.join("memory.max"), "800").unwrap();
        fs::write(child.join("memory.current"), "810").unwrap();
        fs::write(child.join("memory.stat"), "file 440\nshmem 440\n").unwrap();
        assert_eq!(available_ram(root, groups, 800).unwrap(), 0);
    }

    #[test]
    fn changing_inputs_fail_before_publication() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("input");
        assert!(Input::open(dir.path()).is_err());
        let live = Engine::open(dir.path()).unwrap();
        live.replace(1, ListKind::Block, b"old.test".as_slice())
            .unwrap();
        live.replace(2, ListKind::Block, b"keep.test".as_slice())
            .unwrap();
        let stats = live.stats().unwrap();
        for changed in ["short.test", "much-longer-than-expected.test"] {
            fs::write(&file, "expected.test").unwrap();
            let next = live.fork().unwrap();
            let mut plan = Plan::default();
            plan.add(&next, 1, ListKind::Block, custom("new.test"))
                .unwrap();
            plan.add(&next, 2, ListKind::Block, Input::open(&file).unwrap())
                .unwrap();
            fs::write(&file, changed).unwrap();
            let err = plan.install(next).err().unwrap();
            assert!(err.to_string().contains("filter 2"));
            assert_eq!(live.stats().unwrap(), stats);
        }
    }
}
