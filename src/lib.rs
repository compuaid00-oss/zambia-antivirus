//! Signature scanner, quarantine store, and real-time watch loop.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

/// Bytes read from the start of a file during one scan.
pub const MAX_SCAN: u64 = 8 * 1024 * 1024;

const QUIET: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Move a matching file into the quarantine store.
    Quarantine,
    /// Log the match and leave the file in place.
    Report,
}

#[derive(Debug, Clone)]
pub struct WatchOptions {
    pub paths: Vec<PathBuf>,
    pub action: Action,
    pub block: bool,
    pub allow_root: bool,
    pub stop: Arc<AtomicBool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub signature_id: String,
    pub signature_name: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Record {
    pub id: String,
    pub original_path: String,
    pub signature_id: String,
    pub signature_name: String,
    pub sha256: String,
    pub quarantined_at: String,
    pub size: u64,
}

#[derive(Debug, Default, Clone)]
pub struct ScanReport {
    pub files: u64,
    pub threats: u64,
    pub errors: u64,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub path: PathBuf,
    pub verdict: Verdict,
    pub quarantined: bool,
}

enum Pattern {
    Sha256(String),
    Contains(Vec<u8>),
}

struct Signature {
    id: String,
    name: String,
    pattern: Pattern,
}

pub struct Engine {
    quarantine: Quarantine,
    signatures: Vec<Signature>,
    max_pattern: usize,
}

pub struct Quarantine {
    dir: PathBuf,
    index_path: PathBuf,
    records: Vec<Record>,
}

#[derive(Deserialize)]
struct SigFile {
    #[serde(default)]
    sha256: Vec<ShaRow>,
    #[serde(default)]
    contains_hex: Vec<HexRow>,
}

#[derive(Deserialize)]
struct ShaRow {
    id: String,
    name: String,
    hash: String,
}

#[derive(Deserialize)]
struct HexRow {
    id: String,
    name: String,
    hex: String,
}

pub fn data_dir() -> PathBuf {
    if let Ok(p) = std::env::var("ZAV_DATA") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    if running_as_root() {
        return PathBuf::from("/var/lib/zav");
    }
    directories::ProjectDirs::from("com", "ZambiaAntivirus", "zav")
        .map(|p| p.data_local_dir().to_path_buf())
        .unwrap_or_else(|| std::env::temp_dir().join("zav"))
}

pub fn signatures_path() -> PathBuf {
    if let Ok(p) = std::env::var("ZAV_SIGNATURES") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    directories::ProjectDirs::from("com", "ZambiaAntivirus", "zav")
        .map(|p| p.config_dir().join("signatures.json"))
        .unwrap_or_else(|| PathBuf::from("signatures.json"))
}

pub fn default_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(dirs) = directories::UserDirs::new() {
        for path in [dirs.download_dir(), dirs.desktop_dir(), dirs.document_dir()]
            .into_iter()
            .flatten()
        {
            if path.is_dir() {
                out.push(path.to_path_buf());
            }
        }
    }
    let temp = std::env::temp_dir();
    if temp.is_dir() {
        out.push(temp);
    }
    out
}

pub fn ensure_safe(path: &Path, allow_root: bool) -> Result<()> {
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !allow_root && is_fs_root(&canon) {
        bail!(
            "refusing to watch {}. Pass --allow-root only if you really want the whole drive.",
            canon.display()
        );
    }
    Ok(())
}

impl Engine {
    pub fn new(quarantine: Quarantine) -> Result<Self> {
        let mut signatures = builtin_signatures();
        signatures.extend(load_user_signatures(&signatures)?);
        Ok(Self::with_signatures(quarantine, signatures))
    }

    pub(crate) fn with_signatures(quarantine: Quarantine, signatures: Vec<Signature>) -> Self {
        let max_pattern = signatures
            .iter()
            .filter_map(|sig| match &sig.pattern {
                Pattern::Contains(bytes) => Some(bytes.len()),
                Pattern::Sha256(_) => None,
            })
            .max()
            .unwrap_or(1);
        Self {
            quarantine,
            signatures,
            max_pattern,
        }
    }

    pub fn signature_count(&self) -> usize {
        self.signatures.len()
    }

    pub fn quarantine_dir(&self) -> &Path {
        &self.quarantine.dir
    }

    pub fn quarantine_list(&mut self) -> Result<Vec<Record>> {
        self.quarantine.list()
    }

    pub fn restore(&mut self, id: &str) -> Result<Record> {
        self.quarantine.restore(id)
    }

    pub fn delete_quarantined(&mut self, id: &str) -> Result<Record> {
        self.quarantine.delete(id)
    }

    pub fn act_on_file(&mut self, path: &Path, action: Action) -> Result<Option<Finding>> {
        if self.quarantine.contains(path) || is_virtual(path) {
            return Ok(None);
        }
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(_) => return Ok(None),
        };
        if !meta.file_type().is_file() {
            return Ok(None);
        }
        let file = match File::open(path) {
            Ok(file) => file,
            Err(err) => {
                tracing::debug!("cannot read {}: {err}", path.display());
                return Ok(None);
            }
        };
        let (verdict, _) = self.inspect_reader(file, 64 * 1024, MAX_SCAN)?;
        let Some(verdict) = verdict else {
            return Ok(None);
        };
        self.apply(path, meta.len(), verdict, action)
    }

    pub fn act_on_bytes(
        &mut self,
        path: &Path,
        bytes: &[u8],
        complete: bool,
        size: u64,
        action: Action,
    ) -> Result<Option<Finding>> {
        if self.quarantine.contains(path) || is_virtual(path) {
            return Ok(None);
        }
        let Some(verdict) = self.inspect_bytes(bytes, complete)? else {
            return Ok(None);
        };
        self.apply(path, size, verdict, action)
    }

    pub fn scan_tree(&mut self, root: &Path, action: Action) -> Result<ScanReport> {
        let mut report = ScanReport::default();
        let mut stack = vec![root.to_path_buf()];
        while let Some(path) = stack.pop() {
            if self.stop_scan_early(&path) {
                continue;
            }
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(_) => {
                    report.errors += 1;
                    continue;
                }
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                match fs::read_dir(&path) {
                    Ok(entries) => {
                        for entry in entries.flatten() {
                            stack.push(entry.path());
                        }
                    }
                    Err(_) => report.errors += 1,
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            report.files += 1;
            match self.act_on_file(&path, action) {
                Ok(Some(finding)) => {
                    report.threats += 1;
                    if report.findings.len() < 1000 {
                        report.findings.push(finding);
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    report.errors += 1;
                    warn!("scan {}: {err:#}", path.display());
                }
            }
        }
        Ok(report)
    }

    fn stop_scan_early(&self, path: &Path) -> bool {
        self.quarantine.contains(path) || is_virtual(path)
    }

    fn apply(
        &mut self,
        path: &Path,
        size: u64,
        verdict: Verdict,
        action: Action,
    ) -> Result<Option<Finding>> {
        warn!(
            "threat {} {} {}",
            verdict.signature_name,
            verdict.sha256,
            path.display()
        );
        if action == Action::Report {
            return Ok(Some(Finding {
                path: path.to_path_buf(),
                verdict,
                quarantined: false,
            }));
        }
        let record = self.quarantine.isolate(path, &verdict, size)?;
        append_detection(&self.quarantine.dir, &record)?;
        Ok(Some(Finding {
            path: path.to_path_buf(),
            verdict,
            quarantined: true,
        }))
    }

    fn inspect_bytes(&self, bytes: &[u8], complete: bool) -> Result<Option<Verdict>> {
        let (verdict, _) = self.inspect_reader(io::Cursor::new(bytes), 64 * 1024, u64::MAX)?;
        if !complete {
            if let Some(verdict) = &verdict {
                if !self.signature_is_contains(&verdict.signature_id) {
                    return Ok(None);
                }
            }
        }
        Ok(verdict)
    }

    pub(crate) fn inspect_reader<R: Read>(
        &self,
        mut reader: R,
        chunk_size: usize,
        max_bytes: u64,
    ) -> Result<(Option<Verdict>, bool)> {
        let mut hasher = Sha256::new();
        let mut carry = Vec::<u8>::new();
        let mut total = 0u64;
        let mut found: Option<usize> = None;
        let chunk_size = chunk_size.max(1);
        let mut buf = vec![0u8; chunk_size];
        loop {
            if total >= max_bytes {
                let mut probe = [0u8; 1];
                let extra = reader.read(&mut probe)?;
                let truncated = extra > 0;
                let hash = hasher.finalize();
                return Ok((self.finish_verdict(found, &hash, truncated), truncated));
            }
            let want = ((max_bytes - total) as usize).min(buf.len());
            let n = reader.read(&mut buf[..want])?;
            if n == 0 {
                let hash = hasher.finalize();
                return Ok((self.finish_verdict(found, &hash, false), false));
            }
            hasher.update(&buf[..n]);
            total += n as u64;
            if found.is_none() {
                let mut window = Vec::with_capacity(carry.len() + n);
                window.extend_from_slice(&carry);
                window.extend_from_slice(&buf[..n]);
                found = self.match_contains_at(&window);
                let keep = self.max_pattern.saturating_sub(1);
                if window.len() > keep {
                    carry = window[window.len() - keep..].to_vec();
                } else {
                    carry = window;
                }
            }
        }
    }

    fn finish_verdict(
        &self,
        found: Option<usize>,
        hash: &[u8],
        truncated: bool,
    ) -> Option<Verdict> {
        let sha256 = hex::encode(hash);
        if let Some(index) = found {
            return Some(self.verdict_at(index, sha256));
        }
        if truncated {
            return None;
        }
        self.match_sha_at(&sha256)
            .map(|index| self.verdict_at(index, sha256))
    }

    fn verdict_at(&self, index: usize, sha256: String) -> Verdict {
        let sig = &self.signatures[index];
        Verdict {
            signature_id: sig.id.clone(),
            signature_name: sig.name.clone(),
            sha256,
        }
    }

    fn match_contains_at(&self, data: &[u8]) -> Option<usize> {
        self.signatures.iter().position(|sig| match &sig.pattern {
            Pattern::Contains(pattern) if !pattern.is_empty() && pattern.len() <= data.len() => {
                data.windows(pattern.len()).any(|window| window == pattern)
            }
            _ => false,
        })
    }

    fn match_sha_at(&self, hash: &str) -> Option<usize> {
        self.signatures.iter().position(|sig| match &sig.pattern {
            Pattern::Sha256(expected) => expected == hash,
            Pattern::Contains(_) => false,
        })
    }

    fn signature_is_contains(&self, id: &str) -> bool {
        self.signatures
            .iter()
            .any(|sig| sig.id == id && matches!(sig.pattern, Pattern::Contains(_)))
    }
}

impl Quarantine {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir).with_context(|| format!("create quarantine {}", dir.display()))?;
        restrict_dir(&dir)?;
        let dir = fs::canonicalize(&dir).unwrap_or(dir);
        let index_path = dir.join("index.json");
        let records = if index_path.exists() {
            let text = fs::read_to_string(&index_path)?;
            if text.trim().is_empty() {
                Vec::new()
            } else {
                serde_json::from_str(&text).context("quarantine index is corrupt")?
            }
        } else {
            Vec::new()
        };
        Ok(Self {
            dir,
            index_path,
            records,
        })
    }

    pub fn contains(&self, path: &Path) -> bool {
        path.starts_with(&self.dir)
    }

    pub fn list(&mut self) -> Result<Vec<Record>> {
        let _lock = self.lock()?;
        self.reload()?;
        Ok(self.records.clone())
    }

    pub fn isolate(&mut self, path: &Path, verdict: &Verdict, size: u64) -> Result<Record> {
        let _lock = self.lock()?;
        self.reload()?;
        let id = unique_id(&verdict.sha256, &self.records);
        let payload = self.dir.join(format!("{id}.bin"));
        move_file(path, &payload).with_context(|| format!("quarantine {}", path.display()))?;
        restrict_file(&payload)?;
        let record = Record {
            id,
            original_path: path.display().to_string(),
            signature_id: verdict.signature_id.clone(),
            signature_name: verdict.signature_name.clone(),
            sha256: verdict.sha256.clone(),
            quarantined_at: now_rfc3339(),
            size,
        };
        self.records.push(record.clone());
        self.save()?;
        info!("quarantined {} as {}", path.display(), record.id);
        Ok(record)
    }

    pub fn restore(&mut self, id: &str) -> Result<Record> {
        let _lock = self.lock()?;
        self.reload()?;
        let pos = self
            .records
            .iter()
            .position(|record| record.id == id)
            .ok_or_else(|| anyhow!("no quarantined file with id {id}"))?;
        let record = self.records[pos].clone();
        let dest = PathBuf::from(&record.original_path);
        if dest.exists() {
            bail!("{} already exists; not restoring over it", dest.display());
        }
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        move_file(&self.payload(&record.id), &dest)?;
        self.records.remove(pos);
        self.save()?;
        Ok(record)
    }

    pub fn delete(&mut self, id: &str) -> Result<Record> {
        let _lock = self.lock()?;
        self.reload()?;
        let pos = self
            .records
            .iter()
            .position(|record| record.id == id)
            .ok_or_else(|| anyhow!("no quarantined file with id {id}"))?;
        let record = self.records.remove(pos);
        let payload = self.payload(&record.id);
        if payload.exists() {
            fs::remove_file(&payload)?;
        }
        self.save()?;
        Ok(record)
    }

    fn payload(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.bin"))
    }

    fn lock(&self) -> Result<File> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(self.dir.join("index.lock"))?;
        file.lock_exclusive()?;
        Ok(file)
    }

    fn reload(&mut self) -> Result<()> {
        if !self.index_path.exists() {
            self.records.clear();
            return Ok(());
        }
        let text = fs::read_to_string(&self.index_path)?;
        self.records = if text.trim().is_empty() {
            Vec::new()
        } else {
            serde_json::from_str(&text)?
        };
        Ok(())
    }

    fn save(&self) -> Result<()> {
        let text = serde_json::to_string_pretty(&self.records)?;
        let tmp = self.dir.join("index.json.tmp");
        fs::write(&tmp, text)?;
        fs::rename(&tmp, &self.index_path)?;
        Ok(())
    }
}

struct InstanceLock {
    // Held open so the watch lock stays acquired until this process exits.
    _file: File,
}

impl InstanceLock {
    fn acquire(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)?;
        let path = dir.join("watch.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&path)?;
        file.try_lock_exclusive().map_err(|_| {
            anyhow!(
                "real-time protection is already running (lock {})",
                path.display()
            )
        })?;
        let _ = file.set_len(0);
        use std::io::Write;
        let mut file = file;
        writeln!(file, "{}", std::process::id())?;
        Ok(Self { _file: file })
    }
}

pub fn watch(engine: &mut Engine, options: &WatchOptions) -> Result<()> {
    let _instance = InstanceLock::acquire(&data_dir())?;
    watch_inner(engine, options)
}

pub(crate) fn watch_inner(engine: &mut Engine, options: &WatchOptions) -> Result<()> {
    if options.paths.is_empty() {
        bail!("no directories to watch");
    }
    for path in &options.paths {
        ensure_safe(path, options.allow_root)?;
        if !path.exists() {
            bail!("path does not exist: {}", path.display());
        }
    }
    #[cfg(target_os = "linux")]
    if options.block {
        match fanotify::run(engine, options)? {
            fanotify::WatchEnd::Stopped => return Ok(()),
            fanotify::WatchEnd::Fallback(message) => warn!("{message}"),
        }
    }
    #[cfg(not(target_os = "linux"))]
    if options.block {
        warn!("open-blocking needs Linux fanotify; this system quarantines as soon as a file is written");
    }
    notify_loop(engine, options)
}

fn notify_loop(engine: &mut Engine, options: &WatchOptions) -> Result<()> {
    use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};

    let (tx, rx) = std::sync::mpsc::channel();
    let mut watcher: RecommendedWatcher = notify::recommended_watcher(move |result| {
        let _ = tx.send(result);
    })?;
    for path in &options.paths {
        watcher
            .watch(path, RecursiveMode::Recursive)
            .with_context(|| format!("watch {}", path.display()))?;
        info!("watching {}", path.display());
    }
    info!("real-time protection is on (quarantine on write)");
    let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
    loop {
        if options.stop.load(Ordering::SeqCst) {
            break;
        }
        match rx.recv_timeout(QUIET) {
            Ok(Ok(event)) => {
                if matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                    for path in event.paths {
                        pending.insert(path, Instant::now());
                    }
                }
            }
            Ok(Err(err)) => warn!("watch: {err}"),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
        let now = Instant::now();
        let ready: Vec<PathBuf> = pending
            .iter()
            .filter(|(_, seen)| now.duration_since(**seen) >= QUIET)
            .map(|(path, _)| path.clone())
            .collect();
        for path in ready {
            pending.remove(&path);
            if let Err(err) = engine.act_on_file(&path, options.action) {
                warn!("{}: {err:#}", path.display());
            }
        }
    }
    Ok(())
}

fn builtin_signatures() -> Vec<Signature> {
    let eicar = eicar_bytes();
    let mut hasher = Sha256::new();
    hasher.update(&eicar);
    let hash = hex::encode(hasher.finalize());
    vec![
        Signature {
            id: "eicar-test".into(),
            name: "EICAR-Test-File".into(),
            pattern: Pattern::Contains(eicar),
        },
        Signature {
            id: "eicar-sha256".into(),
            name: "EICAR-Test-File".into(),
            pattern: Pattern::Sha256(hash),
        },
    ]
}

/// Standard EICAR test payload, split so the source file is not one contiguous sample.
pub fn eicar_bytes() -> Vec<u8> {
    let mut bytes = Vec::with_capacity(68);
    bytes.extend_from_slice(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$");
    bytes.extend_from_slice(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
    bytes
}

fn load_user_signatures(builtin: &[Signature]) -> Result<Vec<Signature>> {
    let path = signatures_path();
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text =
        fs::read_to_string(&path).with_context(|| format!("read signatures {}", path.display()))?;
    parse_signatures(&text, builtin).with_context(|| format!("parse {}", path.display()))
}

fn parse_signatures(text: &str, builtin: &[Signature]) -> Result<Vec<Signature>> {
    let file: SigFile = serde_json::from_str(text).context("signatures file must be JSON")?;
    let mut out = Vec::new();
    let mut ids: Vec<String> = builtin.iter().map(|sig| sig.id.clone()).collect();
    for row in file.sha256 {
        check_id(&row.id, &ids)?;
        let hash = row.hash.trim().to_ascii_lowercase();
        let raw = hex::decode(&hash).context("sha256 must be hex")?;
        if raw.len() != 32 {
            bail!("sha256 {} must be 32 bytes", row.id);
        }
        if row.name.trim().is_empty() {
            bail!("signature {} needs a name", row.id);
        }
        ids.push(row.id.clone());
        out.push(Signature {
            id: row.id,
            name: row.name,
            pattern: Pattern::Sha256(hash),
        });
    }
    for row in file.contains_hex {
        check_id(&row.id, &ids)?;
        let raw = hex::decode(row.hex.trim()).context("contains_hex must be hex")?;
        if raw.len() < 16 {
            bail!(
                "pattern {} is too short; custom byte patterns must be at least 16 bytes",
                row.id
            );
        }
        if row.name.trim().is_empty() {
            bail!("signature {} needs a name", row.id);
        }
        ids.push(row.id.clone());
        out.push(Signature {
            id: row.id,
            name: row.name,
            pattern: Pattern::Contains(raw),
        });
    }
    Ok(out)
}

fn check_id(id: &str, existing: &[String]) -> Result<()> {
    if id.trim().is_empty() || id.len() > 64 {
        bail!("signature id must be 1 to 64 characters");
    }
    if existing.iter().any(|known| known == id) {
        bail!("duplicate signature id {id}");
    }
    Ok(())
}

fn append_detection(dir: &Path, record: &Record) -> Result<()> {
    let path = dir.join("detections.log");
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    use std::io::Write;
    writeln!(
        file,
        "{} quarantine {} {} {} {}",
        record.quarantined_at, record.id, record.signature_id, record.sha256, record.original_path
    )?;
    Ok(())
}

fn move_file(from: &Path, to: &Path) -> io::Result<()> {
    if let Some(parent) = to.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut last = None;
    for attempt in 0..5 {
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(err) => {
                if fs::copy(from, to).is_ok() && fs::remove_file(from).is_ok() {
                    return Ok(());
                }
                last = Some(err);
                std::thread::sleep(Duration::from_millis(40 * (attempt + 1)));
            }
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("move failed")))
}

fn restrict_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn restrict_file(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn unique_id(sha256: &str, records: &[Record]) -> String {
    let prefix: String = sha256.chars().take(12).collect();
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut id = format!("{secs}-{prefix}");
    let mut n = 1u32;
    while records.iter().any(|record| record.id == id) {
        id = format!("{secs}-{prefix}-{n}");
        n += 1;
    }
    id
}

fn now_rfc3339() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn is_fs_root(path: &Path) -> bool {
    let comps: Vec<Component> = path.components().collect();
    match comps.as_slice() {
        [Component::RootDir] => true,
        [Component::Prefix(_)] => true,
        [Component::Prefix(_), Component::RootDir] => true,
        _ => false,
    }
}

fn is_virtual(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        let text = path.to_string_lossy();
        return text.starts_with("/proc")
            || text.starts_with("/sys")
            || text.starts_with("/dev")
            || text.starts_with("/run");
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        false
    }
}

fn running_as_root() -> bool {
    #[cfg(target_os = "linux")]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
mod fanotify;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread;

    fn workspace() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("zav-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn engine_at(dir: &Path) -> Engine {
        let quarantine = Quarantine::open(dir.join("q")).unwrap();
        Engine::with_signatures(quarantine, builtin_signatures())
    }

    #[test]
    fn eicar_is_the_standard_68_byte_sample() {
        let bytes = eicar_bytes();
        assert_eq!(bytes.len(), 68);
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        assert_eq!(
            hex::encode(hasher.finalize()),
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        );
    }

    #[test]
    fn clean_file_is_left_alone_and_eicar_is_quarantined() {
        let root = workspace();
        let mut engine = engine_at(&root);
        let clean = root.join("notes.txt");
        fs::write(&clean, b"hello from zambia").unwrap();
        assert!(engine
            .act_on_file(&clean, Action::Quarantine)
            .unwrap()
            .is_none());
        assert!(clean.exists());

        let bad = root.join("sample.com");
        fs::write(&bad, eicar_bytes()).unwrap();
        let finding = engine
            .act_on_file(&bad, Action::Quarantine)
            .unwrap()
            .expect("eicar");
        assert!(finding.quarantined);
        assert!(!bad.exists());
        assert_eq!(finding.verdict.signature_id, "eicar-test");
        let listed = engine.quarantine_list().unwrap();
        assert_eq!(listed.len(), 1);
        let restored = engine.restore(&listed[0].id).unwrap();
        assert_eq!(restored.original_path, bad.display().to_string());
        assert!(bad.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pattern_can_span_read_chunks() {
        let marker = b"ZAMBIA-ANTIVIRUS-MARKER";
        let mut bytes = vec![b'a'; 20];
        bytes.extend_from_slice(marker);
        let quarantine = Quarantine::open(workspace().join("q")).unwrap();
        let engine = Engine::with_signatures(
            quarantine,
            vec![Signature {
                id: "marker".into(),
                name: "Marker".into(),
                pattern: Pattern::Contains(marker.to_vec()),
            }],
        );
        let (verdict, truncated) = engine
            .inspect_reader(io::Cursor::new(bytes), 7, u64::MAX)
            .unwrap();
        assert!(!truncated);
        assert_eq!(verdict.unwrap().signature_id, "marker");
    }

    #[test]
    fn short_custom_pattern_is_rejected() {
        let message = match parse_signatures(
            r#"{"contains_hex":[{"id":"x","name":"X","hex":"0011"}]}"#,
            &builtin_signatures(),
        ) {
            Err(err) => err.to_string(),
            Ok(_) => panic!("short pattern should be rejected"),
        };
        assert!(message.contains("too short"), "{message}");
    }

    #[test]
    fn realtime_watch_quarantines_a_new_file() {
        let root = workspace();
        let inbox = root.join("inbox");
        fs::create_dir_all(&inbox).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let data = root.clone();
        let flag = stop.clone();
        let (started, started_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut engine = engine_at(&data);
            let _ = started.send(());
            let options = WatchOptions {
                paths: vec![inbox],
                action: Action::Quarantine,
                block: false,
                allow_root: false,
                stop: flag,
            };
            watch_inner(&mut engine, &options)
        });
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        thread::sleep(Duration::from_millis(400));
        let sample = root.join("inbox").join("sample.com");
        fs::write(&sample, eicar_bytes()).unwrap();
        let mut quarantined = false;
        for _ in 0..60 {
            let mut engine = engine_at(&root);
            if engine.quarantine_list().unwrap().len() == 1 {
                quarantined = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        stop.store(true, Ordering::SeqCst);
        worker.join().unwrap().unwrap();
        assert!(quarantined, "watcher did not quarantine the new file");
        assert!(!sample.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fanotify_denies_a_different_process() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let root = workspace();
        let inbox = root.join("blocked");
        fs::create_dir_all(&inbox).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let data = root.clone();
        let (tx, rx) = mpsc::channel::<Result<(), String>>();
        let worker = thread::spawn(move || {
            let mut engine = engine_at(&data);
            let options = WatchOptions {
                paths: vec![inbox],
                action: Action::Quarantine,
                block: true,
                allow_root: false,
                stop: flag,
            };
            let end = fanotify::run(&mut engine, &options);
            let _ = tx.send(match end {
                Ok(fanotify::WatchEnd::Fallback(msg)) => Err(msg),
                Ok(fanotify::WatchEnd::Stopped) => Ok(()),
                Err(err) => Err(format!("{err:#}")),
            });
        });
        thread::sleep(Duration::from_millis(400));
        if let Ok(Err(msg)) = rx.try_recv() {
            stop.store(true, Ordering::SeqCst);
            let _ = worker.join();
            eprintln!("fanotify skipped: {msg}");
            let _ = fs::remove_dir_all(&root);
            return;
        }
        let sample = root.join("blocked").join("sample.com");
        fs::write(&sample, eicar_bytes()).unwrap();
        let mut denied = false;
        for _ in 0..20 {
            if !sample.exists() {
                denied = true;
                break;
            }
            let output = match std::process::Command::new("cat").arg(&sample).output() {
                Ok(output) => output,
                Err(_) => break,
            };
            if !output.status.success() || !sample.exists() {
                denied = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let mut held = false;
        for _ in 0..20 {
            if engine_at(&root).quarantine_list().unwrap().len() == 1 {
                held = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        stop.store(true, Ordering::SeqCst);
        let _ = worker.join();
        assert!(held, "fanotify did not quarantine the test file");
        assert!(denied, "another process was allowed to read the test file");
        let _ = fs::remove_dir_all(&root);
    }
}
