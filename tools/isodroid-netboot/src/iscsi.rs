//! Minimal iSCSI target that exposes the served folder as LUNs:
//! ISOs as read-only CD-ROMs and, optionally, one or more `.img`
//! files as writable direct-access disks.
//!
//! Why: a PE image booted with wimboot only gets its WIM. The external
//! tool packages (HotPE's HotProgMods and friends) stay inside the ISO,
//! so the PE desktop comes up with half its tools missing. With this
//! target the user opens the iSCSI initiator inside the PE, quick
//! connects to the phone's address, and the ISO appears as a CD drive
//! with the tools on it. A writable disk LUN gives that PE somewhere
//! persistent to write (a data / scratch / install-target disk).
//!
//! One target, one LUN per file: the initiator's quick connect
//! discovers the target by address alone, and a single connection
//! mounts every LUN at once. The app writes www/iscsi.map, one line
//! per LUN, TAB-separated, LF-terminated:
//!
//! ```text
//! <lun>\tcd\t<file name>     read-only CD-ROM, 2048-byte sectors
//! <lun>\tdisk\t<file name>   writable disk, 512-byte sectors (.img)
//! <lun>\t<file name>         legacy form, same as `cd`
//! ```
//!
//! `<lun>` is decimal 0-255, unique (the first line for a LUN wins).
//! `<file name>` is a plain file name in the served folder (usually a
//! symlink the app staged): no `/`, no `\\`, no TAB/CR/LF, not `.` or
//! `..`. A `disk` name must end in `.img` (any case) so an ISO can
//! never become writable by a map typo, and the file must hold at
//! least one whole 512-byte sector (a trailing partial sector is not
//! exposed). The map is re-read for every login and every command, so
//! refreshing the menu takes effect without a restart, the same way
//! wimboot.map works for the HTTP server.
//!
//! Many machines at once: MaxConnections=1 is per *session* (one TCP
//! connection per session, no MCS), never a limit on how many
//! sessions/machines may connect. Each connection runs on its own
//! thread with its own StatSN/CmdSN/TSIH state, so the same CD LUN
//! can be read by every machine concurrently. A writable disk is
//! different: two filesystems writing one image corrupt it, so a
//! disk LUN is claimed exclusively by the first normal session that
//! logs in (or rescans with REPORT LUNS) and is hidden from every
//! other session -- not in REPORT LUNS, INQUIRY says "no device" --
//! until that session disconnects. The claim also takes an flock on
//! the image, so a second daemon process cannot hand it out either.
//! Per-image reader/writer locks additionally serialise writes
//! against reads and SYNCHRONIZE CACHE inside this process.
//!
//! Scope: no authentication (the LAN the PXE server already serves;
//! that now includes a writable disk, so only enable one on a LAN
//! the user trusts), no digests, ErrorRecoveryLevel 0, one
//! outstanding R2T per task. Negotiation keeps InitialR2T=Yes and
//! ImmediateData=No, so writes are solicited with R2T; unsolicited /
//! immediate data is nevertheless accepted and assembled if an
//! initiator sends it. Commands on one connection are handled in
//! order; the initiator may pipeline them, and PDUs that arrive
//! while a write is collecting Data-Out are queued, not dropped.
//! The socket binds the advertised PXE address only, not every
//! interface.

use crate::net::resolve;
use crate::Job;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::Duration;

/// The one target this server offers.
pub const TARGET_NAME: &str = "iqn.2026-12.isodroid:iso";
/// A CD-ROM sector.
const SECTOR: u64 = 2048;
/// A writable-disk sector.
const DISK_SECTOR: u64 = 512;
/// Hard cap on simultaneous TCP connections (sessions). Each one is
/// a thread; past this, new connections are accepted and closed at
/// once with a log line, so a scan or a stuck initiator cannot pile
/// up threads on the phone. 32 machines is far past PXE-room use.
const MAX_CONNECTIONS: usize = 32;
/// The largest data segment we accept or advertise. Reads are split
/// into segments of at most the initiator's MaxRecvDataSegmentLength.
const MAX_SEGMENT: u32 = 256 * 1024;
/// Login and text PDUs are small; anything bigger is not for us.
const MAX_PDU_DATA: usize = 1024 * 1024;

// Initiator opcodes.
const OP_NOP_OUT: u8 = 0x00;
const OP_SCSI_CMD: u8 = 0x01;
const OP_TASK_MGMT: u8 = 0x02;
const OP_LOGIN_REQ: u8 = 0x03;
const OP_TEXT_REQ: u8 = 0x04;
const OP_DATA_OUT: u8 = 0x05;
const OP_LOGOUT_REQ: u8 = 0x06;
// Target opcodes.
const OP_NOP_IN: u8 = 0x20;
const OP_SCSI_RSP: u8 = 0x21;
const OP_TASK_MGMT_RSP: u8 = 0x22;
const OP_LOGIN_RSP: u8 = 0x23;
const OP_TEXT_RSP: u8 = 0x24;
const OP_DATA_IN: u8 = 0x25;
const OP_LOGOUT_RSP: u8 = 0x26;
const OP_R2T: u8 = 0x31;
const OP_REJECT: u8 = 0x3f;

const FLAG_FINAL: u8 = 0x80;
const FLAG_IMMEDIATE: u8 = 0x40;

/// Session ids handed out to normal sessions.
static NEXT_TSIH: AtomicU16 = AtomicU16::new(1);

/// What a LUN is: an ISO served read-only, or an `.img` served as a
/// writable disk.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LunKind {
    Cd,
    Disk,
}

/// One file exposed as a LUN.
#[derive(Clone)]
struct Lun {
    number: u32,
    kind: LunKind,
    name: String,
    path: PathBuf,
    size: u64,
}

impl Lun {
    fn sector_size(&self) -> u64 {
        match self.kind {
            LunKind::Cd => SECTOR,
            LunKind::Disk => DISK_SECTOR,
        }
    }

    fn writable(&self) -> bool {
        self.kind == LunKind::Disk
    }

    /// Whole sectors in the image. A CD's trailing partial sector
    /// still counts and is served zero-padded; a disk's trailing
    /// partial sector is not exposed at all, so no write can ever
    /// land half in the file and half past its end.
    fn sectors(&self) -> u64 {
        match self.kind {
            LunKind::Cd => self.size.div_ceil(SECTOR),
            LunKind::Disk => self.size / DISK_SECTOR,
        }
    }

    /// Short kind tag for log lines: `cd,ro` or `disk,rw`.
    fn label(&self) -> &'static str {
        match self.kind {
            LunKind::Cd => "cd,ro",
            LunKind::Disk => "disk,rw",
        }
    }
}

/// One parsed iscsi.map line, before the file is stat'ed.
#[derive(Debug, PartialEq, Eq)]
struct MapEntry {
    number: u32,
    kind: LunKind,
    name: String,
}

/// Parses iscsi.map text (see the module docs for the format).
/// Malformed lines are skipped, never fatal: one bad line must not
/// take the good LUNs down with it. The first line for a LUN wins.
fn parse_map(map: &str) -> Vec<MapEntry> {
    let mut entries: Vec<MapEntry> = Vec::new();
    for line in map.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let (number_text, kind, name) = match fields.as_slice() {
            // Legacy two-field form: an ISO, read-only.
            [number, name] => (*number, LunKind::Cd, *name),
            [number, kind, name] => {
                let kind = match kind.trim() {
                    "cd" => LunKind::Cd,
                    "disk" => LunKind::Disk,
                    _ => continue,
                };
                (*number, kind, *name)
            }
            _ => continue,
        };
        let number: u32 = match number_text.trim().parse() {
            Ok(number) if number < 256 => number,
            _ => continue,
        };
        // A plain file name of the served folder, never a path. The
        // app stages symlinks there; the link target is its choice.
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.len() > 255
            || name.contains('/')
            || name.contains('\\')
            || name.chars().any(|c| c.is_control())
        {
            continue;
        }
        // Only an .img may be writable, so a map typo cannot turn
        // an ISO (or a loader) into a disk the PE formats.
        if kind == LunKind::Disk
            && !(name.len() > 4
                && name.as_bytes()[name.len() - 4..].eq_ignore_ascii_case(b".img"))
        {
            continue;
        }
        if entries.iter().any(|entry| entry.number == number) {
            continue;
        }
        entries.push(MapEntry {
            number,
            kind,
            name: name.to_string(),
        });
    }
    entries.sort_by_key(|entry| entry.number);
    entries
}

/// Reads www/iscsi.map. A missing or unreadable map means no LUNs; the
/// target still answers discovery so the initiator shows it.
fn load_luns(www_dir: &str) -> Vec<Lun> {
    let map = match std::fs::read_to_string(std::path::Path::new(www_dir).join("iscsi.map")) {
        Ok(map) => map,
        Err(_) => return Vec::new(),
    };
    let mut luns = Vec::new();
    for entry in parse_map(&map) {
        let path = match resolve(www_dir, &entry.name) {
            Some(path) => path,
            None => continue,
        };
        let size = match std::fs::metadata(&path) {
            Ok(meta) if meta.is_file() && meta.len() > 0 => meta.len(),
            _ => continue,
        };
        if entry.kind == LunKind::Disk && size < DISK_SECTOR {
            continue;
        }
        // A disk's identity for claiming and locking is the real
        // file behind the staged symlink, so two names (or two
        // LUNs) pointing at one image still collide. CDs are
        // immutable and shared, their staged path is fine and
        // keeps the per-command reload cheap.
        let path = if entry.kind == LunKind::Disk {
            std::fs::canonicalize(&path).unwrap_or(path)
        } else {
            path
        };
        luns.push(Lun {
            number: entry.number,
            kind: entry.kind,
            name: entry.name,
            path,
            size,
        });
    }
    luns
}

// ---- Cross-session state: TSIHs, disk claims, per-image locks ----

/// Who holds a writable disk LUN, plus the flock'ed image handle
/// that keeps a second daemon process from handing it out too.
struct Claim {
    tsih: u16,
    initiator: String,
    peer: String,
    number: u32,
    name: String,
    _file: File,
}

/// A live session, for ownership logs. Fields are read when a
/// claim is denied / a session is released in logs; keep them
/// even where the compiler sees no read yet.
#[allow(dead_code)]
struct SessionInfo {
    initiator: String,
    peer: String,
    discovery: bool,
    /// ISID from the login request: with the initiator name and
    /// peer IP it identifies a session reinstatement (the Windows
    /// iBFT takeover logging in over the connection iPXE left).
    isid: [u8; 6],
    /// Clone of the connection socket, so a reinstating login can
    /// close the stale connection it replaces.
    shutdown: Option<TcpStream>,
}

/// Everything sessions share. Held only for map edits and the
/// non-blocking claim open/flock, never across network I/O.
#[derive(Default)]
struct Registry {
    sessions: HashMap<u16, SessionInfo>,
    /// Writable-disk claims, by canonical image path.
    claims: HashMap<PathBuf, Claim>,
    /// Per-image reader/writer locks, by canonical image path.
    /// Entries are kept for the daemon's life: one per distinct
    /// disk image ever served, a handful at most.
    locks: HashMap<PathBuf, Arc<RwLock<()>>>,
}

fn registry() -> &'static Mutex<Registry> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(Registry::default()))
}

/// Locks the registry, recovering from poison instead of panicking:
/// with panic=abort a panic here would kill every session, and the
/// maps stay structurally sound even if a holder panicked.
fn lock_registry() -> std::sync::MutexGuard<'static, Registry> {
    registry()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Hands out a TSIH no live session uses. The counter wraps at
/// 65535; skipping in-use values (instead of the old bare fetch_add,
/// which could reissue a live TSIH after wrap and could produce 0)
/// keeps every session's id unique and nonzero. With at most
/// MAX_CONNECTIONS sessions this cannot run dry in practice.
fn allocate_tsih(info: SessionInfo) -> Option<(u16, Vec<(u16, Vec<(u32, String)>)>)> {
    let mut reg = lock_registry();
    // Session reinstatement: a normal login with the same
    // initiator name, ISID and peer IP as a live session replaces
    // it (RFC 7143 session reinstatement). This is exactly the
    // iPXE -> Windows iBFT takeover: iPXE's connection is left
    // half-open when wimboot starts, then Windows logs in again
    // from the same machine. Close the stale connection and drop
    // its disk claims so the takeover is not refused (the old
    // code rejected any nonzero-TSIH login with 02/06 and never
    // reinstated, leaving Windows retrying forever) and does not
    // lose the writable disk to its own previous incarnation.
    // Peer IP (not port) is part of the match so two machines
    // that happen to share a default initiator name/ISID do not
    // kick each other off.
    let peer_ip = info.peer.rsplit_once(':').map(|(ip, _)| ip.to_string());
    let mut reinstated = Vec::new();
    if !info.discovery {
        let stale: Vec<u16> = reg
            .sessions
            .iter()
            .filter(|(_, old)| {
                !old.discovery
                    && old.initiator == info.initiator
                    && old.isid == info.isid
                    && old.peer.rsplit_once(':').map(|(ip, _)| ip.to_string()) == peer_ip
            })
            .map(|(tsih, _)| *tsih)
            .collect();
        for tsih in stale {
            if let Some(old) = reg.sessions.remove(&tsih) {
                if let Some(stream) = old.shutdown {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                }
            }
            let mut released = Vec::new();
            reg.claims.retain(|_, claim| {
                if claim.tsih == tsih {
                    released.push((claim.number, claim.name.clone()));
                    false
                } else {
                    true
                }
            });
            reinstated.push((tsih, released));
        }
    }
    for _ in 0..=u16::MAX {
        let candidate = NEXT_TSIH.fetch_add(1, Ordering::Relaxed);
        if candidate == 0 || reg.sessions.contains_key(&candidate) {
            continue;
        }
        reg.sessions.insert(candidate, info);
        return Some((candidate, reinstated));
    }
    None
}

/// Drops a session and every disk claim it held, returning the
/// released (LUN, name) pairs for logging. Called on logout, clean
/// close and drop alike, so a disk is never wedged by a dead PE
/// past its connection actually ending.
fn release_session(tsih: u16) -> Vec<(u32, String)> {
    if tsih == 0 {
        return Vec::new();
    }
    let mut reg = lock_registry();
    reg.sessions.remove(&tsih);
    let mut released = Vec::new();
    reg.claims.retain(|_, claim| {
        if claim.tsih == tsih {
            released.push((claim.number, claim.name.clone()));
            false
        } else {
            true
        }
    });
    released
}

/// The per-image lock serialising disk reads (shared) against
/// writes and cache syncs (exclusive) inside this process.
fn file_lock(path: &PathBuf) -> Arc<RwLock<()>> {
    let mut reg = lock_registry();
    reg.locks
        .entry(path.clone())
        .or_insert_with(|| Arc::new(RwLock::new(())))
        .clone()
}

enum ClaimOutcome {
    /// This session holds the disk now (or already did).
    Claimed,
    /// Another live session holds it: hide the LUN from this one.
    HeldBy { tsih: u16, initiator: String, peer: String },
    /// The image cannot be opened read/write or is flock'ed by
    /// another process: hide the LUN rather than offer a disk
    /// whose writes would fail.
    Unavailable(String),
}

/// Tries to claim a writable disk for one session. The image is
/// opened read/write and flock'ed exclusively (non-blocking) for
/// the claim's whole life.
fn try_claim(tsih: u16, initiator: &str, peer: &str, lun: &Lun) -> ClaimOutcome {
    let mut reg = lock_registry();
    if let Some(claim) = reg.claims.get(&lun.path) {
        if claim.tsih == tsih {
            return ClaimOutcome::Claimed;
        }
        return ClaimOutcome::HeldBy {
            tsih: claim.tsih,
            initiator: claim.initiator.clone(),
            peer: claim.peer.clone(),
        };
    }
    let file = match OpenOptions::new().read(true).write(true).open(&lun.path) {
        Ok(file) => file,
        Err(err) => return ClaimOutcome::Unavailable(format!("open {}: {err}", lun.name)),
    };
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        // SAFETY: the fd is owned by `file` and stays open in the
        // claim; flock only records the lock against it.
        let locked = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if locked != 0 {
            return ClaimOutcome::Unavailable(format!(
                "{} is locked by another process",
                lun.name
            ));
        }
    }
    reg.claims.insert(
        lun.path.clone(),
        Claim {
            tsih,
            initiator: initiator.to_string(),
            peer: peer.to_string(),
            number: lun.number,
            name: lun.name.clone(),
            _file: file,
        },
    );
    ClaimOutcome::Claimed
}

/// Live TCP connections, for MAX_CONNECTIONS.
static ACTIVE_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);

struct ConnectionGuard;

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        ACTIVE_CONNECTIONS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Serves the iSCSI target on the advertised PXE address. One
/// thread per connection, capped at MAX_CONNECTIONS; sessions are
/// fully independent, so many machines share the CD LUNs at once.
pub fn serve(job: Job) {
    let listener = match TcpListener::bind((job.ip.as_str(), job.iscsi_port)) {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("iscsi: bind {}:{} failed: {err}", job.ip, job.iscsi_port);
            return;
        }
    };
    let luns = load_luns(&job.www_dir);
    let disks = luns.iter().filter(|lun| lun.writable()).count();
    println!(
        "iscsi: target {TARGET_NAME} on {}:{} with {} lun(s) ({} cd,ro, {} disk,rw), max {MAX_CONNECTIONS} connections",
        job.ip,
        job.iscsi_port,
        luns.len(),
        luns.len() - disks,
        disks
    );
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(_) => continue,
        };
        let peer = stream
            .peer_addr()
            .map(|addr| addr.to_string())
            .unwrap_or_else(|_| "?".to_string());
        if ACTIVE_CONNECTIONS.fetch_add(1, Ordering::Relaxed) >= MAX_CONNECTIONS {
            ACTIVE_CONNECTIONS.fetch_sub(1, Ordering::Relaxed);
            eprintln!(
                "iscsi: refusing {peer}: {MAX_CONNECTIONS} connections already active"
            );
            // Dropping the stream closes it: the initiator sees a
            // refused session instead of hanging in a backlog.
            drop(stream);
            continue;
        }
        let guard = ConnectionGuard;
        let shared = job.clone();
        let spawned = thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                // Held for the connection's life; dropped (and the
                // count decremented) however the thread ends.
                let _guard = guard;
                match handle(stream, &shared, &peer) {
                    Ok(()) => eprintln!("iscsi: {peer} disconnected"),
                    Err(err) => eprintln!("iscsi: {peer} dropped: {err}"),
                }
            });
        if spawned.is_err() {
            eprintln!("iscsi: cannot start a thread for the client");
        }
    }
}

/// One PDU as read from the wire.
struct Pdu {
    header: [u8; 48],
    data: Vec<u8>,
    /// CmdSN already folded into ExpCmdSN. Set for PDUs queued
    /// while a write collected Data-Out, so dispatch does not
    /// count them twice.
    noted: bool,
}

impl Pdu {
    fn opcode(&self) -> u8 {
        self.header[0] & 0x3f
    }
    fn immediate(&self) -> bool {
        self.header[0] & FLAG_IMMEDIATE != 0
    }
    fn itt(&self) -> u32 {
        be32(&self.header, 16)
    }
    fn cmd_sn(&self) -> u32 {
        be32(&self.header, 24)
    }
    /// The LUN of a SCSI or text PDU. Only the single-level form
    /// (method 0, LUN in the second byte) is produced by Windows.
    fn lun(&self) -> u32 {
        if self.header[8] == 0 {
            u32::from(self.header[9])
        } else {
            u32::from(self.header[9]) | (u32::from(self.header[8] & 0x3f) << 8)
        }
    }
}

fn be16(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn put16(header: &mut [u8; 48], at: usize, value: u16) {
    header[at..at + 2].copy_from_slice(&value.to_be_bytes());
}

fn put32(header: &mut [u8; 48], at: usize, value: u32) {
    header[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

/// Reads one PDU. Ok(None) is a clean close by the initiator.
fn read_pdu(reader: &mut TcpStream) -> io::Result<Option<Pdu>> {
    let mut header = [0u8; 48];
    match reader.read_exact(&mut header) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    // Additional header segments are skipped; nothing we accept uses
    // them (no digests, no extended CDB).
    let ahs = usize::from(header[4]) * 4;
    if ahs > 0 {
        let mut skip = vec![0u8; ahs];
        reader.read_exact(&mut skip)?;
    }
    let length = (usize::from(header[5]) << 16)
        | (usize::from(header[6]) << 8)
        | usize::from(header[7]);
    if length > MAX_PDU_DATA {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("iscsi data segment of {length} bytes is too large"),
        ));
    }
    let mut data = vec![0u8; length];
    reader.read_exact(&mut data)?;
    let padding = (4 - length % 4) % 4;
    if padding > 0 {
        let mut skip = [0u8; 3];
        reader.read_exact(&mut skip[..padding])?;
    }
    Ok(Some(Pdu {
        header,
        data,
        noted: false,
    }))
}

/// Writes one PDU, padding the data segment to a multiple of four.
fn write_pdu(writer: &mut TcpStream, header: &mut [u8; 48], data: &[u8]) -> io::Result<()> {
    let length = data.len();
    header[5] = (length >> 16) as u8;
    header[6] = (length >> 8) as u8;
    header[7] = length as u8;
    writer.write_all(header)?;
    writer.write_all(data)?;
    let padding = (4 - length % 4) % 4;
    if padding > 0 {
        writer.write_all(&[0u8; 3][..padding])?;
    }
    writer.flush()
}

/// Parses a text data segment of key=value pairs separated by NUL.
fn parse_text(data: &[u8]) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for part in data.split(|byte| *byte == 0) {
        if part.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(part);
        if let Some((key, value)) = text.split_once('=') {
            pairs.push((key.to_string(), value.to_string()));
        }
    }
    pairs
}

fn text_value<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value.as_str())
}

fn build_text(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (key, value) in pairs {
        out.extend_from_slice(key.as_bytes());
        out.push(b'=');
        out.extend_from_slice(value.as_bytes());
        out.push(0);
    }
    out
}

/// The state of one connection.
struct Session {
    /// Next StatSN to hand out. Login responses consume one too.
    stat_sn: u32,
    /// Next CmdSN expected from the initiator.
    exp_cmd_sn: u32,
    /// The initiator's MaxRecvDataSegmentLength: our Data-In segments
    /// must not be bigger than this.
    max_recv: u32,
    discovery: bool,
    /// TSIH assigned in the final login response (zero before that,
    /// and never zero afterwards -- discovery sessions included).
    tsih: u16,
    /// Login requests seen on this connection, for logging and for
    /// the first-response TargetPortalGroupTag.
    login_count: u32,
    full_feature: bool,
    logged_in: bool,
    initiator: String,
    /// Remote address, for logs and claim ownership.
    peer: String,
    /// PDUs read while a write was collecting Data-Out (pipelined
    /// commands, NOPs, a logout): dispatched in wire order once
    /// the write finishes, never dropped.
    pending: VecDeque<Pdu>,
    /// Canonical paths of writable disks this session holds.
    claimed: HashSet<PathBuf>,
    /// Disks this session was denied, path -> holder TSIH (0 when
    /// unavailable), so the warning logs once per holder instead
    /// of on every REPORT LUNS rescan.
    denied: HashMap<PathBuf, u16>,
    /// Disks whose first WRITE this session already logged.
    write_logged: HashSet<PathBuf>,
    /// Next target transfer tag for R2T PDUs.
    next_ttt: u32,
    /// Negotiated write parameters (see login()).
    max_burst: u32,
    first_burst: u32,
    /// ISID / requested TSIH from the login request, for
    /// reinstatement matching and logging.
    isid: [u8; 6],
    requested_tsih: u16,
    /// SCSI commands seen, and per-opcode (count, check-condition
    /// count) statistics printed at session end. Opening a volume
    /// is a long command sequence; the stats plus the detailed
    /// early/non-read logging show where it stopped.
    scsi_total: u32,
    scsi_stats: std::collections::HashMap<u8, (u64, u64)>,
    /// Socket clone registered at login for reinstatement shutdown.
    shutdown: Option<TcpStream>,
}

impl Session {
    fn new(peer: &str) -> Session {
        Session {
            stat_sn: 0,
            exp_cmd_sn: 0,
            // The default before negotiation.
            max_recv: 8192,
            discovery: false,
            tsih: 0,
            login_count: 0,
            full_feature: false,
            logged_in: false,
            initiator: String::new(),
            peer: peer.to_string(),
            pending: VecDeque::new(),
            claimed: HashSet::new(),
            denied: HashMap::new(),
            write_logged: HashSet::new(),
            next_ttt: 1,
            // RFC defaults until login negotiation says otherwise.
            max_burst: MAX_SEGMENT,
            first_burst: 64 * 1024,
            isid: [0; 6],
            requested_tsih: 0,
            scsi_total: 0,
            scsi_stats: std::collections::HashMap::new(),
            shutdown: None,
        }
    }

    /// Next R2T target transfer tag: nonzero, never all-ones
    /// (that value marks unsolicited Data-Out).
    fn next_ttt(&mut self) -> u32 {
        let value = self.next_ttt;
        self.next_ttt = self.next_ttt.wrapping_add(1);
        if self.next_ttt == 0 || self.next_ttt == 0xffff_ffff {
            self.next_ttt = 1;
        }
        value
    }

    /// Takes the next StatSN for a response that carries status.
    fn next_stat_sn(&mut self) -> u32 {
        let value = self.stat_sn;
        self.stat_sn = self.stat_sn.wrapping_add(1);
        value
    }

    /// The command window we advertise: plenty for a CD-ROM, small
    /// enough that a stuck initiator notices.
    fn max_cmd_sn(&self) -> u32 {
        self.exp_cmd_sn.wrapping_add(31)
    }

    /// Folds a received CmdSN into ExpCmdSN. Immediate commands do
    /// not advance the window, their CmdSN is the expected one.
    fn note_cmd_sn(&mut self, pdu: &Pdu) {
        let cmd_sn = pdu.cmd_sn();
        if pdu.immediate() {
            if cmd_sn.wrapping_sub(self.exp_cmd_sn) < 0x8000_0000 {
                self.exp_cmd_sn = cmd_sn;
            }
        } else {
            let next = cmd_sn.wrapping_add(1);
            if next.wrapping_sub(self.exp_cmd_sn) < 0x8000_0000 {
                self.exp_cmd_sn = next;
            }
        }
    }

    /// Fills the sequence fields every target response carries:
    /// StatSN at 24, ExpCmdSN at 28, MaxCmdSN at 32.
    fn stamp(&mut self, header: &mut [u8; 48], consume_stat: bool) {
        let stat = if consume_stat {
            self.next_stat_sn()
        } else {
            self.stat_sn
        };
        put32(header, 24, stat);
        put32(header, 28, self.exp_cmd_sn);
        put32(header, 32, self.max_cmd_sn());
    }
}

/// Claims a writable disk for this session if it can, logging the
/// claim and any denial (once per holder). Returns whether this
/// session holds the disk afterwards.
fn session_claim(session: &mut Session, lun: &Lun) -> bool {
    if session.claimed.contains(&lun.path) {
        return true;
    }
    let initiator = if session.initiator.is_empty() {
        "?"
    } else {
        session.initiator.as_str()
    };
    match try_claim(session.tsih, initiator, &session.peer, lun) {
        ClaimOutcome::Claimed => {
            session.claimed.insert(lun.path.clone());
            session.denied.remove(&lun.path);
            eprintln!(
                "iscsi: writable lun {} ({}, disk,rw) claimed by tsih={} initiator={} peer={}",
                lun.number, lun.name, session.tsih, initiator, session.peer
            );
            true
        }
        ClaimOutcome::HeldBy { tsih, initiator: holder, peer } => {
            if session.denied.get(&lun.path) != Some(&tsih) {
                session.denied.insert(lun.path.clone(), tsih);
                eprintln!(
                    "iscsi: WARNING writable lun {} ({}, disk,rw) already held by tsih={} initiator={} peer={}; hiding it from tsih={} peer={} (two writers would corrupt the image)",
                    lun.number, lun.name, tsih, holder, peer, session.tsih, session.peer
                );
            }
            false
        }
        ClaimOutcome::Unavailable(reason) => {
            if session.denied.get(&lun.path) != Some(&0) {
                session.denied.insert(lun.path.clone(), 0);
                eprintln!(
                    "iscsi: WARNING writable lun {} ({}, disk,rw) unavailable: {reason}; hiding it from tsih={} peer={}",
                    lun.number, lun.name, session.tsih, session.peer
                );
            }
            false
        }
    }
}

/// The LUNs this session may see right now. CD LUNs are shared by
/// every session. A disk LUN is visible only to its claiming
/// session; claim attempts happen at login, on REPORT LUNS
/// (`claim_all`, so a rescan after the holder leaves picks the
/// disk up) and on direct access to that LUN. A disk added to the
/// map mid-session is claimed the same way.
fn visible_luns(
    job: &Job,
    session: &mut Session,
    claim_all: bool,
    claim_lun: Option<u32>,
) -> Vec<Lun> {
    let mut visible = Vec::new();
    for lun in load_luns(&job.www_dir) {
        match lun.kind {
            LunKind::Cd => visible.push(lun),
            LunKind::Disk => {
                if session.claimed.contains(&lun.path) {
                    visible.push(lun);
                } else if !session.discovery
                    && session.full_feature
                    && (claim_all || claim_lun == Some(lun.number))
                    && session_claim(session, &lun)
                {
                    visible.push(lun);
                }
                // Otherwise hidden: not reported, INQUIRY to it
                // answers "no device", exactly like an absent LUN.
            }
        }
    }
    visible
}

/// Answers a NOP-Out that wants a reply (ITT not all-ones),
/// echoing its ping data.
fn answer_nop(writer: &mut TcpStream, session: &mut Session, pdu: &Pdu) -> io::Result<()> {
    if pdu.itt() == 0xffff_ffff {
        return Ok(());
    }
    let mut header = [0u8; 48];
    header[0] = OP_NOP_IN;
    header[1] = FLAG_FINAL;
    header[8..16].copy_from_slice(&pdu.header[8..16]);
    put32(&mut header, 16, pdu.itt());
    put32(&mut header, 20, 0xffff_ffff);
    session.stamp(&mut header, true);
    write_pdu(writer, &mut header, &pdu.data)
}

/// Handles one initiator connection until it logs out or drops,
/// releasing its TSIH and disk claims however it ends.
fn handle(stream: TcpStream, job: &Job, peer: &str) -> io::Result<()> {
    let mut session = Session::new(peer);
    session.shutdown = stream.try_clone().ok();
    let result = handle_inner(stream, job, &mut session);
    eprintln!(
        "iscsi: session ended peer={} initiator={} tsih={} discovery={} full_feature={} logins={} scsi_commands={} result={}",
        session.peer,
        if session.initiator.is_empty() { "?" } else { &session.initiator },
        session.tsih,
        session.discovery,
        session.full_feature,
        session.login_count,
        session.scsi_total,
        match &result {
            Ok(()) => "clean".to_string(),
            Err(err) => format!("error: {err}"),
        }
    );
    if !session.scsi_stats.is_empty() {
        let mut stats: Vec<_> = session.scsi_stats.iter().collect();
        stats.sort_by_key(|(opcode, _)| **opcode);
        let summary: Vec<String> = stats
            .iter()
            .map(|(opcode, (count, checks))| {
                if *checks > 0 {
                    format!("{opcode:#04x}x{count}({checks} check)")
                } else {
                    format!("{opcode:#04x}x{count}")
                }
            })
            .collect();
        eprintln!(
            "iscsi: scsi stats peer={} tsih={} {}",
            session.peer,
            session.tsih,
            summary.join(" ")
        );
    }
    for (number, name) in release_session(session.tsih) {
        eprintln!(
            "iscsi: writable lun {number} ({name}, disk,rw) released by tsih={} peer={}",
            session.tsih, session.peer
        );
    }
    result
}

fn handle_inner(stream: TcpStream, job: &Job, session: &mut Session) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    // A PE sitting in a menu must not hold the connection forever,
    // but a slow tool load is fine: ten idle minutes is the limit.
    // The same timeout bounds a write whose Data-Out stalls: the
    // connection drops, the disk claim is released, and the
    // partial write stays partial (writes are not atomic).
    let _ = stream.set_read_timeout(Some(Duration::from_secs(600)));
    let mut reader = stream.try_clone()?;
    let mut writer = stream;
    loop {
        // PDUs queued during a write dispatch first, in wire order.
        let pdu = match session.pending.pop_front() {
            Some(pdu) => pdu,
            None => match read_pdu(&mut reader)? {
                Some(pdu) => pdu,
                None => return Ok(()),
            },
        };
        // Data-Out carries ExpStatSN where other PDUs carry CmdSN;
        // it never advances the command window.
        if !pdu.noted && pdu.opcode() != OP_DATA_OUT {
            session.note_cmd_sn(&pdu);
        }
        match pdu.opcode() {
            OP_LOGIN_REQ => {
                if session.full_feature {
                    // A second login on a live session is a protocol
                    // error (adding a connection is MCS, which
                    // MaxConnections=1 rules out).
                    eprintln!(
                        "iscsi: login request on full-feature session tsih={} peer={}; closing",
                        session.tsih, session.peer
                    );
                    return Ok(());
                }
                if !login(&mut writer, job, session, &pdu)? {
                    return Ok(());
                }
            }
            OP_TEXT_REQ => {
                text(&mut writer, job, session, &pdu)?;
            }
            OP_NOP_OUT => {
                answer_nop(&mut writer, session, &pdu)?;
            }
            OP_SCSI_CMD => {
                if !session.full_feature || session.discovery {
                    reject(&mut writer, session, &pdu, 0x03)?;
                    continue;
                }
                scsi(&mut reader, &mut writer, job, session, &pdu)?;
            }
            OP_TASK_MGMT => {
                // Commands run to completion in order here, so an
                // abort/reset always finds its task already
                // finished (a write in progress queues this PDU
                // until its data is in).
                let mut header = [0u8; 48];
                header[0] = OP_TASK_MGMT_RSP;
                header[1] = FLAG_FINAL;
                header[2] = 0x00; // function complete
                put32(&mut header, 16, pdu.itt());
                session.stamp(&mut header, true);
                write_pdu(&mut writer, &mut header, &[])?;
            }
            OP_LOGOUT_REQ => {
                let mut header = [0u8; 48];
                header[0] = OP_LOGOUT_RSP;
                header[1] = FLAG_FINAL;
                header[2] = 0x00; // connection closed normally
                put32(&mut header, 16, pdu.itt());
                session.stamp(&mut header, true);
                // Time2Wait and Time2Retain stay zero: reconnect at once.
                write_pdu(&mut writer, &mut header, &[])?;
                eprintln!(
                    "iscsi: logout tsih={} peer={}",
                    session.tsih, session.peer
                );
                return Ok(());
            }
            OP_DATA_OUT => {
                // Stray Data-Out: no write is collecting it (a
                // write consumes its own, solicited or unsolicited,
                // before returning here). The segment is already
                // consumed; reject the PDU and keep the session.
                reject(&mut writer, session, &pdu, 0x03)?;
            }
            _ => {
                reject(&mut writer, session, &pdu, 0x09)?;
            }
        }
    }
}

/// Sends a Reject PDU carrying the offending header.
fn reject(
    writer: &mut TcpStream,
    session: &mut Session,
    pdu: &Pdu,
    reason: u8,
) -> io::Result<()> {
    let mut header = [0u8; 48];
    header[0] = OP_REJECT;
    header[1] = FLAG_FINAL;
    header[2] = reason;
    put32(&mut header, 16, 0xffff_ffff);
    session.stamp(&mut header, true);
    eprintln!(
        "iscsi: reject opcode={:#04x} reason={:#04x} cmd_sn={}",
        pdu.opcode(),
        reason,
        pdu.cmd_sn()
    );
    write_pdu(writer, &mut header, &pdu.header)
}

/// One login exchange. Returns false when the login failed and the
/// connection has to close.
fn login(
    writer: &mut TcpStream,
    job: &Job,
    session: &mut Session,
    pdu: &Pdu,
) -> io::Result<bool> {
    // CmdSN was folded into ExpCmdSN by the dispatcher: the first
    // Login Request of the leading connection has I=0 and consumes
    // its CmdSN; later login requests are immediate and carry the
    // next CmdSN without consuming it. ExpCmdSN in the response
    // must acknowledge accordingly, or a strict initiator
    // (Windows) drops the session.
    session.login_count += 1;
    session.isid.copy_from_slice(&pdu.header[8..14]);
    session.requested_tsih = be16(&pdu.header, 14);
    let flags = pdu.header[1];
    let transit = flags & 0x80 != 0;
    let current_stage = (flags >> 2) & 0x03;
    let next_stage = flags & 0x03;
    let pairs = parse_text(&pdu.data);

    if let Some(name) = text_value(&pairs, "InitiatorName") {
        session.initiator = name.to_string();
    }
    if let Some(kind) = text_value(&pairs, "SessionType") {
        session.discovery = kind.eq_ignore_ascii_case("Discovery");
    }
    let mut status_class = 0u8;
    let mut status_detail = 0u8;
    if !session.discovery {
        if let Some(target) = text_value(&pairs, "TargetName") {
            if !target.eq_ignore_ascii_case(TARGET_NAME) {
                // Initiator error: target not found.
                status_class = 0x02;
                status_detail = 0x03;
            }
        }
    }
    // A nonzero TSIH in a login request is a reinstatement /
    // add-connection attempt. MaxConnections=1 rules MCS out, but
    // refusing it (02/06, the old behaviour) breaks the Windows
    // iBFT takeover, which may present the TSIH/ISID iPXE left
    // behind. Accept it as a reinstating login: allocate_tsih
    // closes the stale same-initiator/ISID/peer session and this
    // connection becomes the session with a fresh TSIH.
    if session.requested_tsih != 0 {
        eprintln!(
            "iscsi: login with requested tsih={} from peer={} initiator={} (reinstatement; accepting as new session)",
            session.requested_tsih, session.peer, session.initiator
        );
    }
    if let Some(auth) = text_value(&pairs, "AuthMethod") {
        if !auth
            .split(',')
            .any(|method| method.trim().eq_ignore_ascii_case("None"))
        {
            // Initiator error: authentication failure. Only None
            // is on offer (trusted-LAN scope, see module docs).
            status_class = 0x02;
            status_detail = 0x01;
        }
    }
    if let Some(value) = text_value(&pairs, "MaxRecvDataSegmentLength") {
        if let Ok(parsed) = value.trim().parse::<u32>() {
            session.max_recv = parsed.clamp(512, 16 * 1024 * 1024);
        }
    }

    // Answer the keys of the stage the initiator is in. Declarative
    // keys (InitiatorName, SessionType, TargetName) are not echoed.
    let mut answer: Vec<(String, String)> = Vec::new();
    if current_stage == 0 {
        if text_value(&pairs, "AuthMethod").is_some() {
            answer.push(("AuthMethod".to_string(), "None".to_string()));
        }
        if text_value(&pairs, "HeaderDigest").is_some() {
            answer.push(("HeaderDigest".to_string(), "None".to_string()));
        }
        if text_value(&pairs, "DataDigest").is_some() {
            answer.push(("DataDigest".to_string(), "None".to_string()));
        }
    } else {
        // Operational negotiation. Only answer keys the initiator
        // offered: a T=1 login response must not contain key=value
        // pairs that may require a response, and Windows treats
        // unoffered negotiation keys in the final response as a
        // target error. Declarative keys (our own
        // MaxRecvDataSegmentLength, TargetAlias) may always be sent.
        let offered = |key: &str| text_value(&pairs, key).is_some();
        let num = |key: &str, cap: u32| {
            text_value(&pairs, key)
                .and_then(|v| v.trim().parse::<u32>().ok())
                .map(|v| v.min(cap))
                .unwrap_or(cap)
        };
        // MaxConnections=1 is per session: this connection is the
        // session's only one. It says nothing about how many
        // sessions (machines) may be logged in at once; each gets
        // its own thread, TSIH and sequence state.
        if offered("MaxConnections") {
            answer.push(("MaxConnections".to_string(), "1".to_string()));
        }
        // InitialR2T=Yes (the OR negotiation result whenever we
        // say Yes) and ImmediateData=No (the AND result): the
        // initiator waits for R2T before sending write data, so
        // a write's flow is fully target-paced and a refused
        // write (read-only LUN, out of range) never has data in
        // flight to drain. Unsolicited/immediate data is still
        // assembled if an initiator sends it anyway.
        if offered("InitialR2T") {
            answer.push(("InitialR2T".to_string(), "Yes".to_string()));
        }
        if offered("ImmediateData") {
            answer.push(("ImmediateData".to_string(), "No".to_string()));
        }
        if offered("MaxBurstLength") {
            // Also the cap on one R2T's DesiredDataTransferLength.
            session.max_burst = num("MaxBurstLength", MAX_SEGMENT).clamp(512, MAX_SEGMENT);
            answer.push(("MaxBurstLength".to_string(), session.max_burst.to_string()));
        }
        if offered("FirstBurstLength") {
            session.first_burst = num("FirstBurstLength", 64 * 1024).clamp(512, 64 * 1024);
            answer.push(("FirstBurstLength".to_string(), session.first_burst.to_string()));
        }
        if offered("MaxOutstandingR2T") {
            answer.push(("MaxOutstandingR2T".to_string(), "1".to_string()));
        }
        if offered("DataPDUInOrder") {
            answer.push(("DataPDUInOrder".to_string(), "Yes".to_string()));
        }
        if offered("DataSequenceInOrder") {
            answer.push(("DataSequenceInOrder".to_string(), "Yes".to_string()));
        }
        if offered("DefaultTime2Wait") {
            answer.push(("DefaultTime2Wait".to_string(), "2".to_string()));
        }
        if offered("DefaultTime2Retain") {
            answer.push(("DefaultTime2Retain".to_string(), "20".to_string()));
        }
        if offered("ErrorRecoveryLevel") {
            answer.push(("ErrorRecoveryLevel".to_string(), "0".to_string()));
        }
        // Our own receive limit, the initiator sizes its PDUs by it.
        answer.push(("MaxRecvDataSegmentLength".to_string(), MAX_SEGMENT.to_string()));
        answer.push(("TargetAlias".to_string(), "ISOdroid".to_string()));
    }
    // Answer every other offered key explicitly. Silently ignoring
    // a negotiation key leaves a strict initiator (Windows) to
    // guess the result; it may drop the session and retry, which
    // is indistinguishable from a target error in its UI.
    // Obsolete marker keys get their RFC 7143 answers (No/Reject,
    // never NotUnderstood); anything else unknown gets
    // NotUnderstood. Declarative and known keys are not repeated.
    const KNOWN_KEYS: &[&str] = &[
        "InitiatorName", "InitiatorAlias", "SessionType", "TargetName",
        "TargetAlias", "TargetPortalGroupTag", "AuthMethod",
        "HeaderDigest", "DataDigest", "MaxConnections", "InitialR2T",
        "ImmediateData", "MaxBurstLength", "FirstBurstLength",
        "MaxOutstandingR2T", "DataPDUInOrder", "DataSequenceInOrder",
        "DefaultTime2Wait", "DefaultTime2Retain", "ErrorRecoveryLevel",
        "MaxRecvDataSegmentLength",
    ];
    for (key, _) in &pairs {
        if KNOWN_KEYS.iter().any(|known| known.eq_ignore_ascii_case(key))
            || answer.iter().any(|(name, _)| name.eq_ignore_ascii_case(key))
        {
            continue;
        }
        let value = if key.eq_ignore_ascii_case("OFMarker")
            || key.eq_ignore_ascii_case("IFMarker")
        {
            "No"
        } else if key.eq_ignore_ascii_case("OFMarkInt")
            || key.eq_ignore_ascii_case("IFMarkInt")
        {
            "Reject"
        } else {
            "NotUnderstood"
        };
        answer.push((key.clone(), value.to_string()));
    }
    // The portal group serving this login, in the first response.
    // Required when TargetName was given; harmless and expected by
    // Windows quick connect in discovery too.
    if session.login_count == 1 && status_class == 0 {
        answer.push(("TargetPortalGroupTag".to_string(), "1".to_string()));
    }
    let answer_refs: Vec<(&str, &str)> = answer
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let data = if status_class == 0 {
        build_text(&answer_refs)
    } else {
        Vec::new()
    };

    let mut header = [0u8; 48];
    header[0] = OP_LOGIN_RSP;
    let mut response_flags = (current_stage << 2) & 0x0c;
    if transit && status_class == 0 {
        response_flags |= 0x80 | (next_stage & 0x03);
    } else {
        response_flags |= current_stage & 0x03;
    }
    header[1] = response_flags;
    // Version-max and version-active: iSCSI version 0.
    header[2] = 0;
    header[3] = 0;
    // ISID comes back as sent. TSIH stays zero until the final
    // login response, where it must be nonzero -- for discovery
    // sessions too, or Windows reports a target error and never
    // sends SendTargets.
    header[8..14].copy_from_slice(&pdu.header[8..14]);
    if transit && next_stage == 3 && status_class == 0 && session.tsih == 0 {
        match allocate_tsih(SessionInfo {
            initiator: session.initiator.clone(),
            peer: session.peer.clone(),
            discovery: session.discovery,
            isid: session.isid,
            shutdown: session.shutdown.as_ref().and_then(|s| s.try_clone().ok()),
        }) {
            Some((tsih, reinstated)) => {
                session.tsih = tsih;
                for (old_tsih, released) in reinstated {
                    eprintln!(
                        "iscsi: session reinstated peer={} initiator={} old_tsih={} new_tsih={} released_claims={:?}",
                        session.peer, session.initiator, old_tsih, tsih, released
                    );
                }
            }
            None => {
                // Target error: no TSIH free. Unreachable under
                // MAX_CONNECTIONS, but never hand out 0 or a
                // duplicate.
                status_class = 0x03;
                status_detail = 0x00;
                header[1] = (current_stage << 2) & 0x0c | (current_stage & 0x03);
            }
        }
    }
    put16(&mut header, 14, session.tsih);
    put32(&mut header, 16, pdu.itt());
    session.stamp(&mut header, true);
    header[36] = status_class;
    header[37] = status_detail;
    eprintln!(
        "iscsi: login #{} peer={} initiator={} isid={:02x?} requested_tsih={} csg={} nsg={} transit={} imm={} cmd_sn={} exp_cmd_sn={} stat_sn={} tsih={} discovery={} keys=[{}] answer=[{}] status={}/{}",
        session.login_count,
        session.peer,
        session.initiator,
        session.isid,
        session.requested_tsih,
        current_stage,
        next_stage,
        transit,
        pdu.immediate(),
        pdu.cmd_sn(),
        session.exp_cmd_sn,
        be32(&header, 24),
        session.tsih,
        session.discovery,
        pairs.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(","),
        answer.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(","),
        status_class,
        status_detail
    );
    let data = if status_class == 0 { data } else { Vec::new() };
    write_pdu(writer, &mut header, &data)?;

    if status_class != 0 {
        eprintln!(
            "iscsi: login refused peer={} initiator={} requested_tsih={} (class {status_class} detail {status_detail})",
            session.peer, session.initiator, session.requested_tsih
        );
        return Ok(false);
    }
    if transit && next_stage == 3 {
        session.full_feature = true;
        if !session.logged_in {
            session.logged_in = true;
            let initiator = if session.initiator.is_empty() {
                "?".to_string()
            } else {
                session.initiator.clone()
            };
            if session.discovery {
                eprintln!(
                    "iscsi: discovery login from {initiator} peer={} tsih={}",
                    session.peer, session.tsih
                );
            } else {
                // Claim writable disks now, before REPORT LUNS, so
                // the first machine in owns the disk and later
                // machines simply never see it. CDs stay shared.
                let luns = visible_luns(job, session, true, None);
                let writable: Vec<String> = luns
                    .iter()
                    .filter(|lun| lun.writable())
                    .map(|lun| format!("{}={} (disk,rw)", lun.number, lun.name))
                    .collect();
                eprintln!(
                    "iscsi: {initiator} connected to {TARGET_NAME} peer={} tsih={} active_connections={}, {} visible lun(s): {}{}",
                    session.peer,
                    session.tsih,
                    ACTIVE_CONNECTIONS.load(Ordering::Relaxed),
                    luns.len(),
                    luns.iter()
                        .map(|lun| format!("{}={} ({})", lun.number, lun.name, lun.label()))
                        .collect::<Vec<_>>()
                        .join(", "),
                    if writable.is_empty() {
                        String::new()
                    } else {
                        format!("; writable disk(s) held: {}", writable.join(", "))
                    }
                );
            }
        }
    }
    Ok(true)
}

/// Text request: SendTargets discovery, anything else gets an empty
/// final answer.
fn text(
    writer: &mut TcpStream,
    job: &Job,
    session: &mut Session,
    pdu: &Pdu,
) -> io::Result<()> {
    let pairs = parse_text(&pdu.data);
    eprintln!(
        "iscsi: text request imm={} cmd_sn={} exp_cmd_sn={} keys=[{}]",
        pdu.immediate(),
        pdu.cmd_sn(),
        session.exp_cmd_sn,
        pairs
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    let mut data = Vec::new();
    if let Some(wanted) = text_value(&pairs, "SendTargets") {
        if wanted.eq_ignore_ascii_case("All")
            || wanted.eq_ignore_ascii_case(TARGET_NAME)
        {
            let address = format!("{}:{},1", job.ip, job.iscsi_port);
            data = build_text(&[
                ("TargetName", TARGET_NAME),
                ("TargetAddress", address.as_str()),
            ]);
            eprintln!("iscsi: SendTargets answered with {TARGET_NAME} at {address}");
        }
    }
    let mut header = [0u8; 48];
    header[0] = OP_TEXT_RSP;
    header[1] = FLAG_FINAL;
    header[8..16].copy_from_slice(&pdu.header[8..16]);
    put32(&mut header, 16, pdu.itt());
    put32(&mut header, 20, 0xffff_ffff);
    session.stamp(&mut header, true);
    write_pdu(writer, &mut header, &data)
}

/// Sends a SCSI Response PDU (status, no Data-In). `total` is the
/// command's full transfer length and `expected` the initiator's
/// ExpectedDataTransferLength; their difference is the residual.
/// CHECK CONDITION carries fixed-format sense behind its length.
fn send_scsi_status(
    writer: &mut TcpStream,
    session: &mut Session,
    itt: u32,
    expected: u32,
    total: u64,
    status: u8,
    sense_data: Option<&[u8]>,
) -> io::Result<()> {
    let mut header = [0u8; 48];
    header[0] = OP_SCSI_RSP;
    if total > u64::from(expected) {
        header[1] = 0x04; // residual overflow
        put32(
            &mut header,
            44,
            (total - u64::from(expected)).min(u64::from(u32::MAX)) as u32,
        );
    } else if u64::from(expected) > total {
        header[1] = 0x02; // residual underflow
        put32(&mut header, 44, (u64::from(expected) - total) as u32);
    }
    header[2] = 0x00; // command completed at target
    header[3] = status;
    put32(&mut header, 16, itt);
    put32(&mut header, 36, 0); // SNACK tag
    session.stamp(&mut header, true);
    match sense_data {
        Some(sense_data) => {
            let mut data = Vec::with_capacity(2 + sense_data.len());
            data.extend_from_slice(&(sense_data.len() as u16).to_be_bytes());
            data.extend_from_slice(sense_data);
            write_pdu(writer, &mut header, &data)
        }
        None => write_pdu(writer, &mut header, &[]),
    }
}

/// Runs one SCSI command and sends its data and status. A WRITE
/// also reads its Data-Out PDUs from `reader` before returning.
fn scsi(
    reader: &mut TcpStream,
    writer: &mut TcpStream,
    job: &Job,
    session: &mut Session,
    pdu: &Pdu,
) -> io::Result<()> {
    let cdb: [u8; 16] = pdu.header[32..48].try_into().unwrap_or([0u8; 16]);
    let expected = be32(&pdu.header, 20);
    session.scsi_total += 1;
    // Detailed logging: the first 128 commands of a session (the
    // whole enumeration + volume-open sequence), every non-READ
    // command after that, and every CHECK CONDITION whenever it
    // happens. Plain READs past the early window are counted in
    // the per-opcode stats printed at session end instead of
    // flooding the log during a tool load.
    let is_read = matches!(cdb[0], 0x08 | 0x28 | 0xa8 | 0x88 | 0xbe);
    let log_this = session.scsi_total <= 128 || !is_read;
    if log_this {
        eprintln!(
            "iscsi: scsi #{} peer={} tsih={} opcode={:#04x} lun={} expected={} cdb={:02x?}",
            session.scsi_total, session.peer, session.tsih, cdb[0], pdu.lun(), expected, &cdb[..12]
        );
    }
    let stat = session.scsi_stats.entry(cdb[0]).or_insert((0, 0));
    stat.0 += 1;
    // REPORT LUNS claims any free disk for this session (a rescan
    // after the previous holder left picks it up); a command
    // addressed at a disk LUN does the same for that LUN.
    let luns = visible_luns(job, session, cdb[0] == 0xa0, Some(pdu.lun()));
    // Parameter-data commands (MODE SELECT, SEND DIAGNOSTIC):
    // collect and discard the data via R2T instead of answering
    // GOOD at once, which would leave the initiator's Data-Out
    // to arrive as a stray PDU and get the session rejected
    // mid-enumeration.
    if matches!(cdb[0], 0x15 | 0x55 | 0x1d) && expected > 0 {
        drain_parameter_data(reader, writer, session, pdu)?;
        if log_this {
            eprintln!("iscsi: scsi #{} opcode={:#04x} -> good (parameter data drained)", session.scsi_total, cdb[0]);
        }
        return send_scsi_status(writer, session, pdu.itt(), expected, u64::from(expected), 0x00, None);
    }
    let outcome = execute(&cdb, pdu.lun(), &luns);
    let is_check = matches!(outcome, Outcome::Check(_));
    if is_check {
        if let Some(stat) = session.scsi_stats.get_mut(&cdb[0]) {
            stat.1 += 1;
        }
    }
    if log_this || is_check {
        let label = match &outcome {
            Outcome::Good => "good".to_string(),
            Outcome::Data(bytes) => format!("data {} bytes", bytes.len()),
            Outcome::Read { length, .. } => format!("read {length} bytes"),
            Outcome::Write { blocks, .. } => format!("write {blocks} blocks"),
            Outcome::Sync { .. } => "sync".to_string(),
            Outcome::Check(sense) => format!(
                "check key={:#04x} asc={:#04x} ascq={:#04x}",
                sense.get(2).copied().unwrap_or(0),
                sense.get(12).copied().unwrap_or(0),
                sense.get(13).copied().unwrap_or(0)
            ),
        };
        eprintln!("iscsi: scsi #{} opcode={:#04x} -> {}", session.scsi_total, cdb[0], label);
    }
    match outcome {
        Outcome::Check(sense_data) => {
            // No data moved and no R2T sent: with InitialR2T=Yes
            // the initiator has sent nothing and will send
            // nothing, so a refused write needs no draining.
            send_scsi_status(
                writer,
                session,
                pdu.itt(),
                expected,
                0,
                0x02, // CHECK CONDITION
                Some(&sense_data),
            )
        }
        Outcome::Good => send_scsi_status(writer, session, pdu.itt(), expected, 0, 0x00, None),
        Outcome::Data(bytes) => {
            send_data(writer, session, pdu, expected, bytes.len() as u64, |sink| {
                sink.write_all(&bytes)
            })
        }
        Outcome::Read {
            path,
            offset,
            length,
            disk,
        } => {
            // Only the expected part is read from disk; anything
            // past it would be dropped as overflow residual anyway.
            let streamed = length.min(u64::from(expected));
            if disk {
                // Shared lock: concurrent disk reads proceed, a
                // write or sync waits, and this read never sees a
                // half-written burst from another session (the
                // claim already prevents that; the lock also
                // covers two LUNs backed by one image).
                let lock = file_lock(&path);
                let _guard = lock
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                send_data(writer, session, pdu, expected, length, |sink| {
                    stream_file(sink, &path, offset, streamed)
                })
            } else {
                send_data(writer, session, pdu, expected, length, |sink| {
                    stream_file(sink, &path, offset, streamed)
                })
            }
        }
        Outcome::Write {
            lun,
            lba,
            blocks,
            fua,
        } => write_data(reader, writer, session, pdu, &lun, lba, blocks, fua),
        Outcome::Sync { path } => {
            // Exclusive lock first: a sync must flush every write
            // that completed before it, and must not race one
            // still collecting Data-Out.
            let lock = file_lock(&path);
            let _guard = lock
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let synced = OpenOptions::new()
                .write(true)
                .open(&path)
                .and_then(|file| file.sync_all());
            match synced {
                Ok(()) => {
                    send_scsi_status(writer, session, pdu.itt(), expected, 0, 0x00, None)
                }
                Err(err) => {
                    eprintln!("iscsi: synchronize cache {} failed: {err}", path.display());
                    // HARDWARE ERROR / write error.
                    send_scsi_status(
                        writer,
                        session,
                        pdu.itt(),
                        expected,
                        0,
                        0x02,
                        Some(&sense(0x03, 0x0c, 0x00)),
                    )
                }
            }
        }
    }
}

/// Assembles one write transfer from Data-Out chunks by buffer
/// offset. Chunks may arrive in any order (DataPDUInOrder=Yes says
/// they will not, but assembling by offset costs nothing);
/// overlaps and bytes past the transfer are protocol errors, and
/// the first hole is where the next R2T asks from.
struct WriteAssembler {
    total: u64,
    received: u64,
    /// Merged, sorted [start, end) ranges already received.
    ranges: Vec<(u64, u64)>,
}

impl WriteAssembler {
    fn new(total: u64) -> WriteAssembler {
        WriteAssembler {
            total,
            received: 0,
            ranges: Vec::new(),
        }
    }

    fn add(&mut self, offset: u64, length: u64) -> Result<(), &'static str> {
        if length == 0 {
            return Ok(());
        }
        let end = offset.checked_add(length).ok_or("data-out offset overflow")?;
        if end > self.total {
            return Err("data-out past the transfer length");
        }
        if self
            .ranges
            .iter()
            .any(|&(start, stop)| offset < stop && start < end)
        {
            return Err("data-out overlaps bytes already received");
        }
        self.ranges.push((offset, end));
        self.ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(self.ranges.len());
        for (start, stop) in self.ranges.drain(..) {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(stop),
                _ => merged.push((start, stop)),
            }
        }
        self.ranges = merged;
        self.received += length;
        Ok(())
    }

    fn complete(&self) -> bool {
        self.received >= self.total
    }

    /// First byte not yet received (== total when complete).
    fn first_hole(&self) -> u64 {
        let mut expect = 0;
        for &(start, stop) in &self.ranges {
            if start > expect {
                return expect;
            }
            expect = expect.max(stop);
        }
        expect
    }

    /// Contiguous unreceived bytes starting at the first hole.
    fn hole_len(&self) -> u64 {
        let hole = self.first_hole();
        for &(start, _) in &self.ranges {
            if start > hole {
                return start - hole;
            }
        }
        self.total.saturating_sub(hole)
    }
}

/// Builds an R2T header (RFC 3720 10.8): LUN at 8, ITT 16, TTT 20,
/// StatSN 24 (the *next* StatSN; R2T does not consume one),
/// ExpCmdSN 28, MaxCmdSN 32, R2TSN 36, BufferOffset 40,
/// DesiredDataTransferLength 44.
#[allow(clippy::too_many_arguments)]
fn build_r2t(
    lun_field: [u8; 8],
    itt: u32,
    ttt: u32,
    stat_sn: u32,
    exp_cmd_sn: u32,
    max_cmd_sn: u32,
    r2t_sn: u32,
    offset: u32,
    desired: u32,
) -> [u8; 48] {
    let mut header = [0u8; 48];
    header[0] = OP_R2T;
    header[8..16].copy_from_slice(&lun_field);
    put32(&mut header, 16, itt);
    put32(&mut header, 20, ttt);
    put32(&mut header, 24, stat_sn);
    put32(&mut header, 28, exp_cmd_sn);
    put32(&mut header, 32, max_cmd_sn);
    put32(&mut header, 36, r2t_sn);
    put32(&mut header, 40, offset);
    put32(&mut header, 44, desired);
    header
}

/// Reads the next Data-Out PDU for `itt` while a write collects
/// data. Anything else on the wire is queued for dispatch after
/// the write (its CmdSN already noted, so ExpCmdSN in our R2T /
/// status acknowledges it), except NOP-Out, which is answered at
/// once so keepalives do not stall behind a long write.
/// Ok(None) is a clean close mid-write.
fn next_data_out(
    reader: &mut TcpStream,
    writer: &mut TcpStream,
    session: &mut Session,
    itt: u32,
) -> io::Result<Option<Pdu>> {
    loop {
        // Unsolicited Data-Out queued during an earlier command.
        if let Some(at) = session
            .pending
            .iter()
            .position(|pdu| pdu.opcode() == OP_DATA_OUT && pdu.itt() == itt)
        {
            return Ok(session.pending.remove(at));
        }
        let mut pdu = match read_pdu(reader)? {
            Some(pdu) => pdu,
            None => return Ok(None),
        };
        if pdu.opcode() == OP_DATA_OUT && pdu.itt() == itt {
            return Ok(Some(pdu));
        }
        if pdu.opcode() != OP_DATA_OUT {
            session.note_cmd_sn(&pdu);
            pdu.noted = true;
        }
        if pdu.opcode() == OP_NOP_OUT {
            answer_nop(writer, session, &pdu)?;
            continue;
        }
        if session.pending.len() >= 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many pipelined PDUs during a write",
            ));
        }
        session.pending.push_back(pdu);
    }
}

/// Collects and discards a parameter-data transfer (MODE SELECT
/// and friends): immediate/unsolicited bytes first, then R2T-paced
/// Data-Out until ExpectedDataTransferLength is accounted for.
fn drain_parameter_data(
    reader: &mut TcpStream,
    writer: &mut TcpStream,
    session: &mut Session,
    pdu: &Pdu,
) -> io::Result<()> {
    let expected = u64::from(be32(&pdu.header, 20));
    let mut received = (pdu.data.len() as u64).min(expected);
    let mut unsolicited_open = !pdu.data.is_empty() && pdu.header[1] & FLAG_FINAL == 0;
    while unsolicited_open && received < expected {
        let data_pdu = match next_data_out(reader, writer, session, pdu.itt())? {
            Some(data_pdu) => data_pdu,
            None => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "connection closed during parameter data")),
        };
        received += data_pdu.data.len() as u64;
        if data_pdu.header[1] & FLAG_FINAL != 0 {
            unsolicited_open = false;
        }
    }
    let mut r2t_sn = 0u32;
    while received < expected {
        let desired = (expected - received)
            .min(u64::from(session.max_burst))
            .min(u64::from(MAX_SEGMENT)) as u32;
        let ttt = session.next_ttt();
        let mut header = build_r2t(
            pdu.header[8..16].try_into().unwrap_or([0u8; 8]),
            pdu.itt(),
            ttt,
            session.stat_sn,
            session.exp_cmd_sn,
            session.max_cmd_sn(),
            r2t_sn,
            received.min(u64::from(u32::MAX)) as u32,
            desired,
        );
        r2t_sn = r2t_sn.wrapping_add(1);
        write_pdu(writer, &mut header, &[])?;
        let burst_end = received + u64::from(desired);
        loop {
            let data_pdu = match next_data_out(reader, writer, session, pdu.itt())? {
                Some(data_pdu) => data_pdu,
                None => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "connection closed during parameter data")),
            };
            received += data_pdu.data.len() as u64;
            if data_pdu.header[1] & FLAG_FINAL != 0 || received >= burst_end {
                break;
            }
        }
    }
    Ok(())
}

/// Collects and stores one WRITE's data: immediate/unsolicited
/// bytes first if the initiator sent any, then R2T-paced Data-Out
/// bursts of at most MaxBurstLength (MaxOutstandingR2T=1, so one
/// burst at a time) until the transfer is whole. Chunks are
/// written to the image at their buffer offset as they arrive --
/// a multi-megabyte write never sits in memory -- under the
/// image's exclusive lock, held across the network collection so
/// no read or sync can observe a half-collected burst. A failed
/// or abandoned write therefore leaves the bytes that did arrive
/// in the image: SCSI writes are not atomic, and the initiator
/// retries the whole command.
fn write_data(
    reader: &mut TcpStream,
    writer: &mut TcpStream,
    session: &mut Session,
    pdu: &Pdu,
    lun: &Lun,
    lba: u64,
    blocks: u64,
    fua: bool,
) -> io::Result<()> {
    let expected = be32(&pdu.header, 20);
    let total = blocks * DISK_SECTOR;
    // Never collect more than the initiator said it would send.
    let transfer = total.min(u64::from(expected));
    if session.write_logged.insert(lun.path.clone()) {
        eprintln!(
            "iscsi: first WRITE to writable lun {} ({}, disk,rw) from tsih={} peer={} lba={} blocks={}",
            lun.number, lun.name, session.tsih, session.peer, lba, blocks
        );
    }
    let lock = file_lock(&lun.path);
    let _guard = lock
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut file = match OpenOptions::new().write(true).open(&lun.path) {
        Ok(file) => file,
        Err(err) => {
            eprintln!("iscsi: open {} for write failed: {err}", lun.name);
            return send_scsi_status(
                writer,
                session,
                pdu.itt(),
                expected,
                0,
                0x02,
                Some(&sense(0x03, 0x0c, 0x00)),
            );
        }
    };
    let base = lba * DISK_SECTOR;
    let mut assembler = WriteAssembler::new(transfer);
    // A storage error (the phone filling up mid-write is the
    // realistic one) does not abort collection: the rest of the
    // transfer is drained and discarded, then CHECK CONDITION
    // goes out on a still-healthy session instead of dropping
    // the connection under the initiator.
    let mut write_error: Option<io::Error> = None;

    // One chunk into the image at its offset. A closure would
    // fight the borrow checker over `file`/`assembler`; a macro
    // keeps the three call sites identical.
    macro_rules! accept {
        ($offset:expr, $data:expr) => {{
            let offset: u64 = $offset;
            let data: &[u8] = $data;
            // No truncation: a chunk reaching past the transfer
            // is a protocol error the assembler reports.
            let take = data.len();
            if let Err(reason) = assembler.add(offset, take as u64) {
                eprintln!(
                    "iscsi: write protocol error from peer={} itt={:#x}: {reason}; closing",
                    session.peer,
                    pdu.itt()
                );
                return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
            }
            if take > 0 && write_error.is_none() {
                let stored = file
                    .seek(SeekFrom::Start(base + offset))
                    .and_then(|_| file.write_all(&data[..take]));
                if let Err(err) = stored {
                    write_error = Some(err);
                }
            }
        }};
    }

    // Immediate data riding in the command PDU (negotiated off,
    // accepted anyway) is the start of the unsolicited burst;
    // its F bit says whether unsolicited Data-Out follows.
    let mut unsolicited_open = false;
    if !pdu.data.is_empty() {
        accept!(0, &pdu.data);
        unsolicited_open = pdu.header[1] & FLAG_FINAL == 0;
    }
    // Unsolicited Data-Out already queued while an earlier
    // command ran: take it before any R2T, or the R2T would ask
    // for bytes already here and the resend would overlap.
    loop {
        let at = session
            .pending
            .iter()
            .position(|queued| queued.opcode() == OP_DATA_OUT && queued.itt() == pdu.itt());
        let data_pdu = match at.and_then(|at| session.pending.remove(at)) {
            Some(data_pdu) => data_pdu,
            None => break,
        };
        let offset = u64::from(be32(&data_pdu.header, 40));
        accept!(offset, &data_pdu.data);
        if data_pdu.header[1] & FLAG_FINAL != 0 {
            unsolicited_open = false;
            break;
        }
        // A queued non-final chunk means the burst is open even
        // if the command PDU itself carried no immediate data.
        unsolicited_open = true;
    }
    // Then any unsolicited Data-Out still coming. Only entered
    // when a burst is actually open: with InitialR2T=Yes and no
    // immediate data the initiator is waiting for our R2T, and
    // reading here would deadlock.
    while unsolicited_open && !assembler.complete() {
        let data_pdu = match next_data_out(reader, writer, session, pdu.itt())? {
            Some(data_pdu) => data_pdu,
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed during unsolicited data-out",
                ))
            }
        };
        let offset = u64::from(be32(&data_pdu.header, 40));
        accept!(offset, &data_pdu.data);
        if assembler.received > u64::from(session.first_burst) {
            // More unsolicited data than negotiated: assembled
            // anyway (it is already here), but worth a log line.
            eprintln!(
                "iscsi: unsolicited burst of {} bytes exceeds FirstBurstLength {} from peer={}",
                assembler.received, session.first_burst, session.peer
            );
        }
        if data_pdu.header[1] & FLAG_FINAL != 0 {
            unsolicited_open = false;
        }
    }

    // Solicited bursts, one outstanding R2T at a time.
    let mut r2t_sn: u32 = 0;
    while !assembler.complete() {
        let offset = assembler.first_hole();
        let desired = assembler
            .hole_len()
            .min(u64::from(session.max_burst))
            .min(u64::from(MAX_SEGMENT)) as u32;
        let ttt = session.next_ttt();
        let mut header = build_r2t(
            pdu.header[8..16].try_into().unwrap_or([0u8; 8]),
            pdu.itt(),
            ttt,
            session.stat_sn,
            session.exp_cmd_sn,
            session.max_cmd_sn(),
            r2t_sn,
            offset as u32,
            desired,
        );
        r2t_sn = r2t_sn.wrapping_add(1);
        write_pdu(writer, &mut header, &[])?;
        // Collect this burst: Data-Out segments (each at most our
        // MaxRecvDataSegmentLength) until the final bit or the
        // requested range is whole. A short final burst just
        // loops round for another R2T over the remainder.
        let burst_end = offset + u64::from(desired);
        loop {
            let data_pdu = match next_data_out(reader, writer, session, pdu.itt())? {
                Some(data_pdu) => data_pdu,
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed during solicited data-out",
                    ))
                }
            };
            let data_ttt = be32(&data_pdu.header, 20);
            if data_ttt != ttt && data_ttt != 0xffff_ffff {
                eprintln!(
                    "iscsi: data-out TTT {data_ttt:#x} does not match outstanding R2T TTT {ttt:#x} from peer={}; closing",
                    session.peer
                );
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "data-out TTT mismatch",
                ));
            }
            if data_pdu.data.len() > MAX_SEGMENT as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "data-out segment larger than MaxRecvDataSegmentLength",
                ));
            }
            let chunk_offset = u64::from(be32(&data_pdu.header, 40));
            accept!(chunk_offset, &data_pdu.data);
            if data_pdu.header[1] & FLAG_FINAL != 0 || assembler.first_hole() >= burst_end {
                break;
            }
        }
    }

    if let Some(err) = write_error {
        eprintln!(
            "iscsi: write to {} failed: {err}; reporting CHECK CONDITION",
            lun.name
        );
        return send_scsi_status(
            writer,
            session,
            pdu.itt(),
            expected,
            total,
            0x02,
            Some(&sense(0x03, 0x0c, 0x00)),
        );
    }
    // Force Unit Access: the data must reach the flash before
    // GOOD, not just the page cache. Plain writes rely on the
    // initiator's SYNCHRONIZE CACHE, as the caching page's WCE
    // bit advertises.
    if fua {
        if let Err(err) = file.sync_all() {
            eprintln!("iscsi: FUA sync {} failed: {err}", lun.name);
            return send_scsi_status(
                writer,
                session,
                pdu.itt(),
                expected,
                total,
                0x02,
                Some(&sense(0x03, 0x0c, 0x00)),
            );
        }
    }
    send_scsi_status(writer, session, pdu.itt(), expected, total, 0x00, None)
}

/// Streams `length` bytes of a file, zero-padding past its end (the
/// trailing partial sector of an ISO).
fn stream_file(
    sink: &mut dyn Write,
    path: &PathBuf,
    offset: u64,
    length: u64,
) -> io::Result<()> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut remaining = length;
    let mut buffer = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(buffer.len() as u64) as usize;
        let read = file.read(&mut buffer[..want])?;
        if read == 0 {
            // Past the end of the file: the rest is padding.
            let zeros = [0u8; 8192];
            let mut left = remaining;
            while left > 0 {
                let step = left.min(zeros.len() as u64) as usize;
                sink.write_all(&zeros[..step])?;
                left -= step as u64;
            }
            return Ok(());
        }
        sink.write_all(&buffer[..read])?;
        remaining -= read as u64;
    }
    Ok(())
}

/// Sends a data-in sequence plus the GOOD status on the last PDU.
///
/// The data is produced into a segment-sized buffer at a time so a
/// multi-gigabyte read never sits in memory. `produce` writes exactly
/// `total` bytes; only the first `expected` of them go on the wire,
/// the rest is counted as overflow residual.
fn send_data<F>(
    writer: &mut TcpStream,
    session: &mut Session,
    pdu: &Pdu,
    expected: u32,
    total: u64,
    produce: F,
) -> io::Result<()>
where
    F: FnOnce(&mut dyn Write) -> io::Result<()>,
{
    let transfer = total.min(u64::from(expected));
    if transfer == 0 {
        // Nothing to move but the command still completes; report the
        // residual in a plain response.
        let mut header = [0u8; 48];
        header[0] = OP_SCSI_RSP;
        if total > u64::from(expected) {
            header[1] = 0x04; // residual overflow
            put32(&mut header, 44, (total - u64::from(expected)) as u32);
        } else if expected > 0 {
            header[1] = 0x02; // residual underflow
            put32(&mut header, 44, expected);
        }
        header[3] = 0x00;
        put32(&mut header, 16, pdu.itt());
        session.stamp(&mut header, true);
        return write_pdu(writer, &mut header, &[]);
    }

    let segment = session.max_recv.min(MAX_SEGMENT).max(512) as usize;
    let mut sink = SegmentSink {
        writer,
        session,
        itt: pdu.itt(),
        lun_field: pdu.header[8..16].try_into().unwrap_or([0u8; 8]),
        segment,
        buffer: Vec::with_capacity(segment),
        data_sn: 0,
        offset: 0,
        transfer,
        expected,
        total,
    };
    // The producer may write more than the transfer (overflow); the
    // sink drops the excess. It must not write less.
    let produced = produce(&mut sink);
    sink.finish()?;
    produced
}

/// Collects produced bytes and emits Data-In PDUs of one segment each.
struct SegmentSink<'a> {
    writer: &'a mut TcpStream,
    session: &'a mut Session,
    itt: u32,
    lun_field: [u8; 8],
    segment: usize,
    buffer: Vec<u8>,
    data_sn: u32,
    offset: u64,
    transfer: u64,
    expected: u32,
    total: u64,
}

impl SegmentSink<'_> {
    fn emit(&mut self, last: bool) -> io::Result<()> {
        let mut header = [0u8; 48];
        header[0] = OP_DATA_IN;
        let mut flags = 0u8;
        if last {
            flags |= FLAG_FINAL | 0x01; // final, status present
            if self.total > u64::from(self.expected) {
                flags |= 0x04; // residual overflow
                put32(
                    &mut header,
                    44,
                    (self.total - u64::from(self.expected)) as u32,
                );
            } else if u64::from(self.expected) > self.total {
                flags |= 0x02; // residual underflow
                put32(
                    &mut header,
                    44,
                    (u64::from(self.expected) - self.total) as u32,
                );
            }
            header[3] = 0x00; // GOOD
        }
        header[1] = flags;
        header[8..16].copy_from_slice(&self.lun_field);
        put32(&mut header, 16, self.itt);
        put32(&mut header, 20, 0xffff_ffff); // target transfer tag
        self.session.stamp(&mut header, last);
        put32(&mut header, 36, self.data_sn);
        put32(&mut header, 40, self.offset as u32);
        self.data_sn = self.data_sn.wrapping_add(1);
        self.offset += self.buffer.len() as u64;
        let data = std::mem::take(&mut self.buffer);
        write_pdu(self.writer, &mut header, &data)
    }

    fn finish(&mut self) -> io::Result<()> {
        // The last segment carries the status, even when the data
        // ended exactly on a segment boundary and the buffer is empty
        // only because nothing was produced (handled earlier).
        self.emit(true)
    }
}

impl Write for SegmentSink<'_> {
    fn write(&mut self, mut bytes: &[u8]) -> io::Result<usize> {
        let offered = bytes.len();
        // Bytes past the transfer length are overflow: counted in the
        // residual, never sent.
        let room = self.transfer.saturating_sub(self.offset + self.buffer.len() as u64);
        if (bytes.len() as u64) > room {
            bytes = &bytes[..room as usize];
        }
        while !bytes.is_empty() {
            let space = self.segment - self.buffer.len();
            let take = space.min(bytes.len());
            self.buffer.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            let sent = self.offset + self.buffer.len() as u64;
            if self.buffer.len() == self.segment && sent < self.transfer {
                self.emit(false)?;
            }
        }
        Ok(offered)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What a SCSI command wants done.
enum Outcome {
    /// GOOD with no data.
    Good,
    /// GOOD with this data.
    Data(Vec<u8>),
    /// GOOD streaming a range of a file (zero-padded past the end
    /// for a CD's partial last sector; `disk` reads take the
    /// image's shared lock while streaming).
    Read {
        path: PathBuf,
        offset: u64,
        length: u64,
        disk: bool,
    },
    /// Collect this WRITE's Data-Out and store it (disk only;
    /// bounds already validated here, before any R2T is sent).
    Write {
        lun: Lun,
        lba: u64,
        blocks: u64,
        /// Force Unit Access: fsync before GOOD.
        fua: bool,
    },
    /// SYNCHRONIZE CACHE on a disk: fsync the image for real.
    Sync { path: PathBuf },
    /// CHECK CONDITION with this fixed-format sense data.
    Check(Vec<u8>),
}

/// Fixed-format sense data: key, additional sense code and qualifier.
fn sense(key: u8, asc: u8, ascq: u8) -> Vec<u8> {
    let mut data = vec![0u8; 18];
    data[0] = 0x70; // current error, fixed format
    data[2] = key;
    data[7] = 10; // additional length
    data[12] = asc;
    data[13] = ascq;
    data
}

fn check(key: u8, asc: u8, ascq: u8) -> Outcome {
    Outcome::Check(sense(key, asc, ascq))
}

/// Invalid field in CDB.
fn invalid_field() -> Outcome {
    check(0x05, 0x24, 0x00)
}

/// Invalid command operation code.
fn invalid_opcode() -> Outcome {
    check(0x05, 0x20, 0x00)
}

/// Logical block address out of range.
fn lba_out_of_range() -> Outcome {
    check(0x05, 0x21, 0x00)
}

/// (LBA, block count) of a READ/WRITE/VERIFY CDB, by opcode
/// family: 6-byte (21-bit LBA, count 0 means 256), 10, 12, 16.
fn cdb_lba_blocks(cdb: &[u8; 16]) -> (u64, u64) {
    match cdb[0] {
        0x08 | 0x0a => (
            u64::from(be32(cdb, 0) & 0x001f_ffff),
            if cdb[4] == 0 { 256 } else { u64::from(cdb[4]) },
        ),
        0xa8 | 0xaa => (u64::from(be32(cdb, 2)), u64::from(be32(cdb, 6))),
        0x88 | 0x8a | 0x8f => (
            u64::from_be_bytes(cdb[2..10].try_into().unwrap_or([0u8; 8])),
            u64::from(be32(cdb, 10)),
        ),
        // 10-byte forms: READ/WRITE/VERIFY(10).
        _ => (u64::from(be32(cdb, 2)), u64::from(be16(cdb, 7))),
    }
}

/// Runs one CDB against the LUN list this session may see. Pure
/// apart from the metadata already in the list, so it is
/// unit-testable; the actual data movement happens in scsi().
fn execute(cdb: &[u8; 16], lun_number: u32, luns: &[Lun]) -> Outcome {
    let opcode = cdb[0];
    // REPORT LUNS is answered for any LUN, it is how the initiator
    // learns which LUNs exist (a disk held by another session is
    // simply absent from the list it is given).
    if opcode == 0xa0 {
        return report_luns(cdb, luns);
    }
    let lun = luns.iter().find(|lun| lun.number == lun_number);
    if opcode == 0x12 {
        return inquiry(cdb, lun);
    }
    let lun = match lun {
        Some(lun) => lun,
        // Logical unit not supported.
        None => return check(0x05, 0x25, 0x00),
    };
    let disk = lun.kind == LunKind::Disk;
    match opcode {
        // TEST UNIT READY: the medium is always in the drive.
        0x00 => Outcome::Good,
        // REQUEST SENSE: sense is sent with the failing command
        // itself (autosense), so there is never anything pending.
        0x03 => {
            let alloc = usize::from(cdb[4]);
            let mut data = sense(0x00, 0x00, 0x00);
            data.truncate(alloc);
            Outcome::Data(data)
        }
        // READ CAPACITY(10)
        0x25 => {
            let last = lun.sectors().saturating_sub(1).min(0xffff_ffff) as u32;
            let mut data = Vec::with_capacity(8);
            data.extend_from_slice(&last.to_be_bytes());
            data.extend_from_slice(&(lun.sector_size() as u32).to_be_bytes());
            Outcome::Data(data)
        }
        // READ CAPACITY(16), service action 0x10
        0x9e if cdb[1] & 0x1f == 0x10 => {
            let alloc = be32(cdb, 10) as usize;
            let mut data = vec![0u8; 32];
            data[0..8].copy_from_slice(&lun.sectors().saturating_sub(1).to_be_bytes());
            data[8..12].copy_from_slice(&(lun.sector_size() as u32).to_be_bytes());
            data.truncate(alloc);
            Outcome::Data(data)
        }
        // READ(6/10/12/16)
        0x08 | 0x28 | 0xa8 | 0x88 => {
            let (lba, blocks) = cdb_lba_blocks(cdb);
            read_blocks(lun, lba, blocks)
        }
        // WRITE(6/10/12/16). On a CD the refusal goes out with no
        // R2T, so the initiator never sends the data. On a disk
        // the range is validated here, before any R2T: an
        // out-of-range write is refused whole, never partially
        // collected.
        0x0a | 0x2a | 0xaa | 0x8a => {
            if !disk {
                return check(0x07, 0x27, 0x00); // write protected
            }
            let (lba, blocks) = cdb_lba_blocks(cdb);
            if blocks == 0 {
                return Outcome::Good;
            }
            if lba >= lun.sectors() || blocks > lun.sectors() - lba {
                return lba_out_of_range();
            }
            Outcome::Write {
                lun: lun.clone(),
                lba,
                blocks,
                // FUA bit; WRITE(6) has none.
                fua: opcode != 0x0a && cdb[1] & 0x08 != 0,
            }
        }
        // VERIFY(10/16): range-check only, the image is a file.
        0x2f | 0x8f => {
            let (lba, blocks) = cdb_lba_blocks(cdb);
            if blocks > 0 && (lba >= lun.sectors() || blocks > lun.sectors() - lba) {
                lba_out_of_range()
            } else {
                Outcome::Good
            }
        }
        // SYNCHRONIZE CACHE(10/16): a real fsync on a disk, a
        // no-op on a CD. The range fields are ignored; the whole
        // image is flushed either way.
        0x35 | 0x91 => {
            if disk {
                Outcome::Sync {
                    path: lun.path.clone(),
                }
            } else {
                Outcome::Good
            }
        }
        // FORMAT UNIT: refused. A disk image is already formatted
        // at 512-byte sectors and Windows' own format writes a
        // filesystem with WRITE; there is nothing a FORMAT UNIT
        // could usefully do but destroy the image's geometry.
        // WRITE AND VERIFY, WRITE SAME, UNMAP and friends are
        // likewise not implemented: invalid opcode makes the
        // initiator fall back to plain WRITE.
        0x04 => {
            if disk {
                invalid_opcode()
            } else {
                check(0x07, 0x27, 0x00)
            }
        }
        // READ CD: only plain user data, which is READ(10) by
        // another name. Raw sectors and subchannel do not exist in
        // an ISO file, and none of it exists on a disk.
        0xbe => {
            if disk {
                return invalid_opcode();
            }
            let blocks = u64::from(be32(cdb, 4) & 0x00ff_ffff);
            let user_data = cdb[9] & 0x10 != 0;
            let subchannel = cdb[10] & 0x07;
            if user_data && subchannel == 0 {
                read_blocks(lun, u64::from(be32(cdb, 2)), blocks)
            } else {
                invalid_field()
            }
        }
        0x1a => mode_sense(cdb, lun, false),
        0x5a => mode_sense(cdb, lun, true),
        // MODE SELECT: accept and ignore. Answering with status at
        // once means the initiator never sends the parameter data,
        // which is fine because nothing here is configurable.
        0x15 | 0x55 => Outcome::Good,
        // Optical-drive commands, CD only.
        0x46 if !disk => get_configuration(cdb, lun),
        0x43 if !disk => read_toc(cdb, lun),
        0x51 if !disk => read_disc_information(cdb, lun),
        0x52 if !disk => read_track_information(cdb, lun),
        0x4a => get_event_status(cdb),
        // MECHANISM STATUS: a plain tray drive, nothing to report.
        0xbd if !disk => {
            let alloc = usize::from(be16(cdb, 8));
            Outcome::Data(vec![0u8; alloc.min(8)])
        }
        // GET PERFORMANCE: header with no descriptors.
        0xac if !disk => {
            let alloc = usize::from(be16(cdb, 8));
            let mut data = vec![0u8; 8];
            data[0..4].copy_from_slice(&4u32.to_be_bytes());
            data.truncate(alloc);
            Outcome::Data(data)
        }
        // READ BUFFER CAPACITY
        0x5c => {
            let alloc = usize::from(be16(cdb, 7));
            let mut data = vec![0u8; 12];
            data[0..2].copy_from_slice(&10u16.to_be_bytes());
            data.truncate(alloc);
            Outcome::Data(data)
        }
        // READ FORMAT CAPACITIES: one formatted-media descriptor.
        0x23 => {
            let alloc = usize::from(be16(cdb, 7));
            let mut data = vec![0u8; 12];
            data[3] = 8; // capacity list length
            let blocks = lun.sectors().min(0xffff_ffff) as u32;
            data[4..8].copy_from_slice(&blocks.to_be_bytes());
            data[8] = 0x02; // formatted media
            let sector = lun.sector_size();
            data[9] = (sector >> 16) as u8;
            data[10] = (sector >> 8) as u8;
            data[11] = sector as u8;
            data.truncate(alloc);
            Outcome::Data(data)
        }
        // LOG SENSE: only the supported-pages page.
        0x4d => {
            let page = cdb[2] & 0x3f;
            if page != 0x00 {
                return invalid_field();
            }
            let alloc = usize::from(be16(cdb, 7));
            let mut data = vec![0x00, 0x00, 0x00, 0x01, 0x00];
            data.truncate(alloc);
            Outcome::Data(data)
        }
        // Harmless housekeeping both kinds answer with GOOD:
        // PREVENT/ALLOW MEDIUM REMOVAL, START STOP UNIT, SEEK(10),
        // SEND DIAGNOSTIC (self-test only).
        0x1e | 0x1b | 0x2b => Outcome::Good,
        0x1d if cdb[1] & 0x04 != 0 => Outcome::Good,
        // CD housekeeping: SET CD SPEED, PAUSE/RESUME, STOP
        // PLAY/SCAN.
        0xbb | 0x4b | 0x4e if !disk => Outcome::Good,
        // BLANK, CLOSE TRACK/SESSION, WRITE AND VERIFY: write
        // protected on a CD, not a disk command at all.
        0xa1 | 0x5b | 0x2e => {
            if disk {
                invalid_opcode()
            } else {
                check(0x07, 0x27, 0x00)
            }
        }
        _ => invalid_opcode(),
    }
}

/// READ of `blocks` sectors starting at `lba`. A disk read that
/// runs past the end is refused whole (SBC semantics, and the
/// initiator sizes reads by READ CAPACITY anyway); a CD read
/// running past the end transfers what is there, with the
/// residual underflow telling the initiator it was short.
fn read_blocks(lun: &Lun, lba: u64, blocks: u64) -> Outcome {
    if blocks == 0 {
        return Outcome::Good;
    }
    let sectors = lun.sectors();
    if lba >= sectors {
        return lba_out_of_range();
    }
    if lun.kind == LunKind::Disk && blocks > sectors - lba {
        return lba_out_of_range();
    }
    let take = blocks.min(sectors - lba);
    Outcome::Read {
        path: lun.path.clone(),
        offset: lba * lun.sector_size(),
        length: take * lun.sector_size(),
        disk: lun.kind == LunKind::Disk,
    }
}

/// REPORT LUNS (0xa0).
fn report_luns(cdb: &[u8; 16], luns: &[Lun]) -> Outcome {
    let alloc = be32(cdb, 6) as usize;
    let mut data = Vec::with_capacity(8 + luns.len() * 8);
    data.extend_from_slice(&((luns.len() * 8) as u32).to_be_bytes());
    data.extend_from_slice(&0u32.to_be_bytes());
    for lun in luns {
        // Single-level LUN addressing: method 0, LUN in byte two.
        data.extend_from_slice(&[0, lun.number as u8, 0, 0, 0, 0, 0, 0]);
    }
    data.truncate(alloc);
    Outcome::Data(data)
}

/// FNV-1a of the file name: a disk's stable identity across LUN
/// renumbering (the same image keeps its serial wherever the app
/// slots it; a different image gets a different one).
fn name_hash(name: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in name.bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// INQUIRY (0x12), standard data and the vital product pages
/// Windows asks for. A LUN that does not exist -- including a
/// disk held by another session, which is hidden -- answers with
/// the peripheral qualifier that says so, instead of failing.
fn inquiry(cdb: &[u8; 16], lun: Option<&Lun>) -> Outcome {
    let evpd = cdb[1] & 0x01 != 0;
    let page = cdb[2];
    let alloc = usize::from(be16(cdb, 3));
    let lun = match lun {
        Some(lun) => lun,
        None => {
            let mut data = vec![0u8; 36];
            data[0] = 0x7f; // no device at this LUN
            data.truncate(alloc);
            return Outcome::Data(data);
        }
    };
    let disk = lun.kind == LunKind::Disk;
    // Peripheral device type: 0x00 direct-access (disk), 0x05 CD.
    let device_type: u8 = if disk { 0x00 } else { 0x05 };
    if !evpd {
        let mut data = vec![0u8; 96];
        data[0] = device_type;
        // Removable-medium bit: set for the CD tray, clear for a
        // fixed disk -- Windows treats a removable disk very
        // differently (no fixed-disk partitioning semantics).
        data[1] = if disk { 0x00 } else { 0x80 };
        data[2] = 0x05; // SPC-3
        data[3] = 0x02; // response data format 2
        data[4] = 91; // additional length
        data[8..16].copy_from_slice(b"ISOdroid");
        if disk {
            data[16..32].copy_from_slice(b"iSCSI DISK      ");
        } else {
            data[16..32].copy_from_slice(b"ISO CD-ROM      ");
        }
        data[32..36].copy_from_slice(b"1.0 ");
        data.truncate(alloc);
        return Outcome::Data(data);
    }
    let mut data = vec![device_type, page, 0, 0];
    match page {
        // Supported VPD pages.
        0x00 => data.extend_from_slice(&[0x00, 0x80, 0x83]),
        // Unit serial number.
        0x80 => {
            if disk {
                data.extend_from_slice(
                    format!("ISODROID-DISK{:08X}", name_hash(&lun.name)).as_bytes(),
                );
            } else {
                data.extend_from_slice(format!("ISODROID-ISO{}", lun.number).as_bytes());
            }
        }
        // Device identification: one EUI-64-style designator,
        // stable per LUN/image so Windows recognises the drive
        // across reconnects.
        0x83 => {
            data.extend_from_slice(&[0x01, 0x82, 0x00, 0x08]);
            if disk {
                data.extend_from_slice(b"ISOD");
                data.extend_from_slice(&name_hash(&lun.name).to_be_bytes());
            } else {
                data.extend_from_slice(b"ISODROID");
                data[11] = lun.number as u8;
            }
        }
        _ => return invalid_field(),
    }
    let length = (data.len() - 4) as u16;
    data[2..4].copy_from_slice(&length.to_be_bytes());
    data.truncate(alloc);
    Outcome::Data(data)
}

/// One mode page: code, length, then the page bytes.
fn mode_page(code: u8, body: &[u8]) -> Vec<u8> {
    let mut page = Vec::with_capacity(2 + body.len());
    page.push(code);
    page.push(body.len() as u8);
    page.extend_from_slice(body);
    page
}

/// MODE SENSE(6) and MODE SENSE(10). On a CD the write-protect
/// bit in the device-specific parameter is what tells Windows the
/// disc cannot be written, and page 0x2a carries the CD
/// capabilities. On a disk WP is clear, the block descriptor says
/// 512, the caching page advertises write cache (so the initiator
/// issues SYNCHRONIZE CACHE / FUA when it needs durability), and
/// the control page replaces the CD page.
fn mode_sense(cdb: &[u8; 16], lun: &Lun, ten: bool) -> Outcome {
    let page_code = cdb[2] & 0x3f;
    let disable_block_descriptors = cdb[1] & 0x08 != 0;
    let alloc = if ten {
        usize::from(be16(cdb, 7))
    } else {
        usize::from(cdb[4])
    };
    let disk = lun.kind == LunKind::Disk;

    // Read/write error recovery: no retries to configure.
    let error_recovery = mode_page(0x01, &[0u8; 10]);
    // Caching. Disk: WCE set (writes land in the page cache and
    // reach flash on SYNCHRONIZE CACHE / FUA, like a real disk's
    // write cache), read cache enabled. CD: nothing to report.
    let mut caching_body = [0u8; 18];
    if disk {
        caching_body[0] = 0x04; // WCE
    }
    let caching = mode_page(0x08, &caching_body);
    // Control page (disk): plain defaults, no queued-task games.
    let control = mode_page(0x0a, &[0u8; 10]);
    // CD-ROM capabilities and mechanical status (MMC page 2Ah):
    // reads CD and DVD, writes nothing, tray loading.
    let mut caps_body = [0u8; 18];
    // Byte 2 (body[0]) is read capabilities: CD-R, CD-RW, DVD-ROM
    // and DVD-R read. Byte 3 (body[1]) is write capabilities and
    // must stay zero -- claiming CD-R write there while the
    // profile says DVD-ROM made Windows treat the disc as a
    // blank/foreign medium it would not open. (The old code had
    // DVD-ROM read in the write byte and the tray mechanism one
    // byte too late.)
    caps_body[0] = 0x1b; // CD-R/CD-RW/DVD-ROM/DVD-R read
    caps_body[1] = 0x00; // writes nothing
    caps_body[2] = 0x70; // Mode 2 Form 1/2, multisession
    // Byte 6 (body[4]): lock, eject, tray loading mechanism
    // (001 in bits 7-5).
    caps_body[4] = 0x29;
    caps_body[5] = 0x04; // supports disc-present reporting
    caps_body[6] = 0xff; // maximum read speed, high byte
    caps_body[7] = 0xff;
    caps_body[12] = 0xff; // current read speed, high byte
    caps_body[13] = 0xff;
    let capabilities = mode_page(0x2a, &caps_body);

    let pages = match (page_code, disk) {
        (0x01, _) => error_recovery,
        (0x08, _) => caching,
        (0x0a, true) => control,
        (0x2a, false) => capabilities,
        (0x3f, true) => {
            let mut all = error_recovery;
            all.extend_from_slice(&caching);
            all.extend_from_slice(&control);
            all
        }
        (0x3f, false) => {
            let mut all = error_recovery;
            all.extend_from_slice(&caching);
            all.extend_from_slice(&capabilities);
            all
        }
        _ => return invalid_field(),
    };

    // Device-specific parameter: WP (bit 7) set on a CD, clear on
    // a writable disk.
    let device_specific: u8 = if disk { 0x00 } else { 0x80 };
    let mut data = Vec::new();
    if ten {
        data.extend_from_slice(&[0, 0]); // mode data length, filled below
        data.push(0x00); // medium type: default
        data.push(device_specific);
        data.push(0);
        data.push(0);
        let descriptor_len: u16 = if disable_block_descriptors { 0 } else { 8 };
        data.extend_from_slice(&descriptor_len.to_be_bytes());
    } else {
        data.push(0); // mode data length, filled below
        data.push(0x00); // medium type: default
        data.push(device_specific);
        data.push(if disable_block_descriptors { 0 } else { 8 });
    }
    if !disable_block_descriptors {
        let blocks = lun.sectors().min(0x00ff_ffff) as u32;
        data.push(0); // density code
        data.extend_from_slice(&blocks.to_be_bytes()[1..4]);
        data.push(0);
        data.extend_from_slice(&(lun.sector_size() as u32).to_be_bytes()[1..4]);
    }
    data.extend_from_slice(&pages);
    // The length field counts everything after itself.
    if ten {
        let length = (data.len() - 2) as u16;
        data[0..2].copy_from_slice(&length.to_be_bytes());
    } else {
        data[0] = (data.len() - 1).min(255) as u8;
    }
    data.truncate(alloc);
    Outcome::Data(data)
}

/// The profile Windows should see: DVD-ROM once the image is bigger
/// than a CD can hold, CD-ROM otherwise.
fn profile(lun: &Lun) -> u16 {
    if lun.size > 900_000_000 {
        0x0010 // DVD-ROM
    } else {
        0x0008 // CD-ROM
    }
}

/// GET CONFIGURATION (0x46): the feature list that makes Windows
/// treat the LUN as an optical drive with a disc in it.
fn get_configuration(cdb: &[u8; 16], lun: &Lun) -> Outcome {
    let request_type = cdb[1] & 0x03;
    let starting = be16(cdb, 2);
    let alloc = usize::from(be16(cdb, 7));
    let current_profile = profile(lun);

    // (code, version, persistent, current, additional data)
    let mut features: Vec<(u16, u8, bool, bool, Vec<u8>)> = Vec::new();
    // Profile list: both profiles, ours marked current.
    let mut profiles = Vec::new();
    for candidate in [0x0008u16, 0x0010] {
        profiles.extend_from_slice(&candidate.to_be_bytes());
        profiles.push(if candidate == current_profile { 0x01 } else { 0x00 });
        profiles.push(0);
    }
    features.push((0x0000, 0, true, true, profiles));
    // Core: physical interface unspecified.
    features.push((0x0001, 1, true, true, vec![0u8; 8]));
    // Morphing.
    features.push((0x0002, 0, true, true, vec![0u8; 4]));
    // Removable medium: tray, eject allowed.
    features.push((0x0003, 1, true, true, vec![0x30, 0, 0, 0])); // tray, eject allowed
    // Random readable: 2048-byte blocks.
    let mut random = Vec::new();
    random.extend_from_slice(&(SECTOR as u32).to_be_bytes());
    random.extend_from_slice(&1u16.to_be_bytes()); // blocking
    random.extend_from_slice(&[0, 0]);
    features.push((0x0010, 0, false, true, random));
    // Multi-read, CD read, DVD read.
    features.push((0x001d, 0, false, true, Vec::new()));
    features.push((0x001e, 1, false, true, vec![0u8; 4]));
    features.push((0x001f, 0, false, true, Vec::new()));
    // Power management.
    features.push((0x0100, 0, true, true, vec![0u8; 4]));

    let mut data = Vec::new();
    data.extend_from_slice(&[0, 0, 0, 0]); // data length, filled below
    data.extend_from_slice(&[0, 0]); // reserved
    data.extend_from_slice(&current_profile.to_be_bytes());
    for (code, version, persistent, current, extra) in features {
        if code < starting {
            continue;
        }
        if request_type == 1 && !current {
            continue;
        }
        data.extend_from_slice(&code.to_be_bytes());
        let mut flags = (version & 0x0f) << 2;
        if persistent {
            flags |= 0x02;
        }
        if current {
            flags |= 0x01;
        }
        data.push(flags);
        data.push(extra.len() as u8);
        data.extend_from_slice(&extra);
        if request_type == 2 {
            break;
        }
    }
    let length = (data.len() - 4) as u32;
    data[0..4].copy_from_slice(&length.to_be_bytes());
    data.truncate(alloc);
    Outcome::Data(data)
}

/// Converts an LBA to the MSF form READ TOC can ask for. The 150
/// frame offset is the CD lead-in.
fn msf(lba: u64) -> [u8; 4] {
    let frames = lba + 150;
    [
        0,
        (frames / (60 * 75)) as u8,
        ((frames / 75) % 60) as u8,
        (frames % 75) as u8,
    ]
}

/// READ TOC/PMA/ATIP (0x43): one data track covering the image, plus
/// the lead-out. Format 0 (TOC) and 1 (session info); the rest do
/// not apply to a data ISO.
fn read_toc(cdb: &[u8; 16], lun: &Lun) -> Outcome {
    let format = cdb[2] & 0x0f;
    let want_msf = cdb[1] & 0x02 != 0;
    let alloc = usize::from(be16(cdb, 7));
    let address = |lba: u64| -> [u8; 4] {
        if want_msf {
            msf(lba)
        } else {
            (lba.min(0xffff_ffff) as u32).to_be_bytes()
        }
    };
    let mut data = Vec::new();
    match format {
        0 => {
            data.extend_from_slice(&[0, 0, 1, 1]); // length, first/last track
            // Track 1: ADR 1, control 4 (data track).
            data.extend_from_slice(&[0, 0x14, 1, 0]);
            data.extend_from_slice(&address(0));
            // Lead-out.
            data.extend_from_slice(&[0, 0x14, 0xaa, 0]);
            data.extend_from_slice(&address(lun.sectors()));
        }
        1 => {
            data.extend_from_slice(&[0, 0, 1, 1]); // length, first/last session
            data.extend_from_slice(&[0, 0x14, 1, 0]);
            data.extend_from_slice(&address(0));
        }
        2 => {
            // Full TOC: 11-byte descriptors. Windows asks for this
            // on some drives to decide the session layout; refusing
            // it can leave the volume unmounted.
            data.extend_from_slice(&[0, 0, 1, 1]); // length, first/last session
            let descriptor = |point: u8, lba: u64| -> [u8; 11] {
                let [_, m, sec, f] = msf(lba);
                [1, 0x14, 0, point, 0, 0, 0, 0, m, sec, f]
            };
            data.extend_from_slice(&descriptor(0xa0, 0)); // first track = 1 (in PMIN below)
            let n = data.len();
            data[n - 3] = 1; // PMIN: first track number
            data[n - 2] = 0x14; // PSEC: disc type (CD-ROM XA / data)
            data[n - 1] = 0;
            data.extend_from_slice(&descriptor(0xa1, 0)); // last track
            let n = data.len();
            data[n - 3] = 1; // PMIN: last track number
            data[n - 2] = 0;
            data[n - 1] = 0;
            data.extend_from_slice(&descriptor(0xa2, lun.sectors())); // lead-out
            data.extend_from_slice(&descriptor(1, 0)); // track 1
        }
        _ => return invalid_field(),
    }
    let length = (data.len() - 2) as u16;
    data[0..2].copy_from_slice(&length.to_be_bytes());
    data.truncate(alloc);
    Outcome::Data(data)
}

/// READ DISC INFORMATION (0x51): a closed, single-session disc.
fn read_disc_information(cdb: &[u8; 16], _lun: &Lun) -> Outcome {
    let alloc = usize::from(be16(cdb, 7));
    let mut data = vec![0u8; 34];
    data[0..2].copy_from_slice(&32u16.to_be_bytes());
    data[2] = 0x0e; // last session complete, disc closed
    data[3] = 1; // first track
    data[4] = 1; // sessions, low byte
    data[5] = 1; // first track in last session
    data[6] = 1; // last track in last session
    data[8] = 0x00; // disc type: CD-ROM / CD-DA
    data.truncate(alloc);
    Outcome::Data(data)
}

/// READ TRACK INFORMATION (0x52): the single data track.
fn read_track_information(cdb: &[u8; 16], lun: &Lun) -> Outcome {
    let alloc = usize::from(be16(cdb, 7));
    let mut data = vec![0u8; 36];
    data[0..2].copy_from_slice(&34u16.to_be_bytes());
    data[2] = 1; // track number, low byte
    data[3] = 1; // session number, low byte
    data[5] = 0x04; // track mode: data track
    data[6] = 0x01; // data mode 1
    // Track start at byte 8 stays zero; next writable address is
    // "none" for a closed disc.
    data[12..16].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
    let size = lun.sectors().min(0xffff_ffff) as u32;
    data[24..28].copy_from_slice(&size.to_be_bytes()); // track size
    // Last recorded address: the final sector of the image. Zero
    // here reads as an empty track to some mount paths.
    let last = lun.sectors().saturating_sub(1).min(0xffff_ffff) as u32;
    data[28..32].copy_from_slice(&last.to_be_bytes());
    data.truncate(alloc);
    Outcome::Data(data)
}

/// GET EVENT STATUS NOTIFICATION (0x4a): no event pending. Windows
/// polls this to notice a disc change; our disc never changes.
fn get_event_status(cdb: &[u8; 16]) -> Outcome {
    let alloc = usize::from(be16(cdb, 7));
    let mut data = vec![0u8; 8];
    data[0..2].copy_from_slice(&6u16.to_be_bytes());
    // No event available, in a class the initiator asked about:
    // cdb[4] is a bitmap of requested classes (media = bit 4),
    // the response carries the class code. Echoing class 0 made
    // Windows keep re-polling for a media event that never came.
    let requested = cdb[4];
    let class = if requested == 0 {
        0
    } else {
        requested.trailing_zeros() as u8
    };
    data[2] = 0x80 | class;
    data[3] = 0x10; // media class supported
    data.truncate(alloc);
    Outcome::Data(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lun(number: u32, size: u64) -> Lun {
        Lun {
            number,
            kind: LunKind::Cd,
            name: format!("iso{number}.iso"),
            path: PathBuf::from(format!("/nonexistent/iso{number}.iso")),
            size,
        }
    }

    fn disk_lun(number: u32, size: u64) -> Lun {
        Lun {
            number,
            kind: LunKind::Disk,
            name: format!("disk{number}.img"),
            path: PathBuf::from(format!("/nonexistent/disk{number}.img")),
            size,
        }
    }

    fn check_of(outcome: Outcome) -> (u8, u8, u8) {
        match outcome {
            Outcome::Check(sense) => (sense[2], sense[12], sense[13]),
            _ => panic!("expected check condition"),
        }
    }

    fn cdb(bytes: &[u8]) -> [u8; 16] {
        let mut cdb = [0u8; 16];
        cdb[..bytes.len()].copy_from_slice(bytes);
        cdb
    }

    fn data_of(outcome: Outcome) -> Vec<u8> {
        match outcome {
            Outcome::Data(data) => data,
            _ => panic!("expected data outcome"),
        }
    }

    #[test]
    fn pdu_fields_sit_at_the_rfc_offsets() {
        // A SCSI command PDU as Windows sends it: opcode with the
        // final bit, LUN 2, ITT, expected length, CmdSN, CDB.
        let mut header = [0u8; 48];
        header[0] = 0x81;
        header[1] = 0xc1; // final, read, simple task
        header[9] = 2; // LUN
        put32(&mut header, 16, 0x1122_3344); // ITT
        put32(&mut header, 20, 2048); // expected data transfer length
        put32(&mut header, 24, 7); // CmdSN
        header[32] = 0x28; // READ(10)
        let pdu = Pdu {
            header,
            data: Vec::new(),
            noted: false,
        };
        assert_eq!(pdu.opcode(), OP_SCSI_CMD);
        assert!(!pdu.immediate());
        assert_eq!(pdu.lun(), 2);
        assert_eq!(pdu.itt(), 0x1122_3344);
        assert_eq!(pdu.cmd_sn(), 7);
        assert_eq!(be32(&pdu.header, 20), 2048);
    }

    #[test]
    fn text_pairs_round_trip() {
        let data = build_text(&[("AuthMethod", "None"), ("SessionType", "Discovery")]);
        let pairs = parse_text(&data);
        assert_eq!(text_value(&pairs, "AuthMethod"), Some("None"));
        assert_eq!(text_value(&pairs, "sessiontype"), Some("Discovery"));
        assert_eq!(text_value(&pairs, "TargetName"), None);
    }

    #[test]
    fn inquiry_says_cd_rom_and_unknown_lun_says_no_device() {
        let luns = vec![lun(0, 10 * SECTOR)];
        let data = data_of(execute(&cdb(&[0x12, 0, 0, 0, 96]), 0, &luns));
        assert_eq!(data[0], 0x05); // CD-ROM
        assert_eq!(data[1] & 0x80, 0x80); // removable
        assert_eq!(&data[8..16], b"ISOdroid");
        let missing = data_of(execute(&cdb(&[0x12, 0, 0, 0, 36]), 5, &luns));
        assert_eq!(missing[0], 0x7f);
        // EVPD supported pages lists 00, 80, 83.
        let pages = data_of(execute(&cdb(&[0x12, 1, 0x00, 0, 64]), 0, &luns));
        assert_eq!(&pages[4..7], &[0x00, 0x80, 0x83]);
        // Unknown page is an invalid field.
        match execute(&cdb(&[0x12, 1, 0x99, 0, 64]), 0, &luns) {
            Outcome::Check(sense) => assert_eq!((sense[2], sense[12]), (0x05, 0x24)),
            _ => panic!("expected check condition"),
        }
    }

    #[test]
    fn mode_sense_is_write_protected_with_capabilities_page() {
        let luns = vec![lun(0, 100 * SECTOR)];
        let data = data_of(execute(&cdb(&[0x1a, 0, 0x2a, 0, 255]), 0, &luns));
        assert_eq!(data[2], 0x80); // write protected
        assert_eq!(data[3], 8); // block descriptor follows
        // Block length in the descriptor is 2048.
        assert_eq!(&data[9..12], &[0x00, 0x08, 0x00]);
        assert_eq!(data[12], 0x2a); // capabilities page
        assert_eq!(usize::from(data[0]), data.len() - 1);
        let ten = data_of(execute(
            &cdb(&[0x5a, 0, 0x3f, 0, 0, 0, 0, 0, 255]),
            0,
            &luns,
        ));
        assert_eq!(ten[3], 0x80);
        assert_eq!(usize::from(be16(&ten, 0)), ten.len() - 2);
    }

    #[test]
    fn capabilities_page_says_dvd_read_and_no_write() {
        let luns = vec![lun(0, 600_000 * SECTOR)];
        let data = data_of(execute(&cdb(&[0x1a, 0, 0x2a, 0, 255]), 0, &luns));
        // Page starts after the 4-byte header + 8-byte descriptor.
        assert_eq!(data[12], 0x2a);
        assert_eq!(data[14] & 0x08, 0x08); // DVD-ROM read
        assert_eq!(data[15], 0x00); // write capabilities: none
        assert_eq!(data[18] >> 5, 0x01); // tray loading mechanism
    }

    #[test]
    fn read_toc_full_format_and_event_class_echo() {
        let luns = vec![lun(0, 1000 * SECTOR)];
        let toc = data_of(execute(
            &cdb(&[0x43, 0x02, 0x02, 0, 0, 0, 1, 0xff, 0xff]),
            0,
            &luns,
        ));
        assert_eq!(usize::from(be16(&toc, 0)), toc.len() - 2);
        assert_eq!(toc[7], 0xa0); // first descriptor point
        // GET EVENT STATUS echoes the requested (media) class.
        let event = data_of(execute(
            &cdb(&[0x4a, 0x01, 0, 0, 0x10, 0, 0, 0, 8]),
            0,
            &luns,
        ));
        assert_eq!(event[2], 0x84); // NEA + media class (bitmap bit 4)
        assert_eq!(event[3] & 0x10, 0x10); // media class supported
    }

    #[test]
    fn read_capacity_and_read_bounds() {
        // 5000 bytes is three sectors, the last one partial.
        let luns = vec![lun(1, 5000)];
        let capacity = data_of(execute(&cdb(&[0x25]), 1, &luns));
        assert_eq!(be32(&capacity, 0), 2); // last LBA
        assert_eq!(be32(&capacity, 4), 2048);
        // Reading the partial last sector streams a full sector.
        match execute(&cdb(&[0x28, 0, 0, 0, 0, 2, 0, 0, 1]), 1, &luns) {
            Outcome::Read { offset, length, .. } => {
                assert_eq!(offset, 4096);
                assert_eq!(length, 2048);
            }
            _ => panic!("expected read outcome"),
        }
        // Past the end is LBA out of range.
        match execute(&cdb(&[0x28, 0, 0, 0, 0, 3, 0, 0, 1]), 1, &luns) {
            Outcome::Check(sense) => {
                assert_eq!((sense[2], sense[12], sense[13]), (0x05, 0x21, 0x00));
            }
            _ => panic!("expected check condition"),
        }
        // Running past the end truncates to what is there.
        match execute(&cdb(&[0x28, 0, 0, 0, 0, 2, 0, 0, 10]), 1, &luns) {
            Outcome::Read { length, .. } => assert_eq!(length, 2048),
            _ => panic!("expected read outcome"),
        }
    }

    #[test]
    fn report_luns_lists_every_iso() {
        let luns = vec![lun(0, SECTOR), lun(2, SECTOR)];
        let data = data_of(execute(
            &cdb(&[0xa0, 0, 0, 0, 0, 0, 0, 0, 0, 64]),
            0,
            &luns,
        ));
        assert_eq!(be32(&data, 0), 16);
        assert_eq!(data[9], 0);
        assert_eq!(data[17], 2);
    }

    #[test]
    fn writes_are_refused_and_unknown_opcodes_checked() {
        let luns = vec![lun(0, SECTOR)];
        match execute(&cdb(&[0x2a]), 0, &luns) {
            Outcome::Check(sense) => assert_eq!((sense[2], sense[12]), (0x07, 0x27)),
            _ => panic!("expected check condition"),
        }
        match execute(&cdb(&[0xff]), 0, &luns) {
            Outcome::Check(sense) => assert_eq!((sense[2], sense[12]), (0x05, 0x20)),
            _ => panic!("expected check condition"),
        }
    }

    #[test]
    fn get_configuration_profile_follows_size() {
        let small = vec![lun(0, 500_000_000)];
        let data = data_of(execute(
            &cdb(&[0x46, 0, 0, 0, 0, 0, 0, 0xff, 0xff]),
            0,
            &small,
        ));
        assert_eq!(be16(&data, 6), 0x0008); // CD-ROM
        let big = vec![lun(0, 1_100_000_000)];
        let data = data_of(execute(
            &cdb(&[0x46, 0, 0, 0, 0, 0, 0, 0xff, 0xff]),
            0,
            &big,
        ));
        assert_eq!(be16(&data, 6), 0x0010); // DVD-ROM
    }
    #[test]
    fn map_parses_legacy_cd_and_disk_lines() {
        let entries = parse_map(
            "0\tHotPE.iso\n1\tdisk\tdata.img\n2\tcd\ttools.iso\n",
        );
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].kind, LunKind::Cd);
        assert_eq!(entries[1].kind, LunKind::Disk);
        assert_eq!(entries[1].name, "data.img");
        assert_eq!(entries[2].kind, LunKind::Cd);
        // CRLF, comments and blank lines are tolerated.
        let entries = parse_map("# note\n\n3\tdisk\tD.IMG\r\n");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].number, 3);
    }

    #[test]
    fn map_rejects_paths_non_img_disks_and_duplicates() {
        let entries = parse_map(
            "0\tdisk\tiso.iso\n\
             1\tdisk\t../evil.img\n\
             2\tdisk\tsub/data.img\n\
             3\trw\tdata.img\n\
             256\tcd\tx.iso\n\
             4\tcd\tfirst.iso\n\
             4\tdisk\tsecond.img\n\
             5\tcd\textra\tfields.iso\n",
        );
        // Only the first LUN-4 line survives.
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "first.iso");
        assert_eq!(entries[0].kind, LunKind::Cd);
    }

    #[test]
    fn inquiry_says_fixed_direct_access_disk() {
        let luns = vec![disk_lun(1, 100 * DISK_SECTOR)];
        let data = data_of(execute(&cdb(&[0x12, 0, 0, 0, 96]), 1, &luns));
        assert_eq!(data[0], 0x00); // direct-access device
        assert_eq!(data[1] & 0x80, 0x00); // not removable
        assert_eq!(&data[16..24], b"iSCSI DI");
        // VPD pages carry the disk type byte too.
        let pages = data_of(execute(&cdb(&[0x12, 1, 0x00, 0, 64]), 1, &luns));
        assert_eq!(pages[0], 0x00);
        assert_eq!(&pages[4..7], &[0x00, 0x80, 0x83]);
        let serial = data_of(execute(&cdb(&[0x12, 1, 0x80, 0, 64]), 1, &luns));
        assert!(serial[4..].starts_with(b"ISODROID-DISK"));
        // Same image at another LUN keeps its identity.
        let moved = vec![disk_lun(7, 100 * DISK_SECTOR)];
        let mut renamed = moved[0].clone();
        renamed.name = "disk1.img".to_string();
        let serial2 = data_of(execute(&cdb(&[0x12, 1, 0x80, 0, 64]), 7, &[renamed]));
        assert_eq!(serial, serial2);
    }

    #[test]
    fn disk_mode_sense_is_writable_with_512_descriptor() {
        let luns = vec![disk_lun(0, 1000 * DISK_SECTOR)];
        let data = data_of(execute(&cdb(&[0x1a, 0, 0x3f, 0, 255]), 0, &luns));
        assert_eq!(data[2] & 0x80, 0x00); // WP clear
        assert_eq!(data[3], 8); // block descriptor follows
        assert_eq!(&data[9..12], &[0x00, 0x02, 0x00]); // 512
        // Pages 01, 08 (WCE set), 0a -- and no CD page 2a.
        assert_eq!(data[12], 0x01);
        let caching_at = 12 + 12;
        assert_eq!(data[caching_at], 0x08);
        assert_eq!(data[caching_at + 2] & 0x04, 0x04); // WCE
        assert_eq!(data[caching_at + 20], 0x0a);
        assert_eq!(usize::from(data[0]), data.len() - 1);
        let ten = data_of(execute(
            &cdb(&[0x5a, 0, 0x08, 0, 0, 0, 0, 0, 255]),
            0,
            &luns,
        ));
        assert_eq!(ten[3] & 0x80, 0x00);
        assert_eq!(usize::from(be16(&ten, 6)), 8);
        // The CD capabilities page does not exist on a disk.
        assert_eq!(
            check_of(execute(&cdb(&[0x1a, 0, 0x2a, 0, 255]), 0, &luns)),
            (0x05, 0x24, 0x00)
        );
    }

    #[test]
    fn disk_capacity_and_strict_read_bounds() {
        // 1000 whole sectors plus a partial tail that stays hidden.
        let luns = vec![disk_lun(0, 1000 * DISK_SECTOR + 100)];
        assert_eq!(luns[0].sectors(), 1000);
        let capacity = data_of(execute(&cdb(&[0x25]), 0, &luns));
        assert_eq!(be32(&capacity, 0), 999); // last LBA
        assert_eq!(be32(&capacity, 4), 512);
        match execute(&cdb(&[0x28, 0, 0, 0, 3, 0xe7, 0, 0, 1]), 0, &luns) {
            Outcome::Read { offset, length, disk, .. } => {
                assert_eq!(offset, 999 * 512);
                assert_eq!(length, 512);
                assert!(disk);
            }
            _ => panic!("expected read outcome"),
        }
        // Running past the end is refused whole on a disk.
        assert_eq!(
            check_of(execute(&cdb(&[0x28, 0, 0, 0, 3, 0xe7, 0, 0, 2]), 0, &luns)),
            (0x05, 0x21, 0x00)
        );
    }

    #[test]
    fn disk_writes_validate_range_before_any_r2t() {
        let luns = vec![disk_lun(0, 100 * DISK_SECTOR)];
        // WRITE(10) lba 90, 10 blocks, FUA set: exactly to the end.
        match execute(&cdb(&[0x2a, 0x08, 0, 0, 0, 90, 0, 0, 10]), 0, &luns) {
            Outcome::Write { lba, blocks, fua, .. } => {
                assert_eq!((lba, blocks, fua), (90, 10, true));
            }
            _ => panic!("expected write outcome"),
        }
        // One block past the end, and starting at the end: CHECK
        // CONDITION LBA out of range, no data collected.
        assert_eq!(
            check_of(execute(&cdb(&[0x2a, 0, 0, 0, 0, 90, 0, 0, 11]), 0, &luns)),
            (0x05, 0x21, 0x00)
        );
        assert_eq!(
            check_of(execute(&cdb(&[0x2a, 0, 0, 0, 0, 100, 0, 0, 1]), 0, &luns)),
            (0x05, 0x21, 0x00)
        );
        // WRITE(6): count byte 0 means 256 blocks.
        match execute(&cdb(&[0x0a, 0, 0, 5, 0]), 0, &vec![disk_lun(0, 1000 * DISK_SECTOR)]) {
            Outcome::Write { lba, blocks, fua, .. } => {
                assert_eq!((lba, blocks, fua), (5, 256, false));
            }
            _ => panic!("expected write outcome"),
        }
        // WRITE(12) and WRITE(16) parse their wider fields.
        match execute(
            &cdb(&[0xaa, 0, 0, 0, 0, 7, 0, 0, 0, 3]),
            0,
            &luns,
        ) {
            Outcome::Write { lba, blocks, .. } => assert_eq!((lba, blocks), (7, 3)),
            _ => panic!("expected write outcome"),
        }
        match execute(
            &cdb(&[0x8a, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 2]),
            0,
            &luns,
        ) {
            Outcome::Write { lba, blocks, .. } => assert_eq!((lba, blocks), (9, 2)),
            _ => panic!("expected write outcome"),
        }
        // Zero blocks is a no-op GOOD, even at the end.
        match execute(&cdb(&[0x2a, 0, 0, 0, 0, 100, 0, 0, 0]), 0, &luns) {
            Outcome::Good => {}
            _ => panic!("expected good outcome"),
        }
    }

    #[test]
    fn disk_format_and_cd_commands_are_refused() {
        let luns = vec![disk_lun(0, 100 * DISK_SECTOR)];
        // FORMAT UNIT on a disk: invalid opcode, image untouched.
        assert_eq!(
            check_of(execute(&cdb(&[0x04]), 0, &luns)),
            (0x05, 0x20, 0x00)
        );
        // WRITE AND VERIFY / GET CONFIGURATION / READ TOC are not
        // disk commands here.
        for opcode in [0x2e, 0x46, 0x43, 0xbe] {
            assert_eq!(
                check_of(execute(&cdb(&[opcode]), 0, &luns)),
                (0x05, 0x20, 0x00),
                "opcode {opcode:#x}"
            );
        }
        // SYNCHRONIZE CACHE asks for a real fsync on a disk and
        // is a no-op GOOD on a CD.
        match execute(&cdb(&[0x35]), 0, &luns) {
            Outcome::Sync { .. } => {}
            _ => panic!("expected sync outcome"),
        }
        match execute(&cdb(&[0x35]), 0, &vec![lun(0, SECTOR)]) {
            Outcome::Good => {}
            _ => panic!("expected good outcome"),
        }
    }

    #[test]
    fn write_assembler_tracks_holes_overlaps_and_completion() {
        // Immediate 512 + unsolicited 512, then R2T bursts.
        let mut asm = WriteAssembler::new(4096);
        asm.add(0, 512).unwrap();
        asm.add(512, 512).unwrap();
        assert_eq!(asm.first_hole(), 1024);
        assert_eq!(asm.hole_len(), 3072);
        assert!(!asm.complete());
        // Out-of-order chunk leaves a hole the next R2T fills.
        asm.add(2048, 1024).unwrap();
        assert_eq!(asm.first_hole(), 1024);
        assert_eq!(asm.hole_len(), 1024);
        // Overlap and past-the-end are protocol errors.
        assert!(asm.add(512, 512).is_err());
        assert!(asm.add(4096, 512).is_err());
        assert!(asm.add(4000, 200).is_err());
        asm.add(1024, 1024).unwrap();
        asm.add(3072, 1024).unwrap();
        assert!(asm.complete());
        assert_eq!(asm.first_hole(), 4096);
        assert_eq!(asm.hole_len(), 0);
    }

    #[test]
    fn r2t_header_sits_at_the_rfc_offsets() {
        let mut lun_field = [0u8; 8];
        lun_field[1] = 3;
        let header = build_r2t(
            lun_field,
            0x1122_3344, // ITT
            0x5566_7788, // TTT
            41,          // StatSN (next, not consumed)
            9,           // ExpCmdSN
            40,          // MaxCmdSN
            2,           // R2TSN
            262_144,     // BufferOffset
            131_072,     // DesiredDataTransferLength
        );
        assert_eq!(header[0], OP_R2T);
        assert_eq!(header[9], 3);
        assert_eq!(be32(&header, 16), 0x1122_3344);
        assert_eq!(be32(&header, 20), 0x5566_7788);
        assert_eq!(be32(&header, 24), 41);
        assert_eq!(be32(&header, 28), 9);
        assert_eq!(be32(&header, 32), 40);
        assert_eq!(be32(&header, 36), 2);
        assert_eq!(be32(&header, 40), 262_144);
        assert_eq!(be32(&header, 44), 131_072);
    }

    #[test]
    fn tsihs_are_unique_nonzero_and_released() {
        let info = |peer: &str| SessionInfo {
            initiator: "iqn.test".to_string(),
            peer: peer.to_string(),
            discovery: false,
            isid: [1, 2, 3, 4, 5, 6],
            shutdown: None,
        };
        let (a, _) = allocate_tsih(info("10.0.0.1:1")).unwrap();
        let (b, _) = allocate_tsih(info("10.0.0.2:2")).unwrap();
        assert_ne!(a, 0);
        assert_ne!(b, 0);
        assert_ne!(a, b);
        release_session(a);
        release_session(b);
    }

    #[test]
    fn writable_disk_is_claimed_by_one_session_only() {
        // A real image file so the claim's open+flock runs.
        let path = std::env::temp_dir().join(format!(
            "isodroid-iscsi-claim-test-{}.img",
            std::process::id()
        ));
        std::fs::write(&path, vec![0u8; 4096]).unwrap();
        let disk = Lun {
            number: 1,
            kind: LunKind::Disk,
            name: "claim-test.img".to_string(),
            path: path.clone(),
            size: 4096,
        };
        let first = allocate_tsih(SessionInfo {
            initiator: "iqn.first".to_string(),
            peer: "10.0.0.1:1".to_string(),
            discovery: false,
            isid: [1; 6],
            shutdown: None,
        })
        .unwrap()
        .0;
        let second = allocate_tsih(SessionInfo {
            initiator: "iqn.second".to_string(),
            peer: "10.0.0.2:2".to_string(),
            discovery: false,
            isid: [2; 6],
            shutdown: None,
        })
        .unwrap()
        .0;
        assert!(matches!(
            try_claim(first, "iqn.first", "10.0.0.1:1", &disk),
            ClaimOutcome::Claimed
        ));
        // Re-claim by the holder is fine; the other machine is
        // refused and told who holds it.
        assert!(matches!(
            try_claim(first, "iqn.first", "10.0.0.1:1", &disk),
            ClaimOutcome::Claimed
        ));
        match try_claim(second, "iqn.second", "10.0.0.2:2", &disk) {
            ClaimOutcome::HeldBy { tsih, .. } => assert_eq!(tsih, first),
            _ => panic!("expected held-by outcome"),
        }
        // Once the holder disconnects, the disk frees up.
        let released = release_session(first);
        assert_eq!(released, vec![(1, "claim-test.img".to_string())]);
        assert!(matches!(
            try_claim(second, "iqn.second", "10.0.0.2:2", &disk),
            ClaimOutcome::Claimed
        ));
        release_session(second);
        let _ = std::fs::remove_file(&path);
    }

}
