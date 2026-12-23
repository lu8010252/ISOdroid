//! Minimal read-only iSCSI target that exposes every ISO in the served
//! folder as a CD-ROM LUN.
//!
//! Why: a PE image booted with wimboot only gets its WIM. The external
//! tool packages (HotPE's HotProgMods and friends) stay inside the ISO,
//! so the PE desktop comes up with half its tools missing. With this
//! target the user opens the iSCSI initiator inside the PE, quick
//! connects to the phone's address, and the ISO appears as a CD drive
//! with the tools on it.
//!
//! One target, one LUN per ISO: the initiator's quick connect discovers
//! the target by address alone, and a single connection mounts every
//! ISO at once. The app writes www/iscsi.map with one line per ISO
//! (`<lun><TAB><file name>`); the map is re-read for every login and
//! every command, so refreshing the menu takes effect without a
//! restart, the same way wimboot.map works for the HTTP server.
//!
//! Scope: no authentication (read-only ISOs on the LAN the PXE server
//! already serves), no digests, no writes, no R2T (nothing is ever
//! written), ErrorRecoveryLevel 0. Commands on one connection are
//! handled in order; the initiator may pipeline them, TCP buffers the
//! rest. The socket binds the advertised PXE address only, not every
//! interface.

use crate::net::resolve;
use crate::Job;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::thread;
use std::time::Duration;

/// The one target this server offers.
pub const TARGET_NAME: &str = "iqn.2026-12.isodroid:iso";
/// A CD-ROM sector.
const SECTOR: u64 = 2048;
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
const OP_REJECT: u8 = 0x3f;

const FLAG_FINAL: u8 = 0x80;
const FLAG_IMMEDIATE: u8 = 0x40;

/// Session ids handed out to normal sessions.
static NEXT_TSIH: AtomicU16 = AtomicU16::new(1);

/// One ISO exposed as a CD-ROM LUN.
#[derive(Clone)]
struct Lun {
    number: u32,
    name: String,
    path: PathBuf,
    size: u64,
}

impl Lun {
    /// Whole sectors in the image; a trailing partial sector still
    /// counts, it is served zero-padded.
    fn sectors(&self) -> u64 {
        self.size.div_ceil(SECTOR)
    }
}

/// Reads www/iscsi.map. A missing or unreadable map means no LUNs; the
/// target still answers discovery so the initiator shows it.
fn load_luns(www_dir: &str) -> Vec<Lun> {
    let mut luns = Vec::new();
    let map = match std::fs::read_to_string(std::path::Path::new(www_dir).join("iscsi.map")) {
        Ok(map) => map,
        Err(_) => return luns,
    };
    for line in map.lines() {
        let mut fields = line.split('\t');
        let number: u32 = match fields.next().and_then(|v| v.trim().parse().ok()) {
            Some(number) if number < 256 => number,
            _ => continue,
        };
        let name = match fields.next() {
            Some(name) if !name.is_empty() && !name.contains('/') && !name.contains('\\') => {
                name.to_string()
            }
            _ => continue,
        };
        // The ISO is a plain file of the served folder, never a path.
        let path = match resolve(www_dir, &name) {
            Some(path) => path,
            None => continue,
        };
        let size = match std::fs::metadata(&path) {
            Ok(meta) if meta.is_file() && meta.len() > 0 => meta.len(),
            _ => continue,
        };
        if luns.iter().any(|lun: &Lun| lun.number == number) {
            continue;
        }
        luns.push(Lun { number, name, path, size });
    }
    luns.sort_by_key(|lun| lun.number);
    luns
}

/// Serves the iSCSI target on the advertised PXE address.
pub fn serve(job: Job) {
    let listener = match TcpListener::bind((job.ip.as_str(), job.iscsi_port)) {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("iscsi: bind {}:{} failed: {err}", job.ip, job.iscsi_port);
            return;
        }
    };
    let luns = load_luns(&job.www_dir);
    println!(
        "iscsi: target {TARGET_NAME} on {}:{} with {} iso lun(s)",
        job.ip,
        job.iscsi_port,
        luns.len()
    );
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(_) => continue,
        };
        let shared = job.clone();
        let spawned = thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                let peer = stream
                    .peer_addr()
                    .map(|addr| addr.to_string())
                    .unwrap_or_else(|_| "?".to_string());
                match handle(stream, &shared) {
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
    Ok(Some(Pdu { header, data }))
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
}

impl Session {
    fn new() -> Session {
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
        }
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

/// Handles one initiator connection until it logs out or drops.
fn handle(stream: TcpStream, job: &Job) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    // A PE sitting in a menu must not hold the connection forever,
    // but a slow tool load is fine: ten idle minutes is the limit.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(600)));
    let mut reader = stream.try_clone()?;
    let mut writer = stream;
    let mut session = Session::new();
    loop {
        let pdu = match read_pdu(&mut reader)? {
            Some(pdu) => pdu,
            None => return Ok(()),
        };
        match pdu.opcode() {
            OP_LOGIN_REQ => {
                if !login(&mut writer, job, &mut session, &pdu)? {
                    return Ok(());
                }
            }
            OP_TEXT_REQ => {
                session.note_cmd_sn(&pdu);
                text(&mut writer, job, &mut session, &pdu)?;
            }
            OP_NOP_OUT => {
                session.note_cmd_sn(&pdu);
                // An ITT of all ones is a NOP-Out that wants no answer.
                if pdu.itt() != 0xffff_ffff {
                    let mut header = [0u8; 48];
                    header[0] = OP_NOP_IN;
                    header[1] = FLAG_FINAL;
                    header[8..16].copy_from_slice(&pdu.header[8..16]);
                    put32(&mut header, 16, pdu.itt());
                    put32(&mut header, 20, 0xffff_ffff);
                    session.stamp(&mut header, true);
                    // The ping data comes back as it was sent.
                    write_pdu(&mut writer, &mut header, &pdu.data)?;
                }
            }
            OP_SCSI_CMD => {
                session.note_cmd_sn(&pdu);
                if !session.full_feature || session.discovery {
                    reject(&mut writer, &mut session, &pdu, 0x03)?;
                    continue;
                }
                scsi(&mut writer, job, &mut session, &pdu)?;
            }
            OP_TASK_MGMT => {
                session.note_cmd_sn(&pdu);
                // Nothing is ever queued here, so abort/reset always
                // finds its task already finished.
                let mut header = [0u8; 48];
                header[0] = OP_TASK_MGMT_RSP;
                header[1] = FLAG_FINAL;
                header[2] = 0x00; // function complete
                put32(&mut header, 16, pdu.itt());
                session.stamp(&mut header, true);
                write_pdu(&mut writer, &mut header, &[])?;
            }
            OP_LOGOUT_REQ => {
                session.note_cmd_sn(&pdu);
                let mut header = [0u8; 48];
                header[0] = OP_LOGOUT_RSP;
                header[1] = FLAG_FINAL;
                header[2] = 0x00; // connection closed normally
                put32(&mut header, 16, pdu.itt());
                session.stamp(&mut header, true);
                // Time2Wait and Time2Retain stay zero: reconnect at once.
                write_pdu(&mut writer, &mut header, &[])?;
                eprintln!("iscsi: logout");
                return Ok(());
            }
            OP_DATA_OUT => {
                // Read-only target with InitialR2T=Yes: data-out is
                // never asked for. The segment is already consumed,
                // reject the PDU and keep the session.
                reject(&mut writer, &mut session, &pdu, 0x03)?;
            }
            _ => {
                reject(&mut writer, &mut session, &pdu, 0x09)?;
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
    // The first Login Request of the leading connection has I=0 and
    // consumes its CmdSN; later login requests are immediate and
    // carry the next CmdSN without consuming it. ExpCmdSN in the
    // response must acknowledge accordingly, or a strict initiator
    // (Windows) drops the session.
    session.note_cmd_sn(pdu);
    session.login_count += 1;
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
    if let Some(auth) = text_value(&pairs, "AuthMethod") {
        if !auth
            .split(',')
            .any(|method| method.trim().eq_ignore_ascii_case("None"))
        {
            // Initiator error: authentication failure. Only None is
            // on offer, the ISOs are read-only.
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
    let mut answer: Vec<(&str, String)> = Vec::new();
    if current_stage == 0 {
        if text_value(&pairs, "AuthMethod").is_some() {
            answer.push(("AuthMethod", "None".to_string()));
        }
        if text_value(&pairs, "HeaderDigest").is_some() {
            answer.push(("HeaderDigest", "None".to_string()));
        }
        if text_value(&pairs, "DataDigest").is_some() {
            answer.push(("DataDigest", "None".to_string()));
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
        if offered("MaxConnections") {
            answer.push(("MaxConnections", "1".to_string()));
        }
        if offered("InitialR2T") {
            answer.push(("InitialR2T", "Yes".to_string()));
        }
        if offered("ImmediateData") {
            answer.push(("ImmediateData", "No".to_string()));
        }
        if offered("MaxBurstLength") {
            answer.push(("MaxBurstLength", num("MaxBurstLength", MAX_SEGMENT).to_string()));
        }
        if offered("FirstBurstLength") {
            answer.push(("FirstBurstLength", num("FirstBurstLength", 64 * 1024).to_string()));
        }
        if offered("MaxOutstandingR2T") {
            answer.push(("MaxOutstandingR2T", "1".to_string()));
        }
        if offered("DataPDUInOrder") {
            answer.push(("DataPDUInOrder", "Yes".to_string()));
        }
        if offered("DataSequenceInOrder") {
            answer.push(("DataSequenceInOrder", "Yes".to_string()));
        }
        if offered("DefaultTime2Wait") {
            answer.push(("DefaultTime2Wait", "2".to_string()));
        }
        if offered("DefaultTime2Retain") {
            answer.push(("DefaultTime2Retain", "20".to_string()));
        }
        if offered("ErrorRecoveryLevel") {
            answer.push(("ErrorRecoveryLevel", "0".to_string()));
        }
        // Our own receive limit, the initiator sizes its PDUs by it.
        answer.push(("MaxRecvDataSegmentLength", MAX_SEGMENT.to_string()));
        answer.push(("TargetAlias", "ISOdroid".to_string()));
    }
    // The portal group serving this login, in the first response.
    // Required when TargetName was given; harmless and expected by
    // Windows quick connect in discovery too.
    if session.login_count == 1 && status_class == 0 {
        answer.push(("TargetPortalGroupTag", "1".to_string()));
    }
    let answer_refs: Vec<(&str, &str)> = answer
        .iter()
        .map(|(key, value)| (*key, value.as_str()))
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
        session.tsih = NEXT_TSIH.fetch_add(1, Ordering::Relaxed).max(1);
    }
    put16(&mut header, 14, session.tsih);
    put32(&mut header, 16, pdu.itt());
    session.stamp(&mut header, true);
    header[36] = status_class;
    header[37] = status_detail;
    eprintln!(
        "iscsi: login #{} csg={} nsg={} transit={} imm={} cmd_sn={} exp_cmd_sn={} stat_sn={} tsih={} discovery={} keys=[{}] answer=[{}] status={}/{}",
        session.login_count,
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
        answer.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(","),
        status_class,
        status_detail
    );
    write_pdu(writer, &mut header, &data)?;

    if status_class != 0 {
        eprintln!(
            "iscsi: login refused (class {status_class} detail {status_detail})"
        );
        return Ok(false);
    }
    if transit && next_stage == 3 {
        session.full_feature = true;
        if !session.logged_in {
            session.logged_in = true;
            let initiator = if session.initiator.is_empty() {
                "?"
            } else {
                session.initiator.as_str()
            };
            let luns = load_luns(&job.www_dir);
            if session.discovery {
                eprintln!("iscsi: discovery login from {initiator}");
            } else {
                eprintln!(
                    "iscsi: {initiator} connected to {TARGET_NAME}, {} lun(s): {}",
                    luns.len(),
                    luns.iter()
                        .map(|lun| format!("{}={}", lun.number, lun.name))
                        .collect::<Vec<_>>()
                        .join(", ")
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

/// Runs one SCSI command and sends its data and status.
fn scsi(
    writer: &mut TcpStream,
    job: &Job,
    session: &mut Session,
    pdu: &Pdu,
) -> io::Result<()> {
    let cdb: [u8; 16] = pdu.header[32..48].try_into().unwrap_or([0u8; 16]);
    let expected = be32(&pdu.header, 20);
    let luns = load_luns(&job.www_dir);
    let outcome = execute(&cdb, pdu.lun(), &luns);
    match outcome {
        Outcome::Check(sense) => {
            let mut header = [0u8; 48];
            header[0] = OP_SCSI_RSP;
            // No data moved: the whole expected length is residual.
            if expected > 0 {
                header[1] = 0x02; // residual underflow
                put32(&mut header, 44, expected);
            }
            header[2] = 0x00; // command completed at target
            header[3] = 0x02; // CHECK CONDITION
            put32(&mut header, 16, pdu.itt());
            put32(&mut header, 36, 0); // SNACK tag
            session.stamp(&mut header, true);
            // Sense data rides in the data segment behind its length.
            let mut data = Vec::with_capacity(2 + sense.len());
            data.extend_from_slice(&(sense.len() as u16).to_be_bytes());
            data.extend_from_slice(&sense);
            write_pdu(writer, &mut header, &data)
        }
        Outcome::Good => {
            let mut header = [0u8; 48];
            header[0] = OP_SCSI_RSP;
            if expected > 0 {
                header[1] = 0x02;
                put32(&mut header, 44, expected);
            }
            header[3] = 0x00; // GOOD
            put32(&mut header, 16, pdu.itt());
            session.stamp(&mut header, true);
            write_pdu(writer, &mut header, &[])
        }
        Outcome::Data(bytes) => {
            send_data(writer, session, pdu, expected, bytes.len() as u64, |sink| {
                sink.write_all(&bytes)
            })
        }
        Outcome::Read { path, offset, length } => {
            // Only the expected part is read from disk; anything past
            // it would be dropped as overflow residual anyway.
            let streamed = length.min(u64::from(expected));
            send_data(writer, session, pdu, expected, length, |sink| {
                stream_file(sink, &path, offset, streamed)
            })
        }
    }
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
    /// GOOD streaming a range of a file (zero-padded past the end).
    Read { path: PathBuf, offset: u64, length: u64 },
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

/// Runs one CDB against the LUN list. Pure apart from reading file
/// metadata already in the list, so it is unit-testable.
fn execute(cdb: &[u8; 16], lun_number: u32, luns: &[Lun]) -> Outcome {
    let opcode = cdb[0];
    // REPORT LUNS is answered for any LUN, it is how the initiator
    // learns which LUNs exist.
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
            data.extend_from_slice(&(SECTOR as u32).to_be_bytes());
            Outcome::Data(data)
        }
        // READ CAPACITY(16), service action 0x10
        0x9e if cdb[1] & 0x1f == 0x10 => {
            let alloc = be32(cdb, 10) as usize;
            let mut data = vec![0u8; 32];
            data[0..8].copy_from_slice(&lun.sectors().saturating_sub(1).to_be_bytes());
            data[8..12].copy_from_slice(&(SECTOR as u32).to_be_bytes());
            data.truncate(alloc);
            Outcome::Data(data)
        }
        // READ(6) / READ(10) / READ(12) / READ(16)
        0x08 => {
            let lba = u64::from(be32(cdb, 0) & 0x001f_ffff);
            let blocks = if cdb[4] == 0 { 256 } else { u64::from(cdb[4]) };
            read_blocks(lun, lba, blocks)
        }
        0x28 => read_blocks(
            lun,
            u64::from(be32(cdb, 2)),
            u64::from(be16(cdb, 7)),
        ),
        0xa8 => read_blocks(
            lun,
            u64::from(be32(cdb, 2)),
            u64::from(be32(cdb, 6)),
        ),
        0x88 => {
            let lba = u64::from_be_bytes(cdb[2..10].try_into().unwrap_or([0u8; 8]));
            read_blocks(lun, lba, u64::from(be32(cdb, 10)))
        }
        // READ CD: only plain user data, which is READ(10) by
        // another name. Raw sectors and subchannel do not exist in
        // an ISO file.
        0xbe => {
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
        0x46 => get_configuration(cdb, lun),
        0x43 => read_toc(cdb, lun),
        0x51 => read_disc_information(cdb, lun),
        0x52 => read_track_information(cdb, lun),
        0x4a => get_event_status(cdb),
        // MECHANISM STATUS: a plain tray drive, nothing to report.
        0xbd => {
            let alloc = usize::from(be16(cdb, 8));
            Outcome::Data(vec![0u8; alloc.min(8)])
        }
        // GET PERFORMANCE: header with no descriptors.
        0xac => {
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
            data[9] = (SECTOR >> 16) as u8;
            data[10] = (SECTOR >> 8) as u8;
            data[11] = SECTOR as u8;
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
        // Harmless housekeeping a CD drive answers with GOOD:
        // PREVENT/ALLOW MEDIUM REMOVAL, START STOP UNIT, SEEK(10),
        // SYNCHRONIZE CACHE(10/16), SET CD SPEED, PAUSE/RESUME,
        // STOP PLAY/SCAN, SEND DIAGNOSTIC (self-test only).
        0x1e | 0x1b | 0x2b | 0x35 | 0x91 | 0xbb | 0x4b | 0x4e => Outcome::Good,
        0x1d if cdb[1] & 0x04 != 0 => Outcome::Good,
        // Writes and formatting: the disc is read-only. WRITE(6/10/
        // 12/16), WRITE AND VERIFY, FORMAT UNIT, BLANK, CLOSE
        // TRACK/SESSION. Status is returned without an R2T, so the
        // initiator never sends the data.
        0x0a | 0x2a | 0xaa | 0x8a | 0x2e | 0x04 | 0xa1 | 0x5b => {
            check(0x07, 0x27, 0x00) // data protect, write protected
        }
        // Invalid command operation code.
        _ => check(0x05, 0x20, 0x00),
    }
}

/// READ of `blocks` sectors starting at `lba`.
fn read_blocks(lun: &Lun, lba: u64, blocks: u64) -> Outcome {
    if blocks == 0 {
        return Outcome::Good;
    }
    let sectors = lun.sectors();
    if lba >= sectors {
        // Logical block address out of range.
        return check(0x05, 0x21, 0x00);
    }
    // A read running past the end transfers what is there; the
    // residual underflow tells the initiator it was short.
    let available = sectors - lba;
    let take = blocks.min(available);
    Outcome::Read {
        path: lun.path.clone(),
        offset: lba * SECTOR,
        length: take * SECTOR,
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

/// INQUIRY (0x12), standard data and the vital product pages Windows
/// asks for. A LUN that does not exist answers with the peripheral
/// qualifier that says so, instead of failing.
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
    if !evpd {
        let mut data = vec![0u8; 96];
        data[0] = 0x05; // CD-ROM device
        data[1] = 0x80; // removable medium
        data[2] = 0x05; // SPC-3
        data[3] = 0x02; // response data format 2
        data[4] = 91; // additional length
        data[8..16].copy_from_slice(b"ISOdroid");
        data[16..32].copy_from_slice(b"ISO CD-ROM      ");
        data[32..36].copy_from_slice(b"1.0 ");
        data.truncate(alloc);
        return Outcome::Data(data);
    }
    let mut data = vec![0x05, page, 0, 0];
    match page {
        // Supported VPD pages.
        0x00 => data.extend_from_slice(&[0x00, 0x80, 0x83]),
        // Unit serial number.
        0x80 => {
            data.extend_from_slice(format!("ISODROID-ISO{}", lun.number).as_bytes());
        }
        // Device identification: one EUI-64 designator, stable per
        // LUN so Windows recognises the drive across reconnects.
        0x83 => {
            data.extend_from_slice(&[0x01, 0x82, 0x00, 0x08]);
            data.extend_from_slice(b"ISODROID");
            data[11] = lun.number as u8;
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

/// MODE SENSE(6) and MODE SENSE(10). The write-protect bit in the
/// device-specific parameter is what tells Windows the disc cannot
/// be written; page 0x2a carries the CD capabilities.
fn mode_sense(cdb: &[u8; 16], lun: &Lun, ten: bool) -> Outcome {
    let page_code = cdb[2] & 0x3f;
    let disable_block_descriptors = cdb[1] & 0x08 != 0;
    let alloc = if ten {
        usize::from(be16(cdb, 7))
    } else {
        usize::from(cdb[4])
    };

    // Read/write error recovery: no retries to configure.
    let error_recovery = mode_page(0x01, &[0u8; 10]);
    // Caching: nothing cached on the phone side worth reporting.
    let caching = mode_page(0x08, &[0u8; 18]);
    // CD-ROM capabilities and mechanical status (MMC page 2Ah):
    // reads CD and DVD, writes nothing, tray loading.
    let mut caps_body = [0u8; 18];
    caps_body[0] = 0x01; // CD-R read
    caps_body[1] = 0x01; // DVD-ROM read
    caps_body[5] = 0x20; // tray type loading mechanism
    caps_body[6] = 0xff; // maximum read speed, high byte
    caps_body[7] = 0xff;
    caps_body[12] = 0xff; // current read speed, high byte
    caps_body[13] = 0xff;
    let capabilities = mode_page(0x2a, &caps_body);

    let pages = match page_code {
        0x01 => error_recovery,
        0x08 => caching,
        0x2a => capabilities,
        0x3f => {
            let mut all = error_recovery;
            all.extend_from_slice(&caching);
            all.extend_from_slice(&capabilities);
            all
        }
        _ => return invalid_field(),
    };

    let mut data = Vec::new();
    if ten {
        data.extend_from_slice(&[0, 0]); // mode data length, filled below
        data.push(0x00); // medium type: default
        data.push(0x80); // device-specific: write protected
        data.push(0);
        data.push(0);
        let descriptor_len: u16 = if disable_block_descriptors { 0 } else { 8 };
        data.extend_from_slice(&descriptor_len.to_be_bytes());
    } else {
        data.push(0); // mode data length, filled below
        data.push(0x00); // medium type: default
        data.push(0x80); // device-specific: write protected
        data.push(if disable_block_descriptors { 0 } else { 8 });
    }
    if !disable_block_descriptors {
        let blocks = lun.sectors().min(0x00ff_ffff) as u32;
        data.push(0); // density code
        data.extend_from_slice(&blocks.to_be_bytes()[1..4]);
        data.push(0);
        data.extend_from_slice(&(SECTOR as u32).to_be_bytes()[1..4]);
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
    features.push((0x0003, 1, true, true, vec![0x40, 0, 0, 0]));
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
    data.truncate(alloc);
    Outcome::Data(data)
}

/// GET EVENT STATUS NOTIFICATION (0x4a): no event pending. Windows
/// polls this to notice a disc change; our disc never changes.
fn get_event_status(cdb: &[u8; 16]) -> Outcome {
    let alloc = usize::from(be16(cdb, 7));
    let mut data = vec![0u8; 8];
    data[0..2].copy_from_slice(&6u16.to_be_bytes());
    data[2] = 0x80; // no event available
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
            name: format!("iso{number}.iso"),
            path: PathBuf::from(format!("/nonexistent/iso{number}.iso")),
            size,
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
        let pdu = Pdu { header, data: Vec::new() };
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
}
