//! Root-run helper that turns the phone into a netboot server.
//!
//! The app hands over a job file with the interface to serve on, the address
//! to advertise and the directory that holds the iPXE loader, the boot script
//! and the image to serve. The helper then
//!
//!  - answers PXE DHCP queries (proxy mode: the router keeps assigning
//!    addresses, the helper only adds the boot file options),
//!  - serves the iPXE loader over TFTP,
//!  - serves the boot script and the image over HTTP,
//!  - exposes the ISOs as read-only iSCSI CD-ROMs, so a PE that was
//!    booted with wimboot can mount its own ISO for the tool packages
//!    that are not inside the WIM.
//!
//! It stays in the foreground and is killed by the start script.

mod dhcp;
mod http;
mod iscsi;
mod net;
mod tftp;

use std::collections::HashMap;
use std::fs;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::thread;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: isodroid_netboot <job-file>");
        std::process::exit(2);
    }
    let job = match load_job(&args[1]) {
        Ok(job) => job,
        Err(err) => {
            eprintln!("job: {err}");
            std::process::exit(1);
        }
    };
    let job = Arc::new(job);
    // One line with every binding detail, so the log shows which interface
    // the daemon actually listens on even before any PC sends a packet.
    println!(
        "Ready {} {} | iface={} route={} dhcp={} proxy={} tftp={} http={} iscsi={} mode={} boot={} upstream={}",
        job.ip,
        job.http_port,
        if job.iface.is_empty() { "all" } else { job.iface.as_str() },
        if job.route_iface.is_empty() { "auto" } else { job.route_iface.as_str() },
        job.dhcp_port,
        4011,
        job.tftp_port,
        job.http_port,
        job.iscsi_port,
        format!("{}/{}", job.mode, job.dhcp_mode),
        if job.boot_file.is_empty() { "auto" } else { job.boot_file.as_str() },
        job.upstream.map(|ip| ip.to_string()).unwrap_or_else(|| "broadcast".to_string()),
    );

    // MODE=iscsi runs the iSCSI target alone, so the ISOs can be
    // shared as CD drives without starting PXE (no DHCP/TFTP/HTTP).
    let iscsi_only = job.mode == "iscsi";
    let mut workers = Vec::new();
    if !iscsi_only {
        let shared = job.as_ref().clone();
        workers.push(thread::spawn(move || dhcp::serve(shared)));
    }
    if !iscsi_only {
        let shared = job.as_ref().clone();
        workers.push(thread::spawn(move || tftp::serve(shared)));
    }
    if !iscsi_only {
        let shared = job.as_ref().clone();
        workers.push(thread::spawn(move || http::serve(shared)));
    }
    {
        let shared = job.as_ref().clone();
        workers.push(thread::spawn(move || iscsi::serve(shared)));
    }
    for worker in workers {
        let _ = worker.join();
    }
}

#[derive(Clone)]
struct Job {
    iface: String,
    mac: Option<[u8; 6]>,
    ip: String,
    dhcp_port: u16,
    tftp_port: u16,
    http_port: u16,
    iscsi_port: u16,
    www_dir: String,
    dhcp_mode: String,
    /// "pxe" for the full netboot server, "iscsi" for the target alone.
    mode: String,
    boot_file: String,
    /// The DHCP server of the router, the phone relays the requests to it.
    upstream: Option<Ipv4Addr>,
    /// The interface the relayed requests have to leave through.
    route_iface: String,
}

/// Reads the job file. Values are plain KEY=VALUE lines with optional single
/// quotes, the same shape the SMB server job uses.
fn load_job(path: &str) -> Result<Job, String> {
    let text = fs::read_to_string(path).map_err(|err| format!("read {path}: {err}"))?;
    // Nothing in the job file is secret, but it must not stay behind.
    let _ = fs::remove_file(path);

    let mut values: HashMap<String, String> = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = match line.split_once('=') {
            Some(pair) => pair,
            None => continue,
        };
        let value = value.trim();
        let value = match value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) {
            Some(inner) => inner,
            None => value,
        };
        values.insert(key.trim().to_string(), value.to_string());
    }

    let ip = values
        .get("IP")
        .cloned()
        .ok_or_else(|| "IP missing".to_string())?;
    let www_dir = values
        .get("WWW_DIR")
        .cloned()
        .ok_or_else(|| "WWW_DIR missing".to_string())?;
    // The MAC is only used to skip the phone's own DHCP request. Android
    // hides it from apps, so it may be missing: carry on without it.
    let mac = parse_mac(values.get("MAC").map(|v| v.as_str()).unwrap_or(""));

    Ok(Job {
        iface: values.get("IFACE").cloned().unwrap_or_default(),
        mac,
        ip,
        dhcp_port: number(&values, "DHCP_PORT", 67),
        tftp_port: number(&values, "TFTP_PORT", 69),
        http_port: number(&values, "HTTP_PORT", 8080),
        iscsi_port: number(&values, "ISCSI_PORT", 3260),
        www_dir,
        dhcp_mode: values.get("DHCP_MODE").cloned().unwrap_or_else(|| "proxy".to_string()),
        mode: values.get("MODE").cloned().unwrap_or_else(|| "pxe".to_string()),
        boot_file: values.get("BOOT_FILE").cloned().unwrap_or_default(),
        upstream: values
            .get("UPSTREAM")
            .and_then(|value| crate::net::parse_ipv4(value))
            .map(Ipv4Addr::from),
        route_iface: values.get("ROUTE_IFACE").cloned().unwrap_or_default(),
    })
}

fn number(values: &HashMap<String, String>, key: &str, fallback: u16) -> u16 {
    values
        .get(key)
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(fallback)
}

fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let parts: Vec<&str> = text.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    for (index, part) in parts.iter().enumerate() {
        out[index] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(out)
}
