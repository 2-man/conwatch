//! "Network scanner": devices on the local network, from the ARP cache plus an optional ping sweep.
//! Works on Windows (`arp -a`) and macOS (`arp -an`).

use crate::event::Event;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

/// Parse `arp` output into (ip, mac) pairs. Skips broadcast/multicast/incomplete.
pub fn parse_arp(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut ip = None;
        let mut mac = None;
        for tok in line.split(|c: char| c.is_whitespace() || c == '(' || c == ')') {
            if ip.is_none() && tok.parse::<Ipv4Addr>().is_ok() {
                ip = Some(tok.to_string());
            } else if mac.is_none() && is_mac(tok) {
                mac = Some(normalize_mac(tok));
            }
        }
        if let (Some(ip), Some(mac)) = (ip, mac) {
            let first: u8 = ip.split('.').next().and_then(|x| x.parse().ok()).unwrap_or(0);
            if mac != "ff:ff:ff:ff:ff:ff" && !mac.starts_with("01:00:5e") && first < 224 {
                out.push((ip, mac));
            }
        }
    }
    out
}

fn is_mac(t: &str) -> bool {
    let sep = if t.contains('-') { '-' } else { ':' };
    let parts: Vec<_> = t.split(sep).collect();
    parts.len() == 6 && parts.iter().all(|p| !p.is_empty() && p.len() <= 2 && u8::from_str_radix(p, 16).is_ok())
}

/// `a:b:c:d:e:f` / `AA-BB-...` -> `aa:bb:cc:dd:ee:ff` (macOS prints single digits without leading zeros).
fn normalize_mac(t: &str) -> String {
    let sep = if t.contains('-') { '-' } else { ':' };
    t.split(sep).map(|p| format!("{:0>2}", p.to_lowercase())).collect::<Vec<_>>().join(":")
}

/// This machine's primary IPv4 address (no packets are sent; used to find the local /24).
pub fn local_ipv4() -> Option<Ipv4Addr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("8.8.8.8:80").ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(v) => Some(v),
        _ => None,
    }
}

/// An IPv4 interface of this computer with a real hardware address.
#[derive(Debug, Clone)]
pub struct LocalIface {
    pub ip: Ipv4Addr,
    pub mac: String,
    /// Subnet prefix length of the address (24 if unknown).
    pub prefix: u8,
}

/// All local IPv4 interfaces (no loopback / link-local / virtual-without-MAC adapters).
pub fn local_ifaces() -> Vec<LocalIface> {
    let nets = sysinfo::Networks::new_with_refreshed_list();
    let mut out = Vec::new();
    for data in nets.values() {
        let mac = data.mac_address().to_string().to_lowercase();
        if mac == "00:00:00:00:00:00" {
            continue;
        }
        for n in data.ip_networks() {
            if let IpAddr::V4(ip) = n.addr {
                if !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() {
                    out.push(LocalIface { ip, mac: mac.clone(), prefix: if n.prefix == 0 { 24 } else { n.prefix } });
                }
            }
        }
    }
    out
}

fn same_subnet(a: Ipv4Addr, b: Ipv4Addr, prefix: u8) -> bool {
    let mask = u32::MAX << (32 - prefix.clamp(8, 30) as u32);
    u32::from(a) & mask == u32::from(b) & mask
}

/// Addresses to probe for one interface: its own subnet, but never more than a /23 (510 hosts)
/// around the address, so a big corporate network is not flooded.
pub fn scan_targets(ip: Ipv4Addr, prefix: u8) -> Vec<Ipv4Addr> {
    let p = prefix.clamp(23, 30) as u32;
    let mask = u32::MAX << (32 - p);
    let net = u32::from(ip) & mask;
    let bcast = net | !mask;
    (net + 1..bcast).map(Ipv4Addr::from).filter(|a| *a != ip).collect()
}

/// Local interfaces that sit in the same /24 as one of the given device addresses
/// (the ARP cache never lists the host itself, so we add it ourselves).
pub fn local_devices_for(device_ips: &[String]) -> Vec<(String, String)> {
    let peers: Vec<Ipv4Addr> = device_ips.iter().filter_map(|i| i.parse().ok()).collect();
    local_ifaces()
        .into_iter()
        .filter(|i| peers.iter().any(|p| *p != i.ip && same_subnet(*p, i.ip, i.prefix)))
        .map(|i| (i.ip.to_string(), i.mac))
        .collect()
}

fn arp_table() -> Vec<(String, String)> {
    let args: &[&str] = if cfg!(windows) { &["-a"] } else { &["-an"] };
    crate::no_window(Command::new("arp").args(args))
        .output()
        .map(|o| parse_arp(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

/// Ask every address of the local subnet(s) for its hardware address, then merge with the ARP table.
/// Windows: native ICMP echo plus the ARP table (no child processes per address), 32 worker threads.
/// Elsewhere: one `ping` per address. Blocks for a few seconds; call from a background thread.
pub fn scan() -> Vec<(String, String)> {
    let mut targets: Vec<Ipv4Addr> = Vec::new();
    let mine: Vec<Ipv4Addr> = local_ifaces().iter().map(|i| i.ip).collect();
    let mut seen_nets: Vec<(u32, u8)> = Vec::new();
    for i in local_ifaces() {
        // Point-to-point links (/31, /32: VPN tunnels) have no neighbours to discover.
        if !i.ip.is_private() || seen_nets.len() >= 4 || i.prefix > 30 {
            continue;
        }
        let key = (u32::from(i.ip) & (u32::MAX << (32 - i.prefix.clamp(23, 30) as u32)), i.prefix.clamp(23, 30));
        if seen_nets.contains(&key) {
            continue;
        }
        seen_nets.push(key);
        targets.extend(scan_targets(i.ip, i.prefix).into_iter().filter(|t| !mine.contains(t)));
    }
    let found: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let queue = Arc::new(Mutex::new(targets));
    let workers: Vec<_> = (0..32)
        .map(|_| {
            let (queue, found) = (queue.clone(), found.clone());
            thread::spawn(move || loop {
                let Some(ip) = queue.lock().unwrap().pop() else { break };
                if let Some(mac) = probe(ip) {
                    found.lock().unwrap().push((ip.to_string(), mac));
                }
            })
        })
        .collect();
    for w in workers {
        let _ = w.join();
    }
    let mut out = found.lock().unwrap().clone();
    for (ip, mac) in arp_table() {
        if !out.iter().any(|(i, _)| *i == ip) {
            out.push((ip, mac));
        }
    }
    out
}

/// Windows: one native ICMP echo with a 300 ms timeout (no child process). Even if the host drops the echo,
/// sending to it makes Windows resolve its hardware address, which the ARP table then contains.
#[cfg(windows)]
fn probe(ip: Ipv4Addr) -> Option<String> {
    use windows::Win32::NetworkManagement::IpHelper::{IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho};
    unsafe {
        let h = IcmpCreateFile().ok()?;
        let payload = [0u8; 8];
        let mut reply = [0u8; 256];
        let _ = IcmpSendEcho(h, u32::from_ne_bytes(ip.octets()), payload.as_ptr() as *const _, payload.len() as u16, None, reply.as_mut_ptr() as *mut _, reply.len() as u32, 300);
        let _ = IcmpCloseHandle(h);
    }
    None
}

#[cfg(not(windows))]
fn probe(ip: Ipv4Addr) -> Option<String> {
    let mut c = Command::new("ping");
    c.args(["-c", "1", "-W", "1", &ip.to_string()]);
    let _ = crate::no_window(&mut c).stdout(std::process::Stdio::null()).status();
    None
}

#[derive(Default)]
pub struct LanScanner {
    known: HashSet<String>,
    primed: bool,
}

impl LanScanner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn devices(&self) -> Vec<(String, String)> {
        arp_table()
    }

    /// Emits `DeviceSeen` for MAC addresses not seen before (first call only primes).
    pub fn poll(&mut self) -> Vec<Event> {
        let mut ev = Vec::new();
        for (ip, mac) in self.devices() {
            if self.known.insert(mac.clone()) && self.primed {
                ev.push(Event::DeviceSeen { ip, mac });
            }
        }
        self.primed = true;
        ev
    }
}

/// Default gateways from `route print` lines `0.0.0.0 0.0.0.0 <gateway> ...`.
pub fn parse_gateways(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 3 && f[0] == "0.0.0.0" && f[1] == "0.0.0.0" && f[2].parse::<std::net::Ipv4Addr>().is_ok()).then(|| f[2].to_string())
        })
        .collect()
}

/// System default gateways (cached for a minute; empty if unknown).
pub fn default_gateways() -> Vec<String> {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    static CACHE: Mutex<Option<(Instant, Vec<String>)>> = Mutex::new(None);
    let mut c = CACHE.lock().unwrap();
    if let Some((t, v)) = c.as_ref() {
        if t.elapsed() < Duration::from_secs(60) {
            return v.clone();
        }
    }
    #[cfg(windows)]
    let v = crate::no_window(std::process::Command::new("route").args(["print", "-4", "0.0.0.0"]))
        .output()
        .map(|o| parse_gateways(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    #[cfg(not(windows))]
    let v: Vec<String> = Vec::new();
    *c = Some((Instant::now(), v.clone()));
    v
}

#[cfg(test)]
mod tests {
    #[test]
    fn scan_targets_follow_the_prefix_but_are_capped() {
        let ip: Ipv4Addr = "192.168.5.20".parse().unwrap();
        assert_eq!(scan_targets(ip, 24).len(), 253);
        assert_eq!(scan_targets(ip, 28).len(), 13);
        assert_eq!(scan_targets("10.1.2.3".parse().unwrap(), 8).len(), 509, "a /8 is capped to a /23");
        assert!(same_subnet("10.0.0.1".parse().unwrap(), "10.0.3.9".parse().unwrap(), 22));
        assert!(!same_subnet("10.0.0.1".parse().unwrap(), "10.0.4.9".parse().unwrap(), 22));
    }

    #[test]
    fn parses_default_gateways() {
        let out = "Active Routes:\nNetwork Destination        Netmask          Gateway       Interface  Metric\n          0.0.0.0          0.0.0.0    192.168.100.1   192.168.100.19     25\n        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331\n";
        assert_eq!(super::parse_gateways(out), vec!["192.168.100.1".to_string()]);
        assert!(super::parse_gateways("nothing").is_empty());
    }

    use super::*;
    #[test]
    fn parses_windows_and_mac() {
        let w = "  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic\n  224.0.0.22  01-00-5e-00-00-16  static\n";
        assert_eq!(parse_arp(w), vec![("192.168.1.1".into(), "aa:bb:cc:dd:ee:ff".into())]);
        let m = "? (192.168.1.5) at a:b:c:d:e:f on en0 ifscope [ethernet]\n";
        assert_eq!(parse_arp(m), vec![("192.168.1.5".into(), "0a:0b:0c:0d:0e:0f".into())]);
    }
}
