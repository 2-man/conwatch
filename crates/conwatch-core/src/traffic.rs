//! Total network throughput sampler (all interfaces, no admin rights needed).

use crate::event::Event;
use std::time::Instant;
use sysinfo::Networks;

pub struct TrafficSampler {
    nets: Networks,
    last: Instant,
    ifaces: Vec<(String, u64, u64)>,
}

impl Default for TrafficSampler {
    fn default() -> Self {
        Self::new()
    }
}

/// Windows lists filter drivers bound to an adapter (VirtualBox, Npcap, QoS...) as extra interfaces named
/// "<adapter>-<driver>-0000" that carry the same bytes; counting them would multiply the traffic.
/// Loopback is not network traffic at all.
pub fn is_duplicate_binding(name: &str, all: &[&String]) -> bool {
    let low = name.to_lowercase();
    if low.contains("loopback") || low == "lo" {
        return true;
    }
    // Binding names look like "<adapter>-<driver name>-0000": same prefix AND an instance suffix "-00NN".
    // A separate adapter such as "Ethernet-Backup" has no such suffix and is kept.
    let b = name.as_bytes();
    let has_suffix = b.len() > 5 && b[b.len() - 5] == b'-' && b[b.len() - 4..b.len() - 2] == *b"00" && b[b.len() - 2..].iter().all(|c| c.is_ascii_digit());
    has_suffix && all.iter().any(|o| o.as_str() != name && name.len() > o.len() + 1 && name.starts_with(o.as_str()) && b[o.len()] == b'-')
}

impl TrafficSampler {
    pub fn new() -> Self {
        let mut nets = Networks::new_with_refreshed_list();
        nets.refresh(true);
        Self { nets, last: Instant::now(), ifaces: Vec::new() }
    }

    /// Per-interface (name, rx, tx) bytes of the last `sample` (only interfaces that moved data).
    pub fn ifaces(&self) -> &[(String, u64, u64)] {
        &self.ifaces
    }

    /// Bytes moved since the previous call.
    pub fn sample(&mut self) -> Event {
        self.nets.refresh(true);
        let (mut rx, mut tx) = (0, 0);
        self.ifaces.clear();
        let names: Vec<&String> = self.nets.keys().collect();
        for (name, n) in self.nets.iter() {
            if is_duplicate_binding(name, &names) {
                continue;
            }
            rx += n.received();
            tx += n.transmitted();
            if n.received() + n.transmitted() > 0 {
                self.ifaces.push((name.clone(), n.received(), n.transmitted()));
            }
        }
        let now = Instant::now();
        let ms = now.duration_since(self.last).as_millis() as u64;
        self.last = now;
        Event::TrafficSample { rx_bytes: rx, tx_bytes: tx, interval_ms: ms.max(1) }
    }
}

#[cfg(test)]
mod tests {
    use super::is_duplicate_binding;

    #[test]
    fn filter_driver_bindings_are_not_counted_twice() {
        let n: Vec<String> = ["Ethernet 2", "Ethernet 2-VirtualBox NDIS Light-Weight Filter-0000", "Ethernet 2-Npcap Packet Driver (NPCAP)-0000", "Wi-Fi", "Wi-Fi-Backup", "Wi-Fi-2026", "Loopback Pseudo-Interface 1"].map(String::from).to_vec();
        let all: Vec<&String> = n.iter().collect();
        let kept: Vec<&str> = n.iter().filter(|x| !is_duplicate_binding(x, &all)).map(|x| x.as_str()).collect();
        assert_eq!(kept, vec!["Ethernet 2", "Wi-Fi", "Wi-Fi-Backup", "Wi-Fi-2026"]);
    }
}
