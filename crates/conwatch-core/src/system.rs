//! Hardware resource sampler (CPU, memory, disk throughput) for the System tab.

use sysinfo::{DiskRefreshKind, Disks, MemoryRefreshKind, System};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SystemSample {
    pub ts: i64,
    /// Percent, 0..100.
    pub cpu: f32,
    pub mem_used: u64,
    pub mem_total: u64,
    /// Bytes per second, normalised by the real time since the previous sample.
    pub disk_read: u64,
    pub disk_write: u64,
    /// GPU utilisation 0..100 (busiest engine type); negative = not available.
    pub gpu: f32,
}

/// GPU utilisation from the Windows performance counters (via `typeperf`), polled by a helper thread only
/// while somebody looks at it (it spawns a process, so it must not run all the time).
struct GpuProbe {
    value: std::sync::Arc<std::sync::atomic::AtomicI32>,
}

static WANTED_AT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// Ask for GPU measurements to continue (call while the System view is open).
pub fn want_gpu(now: i64) {
    WANTED_AT.store(now, std::sync::atomic::Ordering::Relaxed);
}

/// Parse the two CSV lines of `typeperf -sc 1` into the busiest engine type's total percentage.
pub fn parse_gpu_csv(text: &str) -> Option<f32> {
    let rows: Vec<Vec<String>> = text
        .lines()
        .filter(|l| l.starts_with('"'))
        .map(|l| l.trim().trim_matches('"').split("\",\"").map(|c| c.to_string()).collect())
        .collect();
    if rows.len() < 2 {
        return None;
    }
    let mut by_type: std::collections::HashMap<String, f32> = Default::default();
    for (h, v) in rows[0].iter().zip(rows[1].iter()).skip(1) {
        let Some(t) = h.split("engtype_").nth(1).and_then(|t| t.split(')').next()) else { continue };
        if let Ok(x) = v.trim().parse::<f32>() {
            *by_type.entry(t.to_string()).or_default() += x;
        }
    }
    by_type.values().cloned().fold(None, |m: Option<f32>, v| Some(m.map_or(v, |m| m.max(v)))).map(|v| v.clamp(0.0, 100.0))
}

impl GpuProbe {
    fn start() -> Self {
        use std::sync::atomic::{AtomicI32, Ordering};
        use std::sync::Arc;
        let value = Arc::new(AtomicI32::new(-100));
        #[cfg(windows)]
        {
            let v = value.clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(4));
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
                if now - WANTED_AT.load(Ordering::Relaxed) > 30 {
                    continue;
                }
                let mut c = std::process::Command::new("typeperf");
                c.args(["\\GPU Engine(*)\\Utilization Percentage", "-sc", "1"]);
                let out = crate::no_window(&mut c).output().ok().and_then(|o| parse_gpu_csv(&String::from_utf8_lossy(&o.stdout)));
                v.store(out.map(|x| (x * 100.0) as i32).unwrap_or(-100), Ordering::Relaxed);
            });
        }
        Self { value }
    }
}

pub struct SystemSampler {
    gpu: GpuProbe,
    sys: System,
    disks: Disks,
    last: std::time::Instant,
}

impl Default for SystemSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemSampler {
    pub fn new() -> Self {
        let mut sys = System::new();
        sys.refresh_cpu_usage();
        let mut disks = Disks::new_with_refreshed_list();
        disks.refresh_specifics(true, DiskRefreshKind::nothing().with_io_usage());
        Self { sys, disks, last: std::time::Instant::now(), gpu: GpuProbe::start() }
    }

    pub fn sample(&mut self, ts: i64) -> SystemSample {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());
        self.disks.refresh_specifics(true, DiskRefreshKind::nothing().with_io_usage());
        let now = std::time::Instant::now();
        let ms = (now.duration_since(self.last).as_millis() as u64).max(1);
        self.last = now;
        let (mut r, mut w) = (0u64, 0u64);
        for d in self.disks.list() {
            let u = d.usage();
            r += u.read_bytes;
            w += u.written_bytes;
        }
        SystemSample {
            ts,
            cpu: self.sys.global_cpu_usage(),
            mem_used: self.sys.used_memory(),
            mem_total: self.sys.total_memory(),
            disk_read: r.saturating_mul(1000) / ms,
            disk_write: w.saturating_mul(1000) / ms,
            gpu: self.gpu.value.load(std::sync::atomic::Ordering::Relaxed) as f32 / 100.0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_gpu_counters() {
        let t = "\"(PDH-CSV 4.0)\",\"\\\\H\\GPU Engine(pid_1_eng_0_engtype_3D)\\Utilization Percentage\",\"\\\\H\\GPU Engine(pid_2_eng_0_engtype_3D)\\Utilization Percentage\",\"\\\\H\\GPU Engine(pid_2_eng_1_engtype_Copy)\\Utilization Percentage\"\n\"12/17/2026 10:00:00.000\",\"10.5\",\"20\",\"3\"\n";
        assert_eq!(parse_gpu_csv(t), Some(30.5));
        assert_eq!(parse_gpu_csv("nothing"), None);
    }

    #[test]
    fn samples_are_sane() {
        let mut s = SystemSampler::new();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let x = s.sample(1);
        assert!(x.mem_total > 0 && x.mem_used <= x.mem_total);
        assert!((0.0..=100.0).contains(&x.cpu));
    }
}
