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

/// GPU utilisation from the Windows performance counters (PDH, native API, no child process).
/// Measured by a helper thread only while somebody looks at the System view.
struct GpuProbe {
    value: std::sync::Arc<std::sync::atomic::AtomicI32>,
}

static WANTED_AT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// Ask for GPU measurements to continue (call while the System view is open).
pub fn want_gpu(now: i64) {
    WANTED_AT.store(now, std::sync::atomic::Ordering::Relaxed);
}

/// Busiest single engine, from counter instances like `pid_12_luid_0x0_0xD7AB_phys_0_eng_0_engtype_3D`.
/// Per engine (LUID, physical adapter, engine number) the percentages of all processes add up; the result is
/// the largest such sum, capped to 0..100. Two engines of one card are never added together.
pub fn gpu_percent(instances: &[(String, f64)]) -> Option<f32> {
    let mut sums: std::collections::HashMap<(String, String), f64> = Default::default();
    for (name, v) in instances {
        let Some(typ) = name.split("engtype_").nth(1) else { continue };
        // One engine = LUID + physical adapter + engine number; processes sharing it add up.
        let engine = name.split("luid_").nth(1).and_then(|r| r.split("_engtype_").next()).unwrap_or("");
        let _ = typ;
        *sums.entry((engine.to_string(), String::new())).or_default() += v.max(0.0);
    }
    sums.values().cloned().fold(None, |m: Option<f64>, v| Some(m.map_or(v, |m| m.max(v)))).map(|v| v.clamp(0.0, 100.0) as f32)
}

/// Read "\GPU Engine(*)\Utilization Percentage" once (two collections 1 s apart, as rate counters need).
#[cfg(windows)]
fn read_gpu_counters() -> Option<Vec<(String, f64)>> {
    use windows::core::{w, PWSTR};
    use windows::Win32::System::Performance::*;
    unsafe {
        let mut query = 0isize;
        if PdhOpenQueryW(None, 0, &mut query) != 0 {
            return None;
        }
        let mut counter = 0isize;
        let mut out = None;
        if PdhAddEnglishCounterW(query, w!("\\GPU Engine(*)\\Utilization Percentage"), 0, &mut counter) == 0 {
            PdhCollectQueryData(query);
            std::thread::sleep(std::time::Duration::from_millis(1000));
            if PdhCollectQueryData(query) == 0 {
                let (mut bytes, mut count) = (0u32, 0u32);
                // First call reports the needed buffer size (PDH_MORE_DATA).
                PdhGetFormattedCounterArrayW(counter, PDH_FMT_DOUBLE, &mut bytes, &mut count, None);
                if bytes > 0 {
                    let mut buf = vec![0u8; bytes as usize + 64];
                    let items = buf.as_mut_ptr() as *mut PDH_FMT_COUNTERVALUE_ITEM_W;
                    if PdhGetFormattedCounterArrayW(counter, PDH_FMT_DOUBLE, &mut bytes, &mut count, Some(items)) == 0 {
                        let mut v = Vec::with_capacity(count as usize);
                        for i in 0..count as usize {
                            let it = &*items.add(i);
                            let name: PWSTR = it.szName;
                            if it.FmtValue.CStatus == 0 && !name.is_null() {
                                v.push((name.to_string().unwrap_or_default(), it.FmtValue.Anonymous.doubleValue));
                            }
                        }
                        out = Some(v);
                    }
                }
            }
        }
        PdhCloseQuery(query);
        out
    }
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
                std::thread::sleep(std::time::Duration::from_secs(3));
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
                if now - WANTED_AT.load(Ordering::Relaxed) > 30 {
                    continue;
                }
                let out = read_gpu_counters().and_then(|i| gpu_percent(&i));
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
    fn gpu_percent_is_per_gpu_and_engine() {
        let i = |n: &str, v: f64| (n.to_string(), v);
        let inst = vec![
            i("pid_1_luid_0x0_0xA_phys_0_eng_0_engtype_3D", 10.5),
            i("pid_2_luid_0x0_0xA_phys_0_eng_0_engtype_3D", 20.0),
            i("pid_2_luid_0x0_0xA_phys_0_eng_1_engtype_Copy", 3.0),
            i("pid_3_luid_0x0_0xB_phys_1_eng_0_engtype_3D", 40.0),
        ];
        assert_eq!(gpu_percent(&inst), Some(40.0), "two GPUs must not be added together");
        assert_eq!(gpu_percent(&inst[..3]), Some(30.5));
        let two_engines = vec![i("pid_1_luid_0x0_0xA_phys_0_eng_0_engtype_3D", 45.0), i("pid_1_luid_0x0_0xA_phys_0_eng_3_engtype_3D", 50.0)];
        assert_eq!(gpu_percent(&two_engines), Some(50.0), "two 3D engines of one card are not summed");
        assert_eq!(gpu_percent(&[i("pid_1_luid_0x0_0xA_phys_0_eng_0_engtype_3D", 250.0)]), Some(100.0));
        assert_eq!(gpu_percent(&[]), None);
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
