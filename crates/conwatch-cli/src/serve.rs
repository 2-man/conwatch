//! Local dashboard server. Binds to 127.0.0.1 only.

use crate::{build_engine, data_dir};
use conwatch_core::event::{Alert, AlertLevel, Event};
use conwatch_core::firewall::{self, Blocked, Dir};
use conwatch_core::icons;
use conwatch_core::lan::{self, LanScanner};
use conwatch_core::monitor::ConnectionMonitor;
use conwatch_core::procnet::{self, ProcCounters};
use conwatch_core::resolve::{is_public, Geo, HostResolver};
use conwatch_core::settings::Settings;
use conwatch_core::storage::{now_secs, Flow, Storage};
use conwatch_core::system::{SystemSample, SystemSampler};
use conwatch_core::traffic::TrafficSampler;
use conwatch_core::{vendor, Connection, Proto};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::{thread, time::Duration};
use tiny_http::{Header, Method, Request, Response, Server};

const INDEX: &str = include_str!("../ui/index.html");
const WORLD_SVG: &str = include_str!("../ui/world.svg");

/// Per-run secret embedded in the page we serve; POST requests must echo it in `X-ConWatch`.
fn session_token() -> &'static str {
    static T: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        use std::hash::{BuildHasher, Hasher};
        let mut out = String::new();
        for _ in 0..4 {
            // RandomState is seeded from the OS random generator.
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
            out.push_str(&format!("{:016x}", h.finish()));
        }
        out
    })
}

#[derive(Default)]
struct State {
    conns: Vec<Connection>,
    /// lower-case process name -> executable path (from live connections)
    exe_by_app: HashMap<String, String>,
    sys_hist: VecDeque<SystemSample>,
    /// bytes during the last second per application (rx, tx)
    app_rates: HashMap<String, (u64, u64)>,
    /// Whole-computer (rx, tx) bytes/s from the latest sample.
    total_rate: (u64, u64),
    spark: HashMap<String, VecDeque<u64>>,
    online: HashSet<String>,
    scanning: bool,
    blocked: Vec<Blocked>,
    /// Why the firewall rules could not be read (None = last read succeeded).
    fw_error: Option<String>,
    /// None = per-app tracking active; Some(reason) = unavailable.
    procnet_error: Option<String>,
    settings: Settings,
    spike_bps: Arc<AtomicU64>,
    new_app_alerts: Arc<AtomicBool>,
    resolver: HostResolver,
    geo: Option<Geo>,
    modules: Vec<String>,
    module_errors: Vec<String>,
    /// Events produced outside the collector loop (e.g. by a manual scan).
    extra: Vec<Event>,
    /// PNG icons by lower-case exe path (None = extraction failed; do not retry).
    icons: HashMap<String, Option<Arc<Vec<u8>>>>,
}

impl State {
    /// Host name for an address, unless reverse DNS is switched off.
    fn lookup_host(&self, ip: IpAddr) -> Option<String> {
        if self.settings.reverse_dns {
            self.resolver.lookup(ip)
        } else {
            None
        }
    }
}

type Shared = Arc<Mutex<State>>;
type Store = Arc<Mutex<Storage>>;

fn settings_path() -> std::path::PathBuf {
    data_dir().join("settings.json")
}

/// Never auto-block Windows components or ConWatch itself.
fn is_protected(exe: &str) -> bool {
    let norm = |s: &str| s.replace('/', "\\").to_lowercase();
    let e = norm(exe);
    let windir = std::env::var("SystemRoot").map(|w| norm(&w)).unwrap_or_else(|_| "c:\\windows".into());
    if e.starts_with(&format!("{windir}\\")) {
        return true;
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| norm(&d.to_string_lossy())))
        .map(|dir| e.starts_with(&format!("{dir}\\")))
        .unwrap_or(false)
}

/// Bind the dashboard, start background collection and serving threads, return immediately.
pub fn start(port: u16) -> Result<String, String> {
    let server = Server::http(("127.0.0.1", port)).map_err(|e| format!("cannot listen on 127.0.0.1:{port}: {e}"))?;
    let db_path = data_dir().join("conwatch.db");
    let store: Store = Arc::new(Mutex::new(Storage::open(&db_path)?));
    let state: Shared = Arc::new(Mutex::new(State::default()));
    {
        let mut s = state.lock().unwrap();
        s.settings = Settings::load(&settings_path());
        s.spike_bps.store(s.settings.spike_mb_s as u64 * 1024 * 1024, Ordering::Relaxed);
        s.new_app_alerts.store(s.settings.alert_new_apps, Ordering::Relaxed);
        s.geo = Geo::open(&data_dir().join("GeoLite2-Country.mmdb")).or_else(|| Geo::open(&data_dir().join("dbip-country-lite.mmdb")));
    }
    {
        let (state, store) = (state.clone(), store.clone());
        thread::spawn(move || collector(state, store));
    }
    {
        // netsh is slow (seconds): keep it off the sampling loop.
        let state = state.clone();
        thread::spawn(move || loop {
            let b = firewall::try_blocked();
            {
                let mut s = state.lock().unwrap();
                match b {
                    Ok(b) => {
                        s.blocked = b;
                        s.fw_error = None;
                    }
                    Err(e) => s.fw_error = Some(e),
                }
            }
            thread::sleep(Duration::from_secs(30));
        });
    }
    thread::spawn(move || {
        // One short-lived thread per request (bounded), so a slow report or a download
        // does not stall every other request.
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for req in server.incoming_requests() {
            if active.load(Ordering::Relaxed) >= 16 {
                let _ = req.respond(Response::from_string("{\"error\":\"busy\"}").with_status_code(503));
                continue;
            }
            active.fetch_add(1, Ordering::Relaxed);
            let (state, store, active) = (state.clone(), store.clone(), active.clone());
            thread::spawn(move || {
                handle(req, &state, &store);
                active.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });
    Ok(format!("http://127.0.0.1:{port}"))
}

pub fn run(port: u16, open: bool) {
    let url = match start(port) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    println!("ConWatch dashboard: {url}  (data: {})", data_dir().join("conwatch.db").display());
    if open {
        let _ = if cfg!(windows) {
            std::process::Command::new("cmd").args(["/C", "start", "", &url]).spawn()
        } else {
            std::process::Command::new("open").arg(&url).spawn()
        };
    }
    loop {
        thread::park();
    }
}

fn process_stem(exe: &str) -> String {
    std::path::Path::new(exe).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| exe.to_string())
}

fn collector(state: Shared, store: Store) {
    let (spike, newapp) = {
        let s = state.lock().unwrap();
        (s.spike_bps.clone(), s.new_app_alerts.clone())
    };
    let (mut engine, names, errors) = build_engine(spike, newapp);
    {
        let mut s = state.lock().unwrap();
        s.modules = names;
        s.module_errors = errors;
    }
    let counters = ProcCounters::default();
    let session = match procnet::start(counters.clone()) {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("per-application traffic disabled: {e}");
            state.lock().unwrap().procnet_error = Some(e);
            None
        }
    };
    let mut names: HashMap<u32, String> = HashMap::new();
    let mut exes: HashMap<u32, String> = HashMap::new();
    let mut mon = ConnectionMonitor::new();
    // Everything already talking to the network at startup counts as known.
    if let Ok(snap) = mon.snapshot() {
        let st = store.lock().unwrap();
        for c in &snap {
            st.mark_known(c.exe.as_deref().unwrap_or(&c.process));
        }
    }
    let lan_scanner = LanScanner::new();
    let mut traffic = TrafficSampler::new();
    let mut sysmon = SystemSampler::new();
    let mut lan_primed = store.lock().unwrap().devices().map(|d| !d.is_empty()).unwrap_or(false);
    let mut tick = 0u64;
    let mut last_iter = std::time::Instant::now();
    let mut budget_state: (i64, u8) = (0, 0);
    loop {
        thread::sleep(Duration::from_secs(1));
        // Real elapsed time (monotonic) so rates are bytes per second even when an iteration runs long.
        let dt = last_iter.elapsed().as_secs_f64().max(0.2);
        last_iter = std::time::Instant::now();
        let mut events = mon.poll().unwrap_or_default();
        // "New application" means never seen before, across restarts.
        {
            let st = store.lock().unwrap();
            events.retain(|e| match e {
                Event::AppFirstSeen { process, exe, .. } => {
                    if let Some(x) = exe {
                        // Remember the path right away: the process may be gone before the periodic save.
                        let _ = st.set_exes(&[(process.clone(), x.clone())]);
                    }
                    st.mark_known(exe.as_deref().unwrap_or(process))
                }
                _ => true,
            });
        }
        let sample_ev = traffic.sample();
        if let Event::TrafficSample { rx_bytes, tx_bytes, interval_ms } = &sample_ev {
            let ms = (*interval_ms).max(1);
            state.lock().unwrap().total_rate = (rx_bytes * 1000 / ms, tx_bytes * 1000 / ms);
        }
        events.push(sample_ev);
        if tick.is_multiple_of(10) {
            let devs = lan_scanner.devices();
            let st = store.lock().unwrap();
            let mut online = HashSet::new();
            for (ip, mac) in devs {
                online.insert(mac.clone());
                if st.upsert_device(&mac, &ip) && lan_primed {
                    events.push(Event::DeviceSeen { ip, mac });
                }
            }
            lan_primed = true;
            drop(st);
            state.lock().unwrap().online = online;
        }
        {
            let mut s = state.lock().unwrap();
            events.append(&mut s.extra);
            // Periodic active scan (opt-in), every 5 minutes.
            if s.settings.auto_scan && tick % 300 == 150 && !s.scanning {
                s.scanning = true;
                spawn_scan(state.clone(), store.clone());
            }
        }

        let mut all = engine.dispatch(events);
        if state.lock().unwrap().settings.auto_block_new_apps {
            let mut extra = Vec::new();
            for ev in &all {
                if let Event::AppFirstSeen { process, exe: Some(exe), .. } = ev {
                    if is_protected(exe) {
                        continue;
                    }
                    let (level, msg) = match firewall::block(exe) {
                        Ok(()) => (AlertLevel::Warning, format!("Automatically blocked new application: {process}")),
                        Err(e) => (AlertLevel::Critical, format!("Could not block {process}: {e}")),
                    };
                    extra.push(Event::Alert(Alert { level, source: "auto-block".into(), message: msg }));
                }
            }
            all.extend(extra);
        }

        // Data budget: warn once at 80% and once at 100% per billing cycle.
        if tick % 60 == 7 {
            let (limit_gb, day) = {
                let s = state.lock().unwrap();
                (s.settings.budget_gb, s.settings.budget_day)
            };
            if limit_gb > 0 {
                let start = conwatch_core::budget::cycle_start(now_secs(), day);
                let used = store.lock().unwrap().usage_since(start).map(|(r, t)| r + t).unwrap_or(0);
                let limit = limit_gb as u64 * 1_000_000_000;
                let level: u8 = if used >= limit { 2 } else if used * 10 >= limit * 8 { 1 } else { 0 };
                let prev = if budget_state.0 == start { budget_state.1 } else { 0 };
                if level > prev {
                    let (lvl, msg) = if level == 2 {
                        (AlertLevel::Critical, format!("Data budget reached: {:.1} GB of {} GB used this cycle", used as f64 / 1e9, limit_gb))
                    } else {
                        (AlertLevel::Warning, format!("80% of the data budget used: {:.1} GB of {} GB this cycle", used as f64 / 1e9, limit_gb))
                    };
                    all.push(Event::Alert(Alert { level: lvl, source: "data-budget".into(), message: msg }));
                }
                budget_state = (start, level.max(prev));
            }
        }

        // A known application whose file changed on disk (update, or tampering) since it was last seen.
        if tick % 60 == 30 {
            let running: HashSet<String> = state.lock().unwrap().conns.iter().filter_map(|c| c.exe.clone()).collect();
            let st = store.lock().unwrap();
            for exe in running {
                let Ok(m) = std::fs::metadata(&exe) else { continue };
                let size = m.len() as i64;
                let mtime = m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64).unwrap_or(0);
                match st.exe_stamp(&exe) {
                    Some(old) if old != (size, mtime) => {
                        st.set_exe_stamp(&exe, size, mtime);
                        all.push(Event::Alert(Alert {
                            level: AlertLevel::Info,
                            source: "app-update".into(),
                            message: format!("Application file changed since last seen: {} ({exe})", process_stem(&exe)),
                        }));
                    }
                    None => st.set_exe_stamp(&exe, size, mtime),
                    _ => {}
                }
            }
        }

        // Muted sources are dropped; the rest may raise a Windows notification.
        {
            let (muted, notify_on) = {
                let s = state.lock().unwrap();
                (s.settings.muted_sources.clone(), s.settings.notify)
            };
            all.retain(|e| !matches!(e, Event::Alert(a) if muted.contains(&a.source)));
            if notify_on {
                let important: Vec<&Alert> = all.iter().filter_map(|e| if let Event::Alert(a) = e { Some(a) } else { None }).filter(|a| a.level != AlertLevel::Info).collect();
                match important.len() {
                    0 => {}
                    1..=3 => {
                        for a in important {
                            conwatch_core::notify::toast(&format!("ConWatch — {}", a.source), &a.message);
                        }
                    }
                    n => conwatch_core::notify::toast("ConWatch", &format!("{n} new alerts. Open the Alerts tab.")),
                }
            }
        }

        // Per-flow bytes from ETW -> per-minute rows and per-app rates.
        let mut rates: HashMap<String, (u64, u64)> = HashMap::new();
        if session.is_some() {
            if names.len() > 5000 {
                names.clear();
                exes.clear();
            }
            let drained = counters.take();
            let minute = now_secs() / 60 * 60;
            /// (app, exe, remote ip, port, udp, rx, tx, lan)
            type Row = (String, String, String, u16, bool, u64, u64, bool);
            let mut rows: Vec<Row> = Vec::new();
            for (k, (rx, tx)) in drained {
                if k.remote.is_loopback() || k.remote.is_unspecified() {
                    continue;
                }
                let app = match mon.name_of(k.pid) {
                    Some(n) => {
                        names.insert(k.pid, n.clone());
                        n
                    }
                    None => names.get(&k.pid).cloned().unwrap_or_else(|| format!("pid {}", k.pid)),
                };
                // Live rates are keyed by executable path so two different "app.exe" stay apart.
                if let Some(x) = mon.exe_of(k.pid) {
                    exes.insert(k.pid, x);
                }
                let rate_key = exes.get(&k.pid).map(|x| x.to_lowercase()).unwrap_or_else(|| app.to_lowercase());
                let e = rates.entry(rate_key).or_insert((0, 0));
                e.0 += rx;
                e.1 += tx;
                let exe_path = exes.get(&k.pid).cloned().unwrap_or_default();
                rows.push((app, exe_path, k.remote.to_string(), k.port, k.udp, rx, tx, !is_public(&k.remote)));
            }
            let flows: Vec<Flow> = rows
                .iter()
                .map(|(a, x, ip, p, u, rx, tx, lan)| Flow { minute, app: a, exe: x, ip, port: *p, udp: *u, rx: *rx, tx: *tx, lan: *lan })
                .collect();
            let _ = store.lock().unwrap().add_flows(&flows);
            for v in rates.values_mut() {
                *v = ((v.0 as f64 / dt) as u64, (v.1 as f64 / dt) as u64);
            }
        }
        {
            let st = store.lock().unwrap();
            let _ = st.record_all(&all);
            if tick.is_multiple_of(3600) {
                let days = state.lock().unwrap().settings.retention_days as i64;
                let _ = st.prune(days);
            }
        }

        let sample = sysmon.sample(now_secs());
        let mut s = state.lock().unwrap();
        s.sys_hist.push_back(sample);
        if s.sys_hist.len() > 3600 {
            s.sys_hist.pop_front();
        }
        // sparkline history per application (last 40 seconds)
        let tracked: HashSet<String> = s.spark.keys().cloned().chain(rates.keys().cloned()).collect();
        for app in tracked {
            let v = rates.get(&app).map(|(r, t)| r + t).unwrap_or(0);
            let h = s.spark.entry(app).or_default();
            h.push_back(v);
            if h.len() > 40 {
                h.pop_front();
            }
        }
        s.spark.retain(|_, h| h.iter().any(|v| *v > 0));
        s.app_rates = rates;
        let pairs: Vec<(String, String)> = if tick % 20 == 5 {
            let mut seen = HashSet::new();
            s.conns.iter().filter_map(|c| c.exe.as_ref().map(|e| (c.process.clone(), e.clone()))).filter(|p| seen.insert(p.1.to_lowercase())).collect()
        } else {
            Vec::new()
        };

        // Reuse the table `poll()` just read instead of scanning the system again.
        let mut c = mon.connections();
        c.sort_by_key(|c| c.process.to_lowercase());
        for c in &c {
            if let Some(e) = &c.exe {
                s.exe_by_app.insert(c.process.to_lowercase(), e.clone());
            }
        }
        s.conns = c;
        drop(s);
        let _ = store.lock().unwrap().set_exes(&pairs);
        tick += 1;
    }
}

/// Active scan in a background thread; new devices raise alerts via the collector.
fn spawn_scan(state: Shared, store: Store) {
    thread::spawn(move || {
        let found = lan::scan();
        let mut new_events = Vec::new();
        let mut online = HashSet::new();
        {
            let st = store.lock().unwrap();
            for (ip, mac) in found {
                online.insert(mac.clone());
                if st.upsert_device(&mac, &ip) {
                    new_events.push(Event::DeviceSeen { ip, mac });
                }
            }
        }
        let mut s = state.lock().unwrap();
        s.online = online;
        s.extra.extend(new_events);
        s.scanning = false;
    });
}

// ---------------------------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------------------------

fn json_resp(v: Value, code: u16) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_string(v.to_string())
        .with_status_code(code)
        .with_header(Header::from_bytes("Content-Type", "application/json").unwrap())
        .with_header(Header::from_bytes("Cache-Control", "no-store").unwrap())
}

fn bytes_resp(data: Vec<u8>, mime: &str, cache: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_data(data)
        .with_header(Header::from_bytes("Content-Type", mime).unwrap())
        .with_header(Header::from_bytes("Cache-Control", cache).unwrap())
}

fn query(url: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    if let Some((_, q)) = url.split_once('?') {
        for kv in q.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                m.insert(k.to_string(), url_decode(v));
            }
        }
    }
    m
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    out.push(v);
                    i += 2;
                } else {
                    out.push(b'%');
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn read_body(req: &mut Request) -> Value {
    let mut body = String::new();
    let _ = std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), 16384), &mut body);
    serde_json::from_str(&body).unwrap_or(Value::Null)
}

/// Well-known service for a remote port ("Other" for everything else).
fn service_name(port: u16, udp: bool) -> &'static str {
    match (port, udp) {
        (443, true) => "QUIC (HTTP/3)",
        (443, false) => "HTTPS (TLS/SSL)",
        (80, _) | (8080, _) => "HTTP",
        (8443, _) => "HTTPS (alt)",
        (53, _) => "DNS",
        (853, _) => "DNS over TLS",
        (123, _) => "NTP",
        (5353, _) => "mDNS",
        (1900, _) => "SSDP / UPnP",
        (22, _) => "SSH",
        (21, _) => "FTP",
        (25, _) | (465, _) | (587, _) => "SMTP (mail)",
        (993, _) => "IMAP over SSL",
        (143, _) => "IMAP",
        (995, _) | (110, _) => "POP3",
        (3389, _) => "Remote Desktop",
        (445, _) | (139, _) => "SMB (file sharing)",
        (51820, true) => "WireGuard",
        (1194, _) => "OpenVPN",
        (3478, _) | (3479, _) => "STUN / VoIP",
        (5228, _) => "Google push",
        (5222, _) => "XMPP",
        (1883, _) | (8883, _) => "MQTT",
        _ => "Other",
    }
}

fn handle(mut req: Request, state: &Shared, store: &Store) {
    // Reject DNS-rebinding: only accept requests addressed to the loopback host.
    let host_ok = req.headers().iter().any(|h| {
        h.field.equiv("Host") && {
            let v = h.value.as_str();
            v.starts_with("127.0.0.1:") || v.starts_with("localhost:") || v == "127.0.0.1" || v == "localhost"
        }
    });
    if !host_ok {
        let _ = req.respond(json_resp(json!({"error": "bad host"}), 403));
        return;
    }
    let full = req.url().to_string();
    let path = full.split('?').next().unwrap_or("/").to_string();
    let q = query(&full);
    let method = req.method().clone();
    // Custom header forces a CORS preflight, which we never answer: blocks cross-site writes.
    let csrf_ok = req.headers().iter().any(|h| h.field.equiv("X-ConWatch") && h.value.as_str() == session_token());
    if method == Method::Post && !csrf_ok {
        let _ = req.respond(json_resp(json!({"error": "forbidden"}), 403));
        return;
    }
    let range = q.get("range").and_then(|r| r.parse::<i64>().ok()).unwrap_or(300).clamp(60, 31 * 86400);

    let resp = match (&method, path.as_str()) {
        (Method::Get, "/") => {
            let r = Response::from_string(INDEX.replace("__CW_TOKEN__", session_token())).with_header(Header::from_bytes("Content-Type", "text/html; charset=utf-8").unwrap());
            let _ = req.respond(r);
            return;
        }
        (Method::Get, "/world.svg") => bytes_resp(WORLD_SVG.as_bytes().to_vec(), "image/svg+xml", "public, max-age=86400"),
        (Method::Get, p) if p.starts_with("/flags/") && p.ends_with(".png") => {
            let code = p["/flags/".len()..p.len() - 4].to_lowercase();
            match (code.len() == 2 && code.bytes().all(|b| b.is_ascii_lowercase()))
                .then(|| crate::flags::flag(&code))
                .flatten()
            {
                Some(png) => bytes_resp(png.to_vec(), "image/png", "public, max-age=86400"),
                None => json_resp(json!({"error": "no such flag"}), 404),
            }
        }
        (Method::Get, "/api/icon") => {
            // Resolve to an executable we already know about (never an arbitrary path from the URL).
            let exe: Option<String> = if let Some(app) = q.get("app") {
                let key = app.to_lowercase();
                let mem = state.lock().unwrap().exe_by_app.get(&key).cloned();
                mem.or_else(|| store.lock().unwrap().exe_of(&key))
            } else if let Some(exe) = q.get("exe") {
                let in_rules = state.lock().unwrap().blocked.iter().any(|b| b.exe.eq_ignore_ascii_case(exe));
                (in_rules || store.lock().unwrap().exe_known(exe)).then(|| exe.clone())
            } else {
                None
            };
            match exe {
                None => json_resp(json!({"error": "unknown application"}), 404),
                Some(exe) => {
                    let key = exe.to_lowercase();
                    let cached = state.lock().unwrap().icons.get(&key).cloned();
                    let png = match cached {
                        Some(v) => v,
                        None => {
                            let v = icons::exe_icon_png(&exe).map(Arc::new);
                            state.lock().unwrap().icons.insert(key, v.clone());
                            v
                        }
                    };
                    match png {
                        Some(p) => bytes_resp(p.as_ref().clone(), "image/png", "public, max-age=600"),
                        None => json_resp(json!({"error": "no icon"}), 404),
                    }
                }
            }
        }
        (Method::Get, "/api/meta") => {
            let unread = store.lock().unwrap().unread_alerts();
            let s = state.lock().unwrap();
            json_resp(
                json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "settings": s.settings,
                    "procnet_error": s.procnet_error,
                    "geo": s.geo.is_some(),
                    "modules": s.modules,
                    "module_errors": s.module_errors,
                    "unread": unread,
                    "rate": {"rx": s.total_rate.0, "tx": s.total_rate.1},
                    "can_elevate": cfg!(windows) && s.procnet_error.is_some(),
                }),
                200,
            )
        }
        (Method::Get, "/api/overview") => {
            let now = now_secs();
            let since = now - range;
            let bucket = (range / 300).max(1);
            let st = store.lock().unwrap();
            // extra history on the left: the chart's view edge lags behind the clock
            let pad = bucket * 3 + 12;
            let series: Vec<Value> = st.traffic_buckets(since - pad, bucket).unwrap_or_default().into_iter().map(|(t, r, x)| json!([t, r, x])).collect();
            let (rx, tx) = st.usage_since(since).unwrap_or((0, 0));
            let now_rate = st.traffic_buckets(now - 3, 3).unwrap_or_default().last().map(|(_, r, x)| (*r, *x)).unwrap_or((0, 0));
            let (lan, wan) = st.lan_wan_since(since / 60 * 60).unwrap_or(((0, 0), (0, 0)));
            drop(st);
            let procnet_error = state.lock().unwrap().procnet_error.clone();
            json_resp(
                json!({
                    "range": range, "bucket": bucket, "now": now, "series": series,
                    "totals": {"rx": rx, "tx": tx}, "rate": {"rx": now_rate.0, "tx": now_rate.1},
                    "lan": {"rx": lan.0, "tx": lan.1}, "wan": {"rx": wan.0, "tx": wan.1},
                    "flows_available": procnet_error.is_none(),
                }),
                200,
            )
        }
        (Method::Get, "/api/breakdown") => {
            let since = (now_secs() - range) / 60 * 60;
            // Database reads first (store lock only), then the in-memory work (state lock only).
            let bd = store.lock().unwrap().breakdown_since(since, 15, 200_000).unwrap_or_default();
            let (apps_raw, all_hosts, ports, lan, pairs) = (bd.apps, bd.hosts, bd.ports, bd.lan, bd.pairs);
            let s = state.lock().unwrap();
            let apps: Vec<Value> = apps_raw.into_iter().map(|(a, e, r, x)| json!({"name": a, "exe": e, "rx": r, "tx": x})).collect();
            let mut countries: HashMap<String, (u64, u64)> = HashMap::new();
            let mut country_apps: HashMap<String, HashMap<String, u64>> = HashMap::new();
            let mut unclassified = (0u64, 0u64);
            // Every (host, app) pair counts towards its own country, not just the host's top app.
            for (ip, app, bytes) in &pairs {
                if let Some(cc) = ip.parse::<IpAddr>().ok().and_then(|ip| s.geo.as_ref().and_then(|g| g.country(ip))) {
                    *country_apps.entry(cc).or_default().entry(app.clone()).or_insert(0) += bytes;
                }
            }
            let mut hosts = Vec::new();
            for h in &all_hosts {
                let ip: Option<IpAddr> = h.ip.parse().ok();
                let cc = ip.and_then(|ip| s.geo.as_ref().and_then(|g| g.country(ip)));
                match &cc {
                    Some(cc) => {
                        let e = countries.entry(cc.clone()).or_insert((0, 0));
                        e.0 += h.rx;
                        e.1 += h.tx;
                    }
                    None => {
                        unclassified.0 += h.rx;
                        unclassified.1 += h.tx;
                    }
                }
                if hosts.len() < 25 {
                    let name = ip.and_then(|ip| s.lookup_host(ip));
                    hosts.push(json!({"name": name.unwrap_or_else(|| h.ip.clone()), "ip": h.ip, "rx": h.rx, "tx": h.tx, "app": h.top_app, "country": cc}));
                }
            }
            let mut types: HashMap<&'static str, (u64, u64)> = HashMap::new();
            for (port, udp, rx, tx) in ports {
                let e = types.entry(service_name(port, udp)).or_insert((0, 0));
                e.0 += rx;
                e.1 += tx;
            }
            let mut types: Vec<_> = types.into_iter().collect();
            types.sort_by_key(|(n, (r, x))| (*n == "Other", std::cmp::Reverse(r + x)));
            let mut countries: Vec<_> = countries.into_iter().collect();
            countries.sort_by_key(|(_, (r, x))| std::cmp::Reverse(r + x));
            json_resp(
                json!({
                    "apps": apps, "hosts": hosts,
                    "types": types.iter().take(15).map(|(n, (r, x))| json!({"name": n, "rx": r, "tx": x})).collect::<Vec<_>>(),
                    "countries": countries.iter().map(|(c, (r, x))| {
                        let mut apps: Vec<(&String, &u64)> = country_apps.get(c).map(|m| m.iter().collect()).unwrap_or_default();
                        apps.sort_by_key(|(_, b)| std::cmp::Reverse(**b));
                        json!({"code": c, "rx": r, "tx": x, "apps": apps.iter().take(3).map(|(a, _)| a).collect::<Vec<_>>()})
                    }).collect::<Vec<_>>(),
                    "local": {"rx": lan.0, "tx": lan.1},
                    "unclassified": {"rx": unclassified.0, "tx": unclassified.1},
                    "flows_available": s.procnet_error.is_none(),
                    "geo": s.geo.is_some(),
                }),
                200,
            )
        }
        (Method::Get, "/api/firewall") => {
            let s = state.lock().unwrap();
            let mut apps: HashMap<String, Value> = HashMap::new();
            // Active applications (live connections).
            let mut by_app: HashMap<String, Vec<&Connection>> = HashMap::new();
            for c in s.conns.iter().filter(|c| c.proto == Proto::Tcp && !c.remote_addr.is_loopback()) {
                // Identity is the executable path (two different "app.exe" stay separate); name only as fallback.
                by_app.entry(c.exe.clone().unwrap_or_else(|| c.process.clone()).to_lowercase()).or_default().push(c);
            }
            let find_block = |exe: &str| s.blocked.iter().find(|b| b.exe.eq_ignore_ascii_case(exe)).cloned();
            for (key, conns) in &by_app {
                let exe = conns[0].exe.clone().unwrap_or_default();
                let b = find_block(&exe);
                let mut seen = HashSet::new();
                let mut hosts: Vec<Value> = Vec::new();
                for c in conns {
                    if seen.insert(c.remote_addr) && hosts.len() < 40 {
                        let name = s.lookup_host(c.remote_addr);
                        let cc = s.geo.as_ref().and_then(|g| g.country(c.remote_addr));
                        hosts.push(json!({"name": name.unwrap_or_else(|| c.remote_addr.to_string()), "country": cc}));
                    }
                }
                let rate = s.app_rates.get(key).copied().unwrap_or((0, 0));
                apps.insert(
                    key.clone(),
                    json!({"name": conns[0].process, "exe": exe, "active": true, "in_blocked": b.as_ref().map(|b| b.inbound).unwrap_or(false),
                           "out_blocked": b.as_ref().map(|b| b.outbound).unwrap_or(false), "hosts": hosts, "rx": rate.0, "tx": rate.1,
                           "spark": s.spark.get(key).map(|h| h.iter().copied().collect::<Vec<_>>()).unwrap_or_default(),
                           "protected": is_protected(&exe)}),
                );
            }
            // Blocked applications that are not active right now.
            for b in &s.blocked {
                let key = b.exe.to_lowercase();
                apps.entry(key).or_insert_with(|| {
                    json!({"name": process_stem(&b.exe), "exe": b.exe, "active": false, "in_blocked": b.inbound, "out_blocked": b.outbound,
                           "hosts": [], "rx": 0, "tx": 0, "spark": [], "protected": is_protected(&b.exe)})
                });
            }
            let mut list: Vec<Value> = apps.into_values().collect();
            list.sort_by_key(|a| (!a["active"].as_bool().unwrap_or(false), a["name"].as_str().unwrap_or("").to_lowercase()));
            json_resp(json!({"apps": list, "auto_block": s.settings.auto_block_new_apps, "can_block": cfg!(windows) && s.fw_error.is_none(), "fw_error": s.fw_error}), 200)
        }
        (Method::Post, "/api/firewall") => {
            let b = read_body(&mut req);
            let (exe, dir, blocked) = (b["exe"].as_str().map(String::from), b["dir"].as_str().unwrap_or("both").to_string(), b["blocked"].as_bool());
            match (exe, blocked) {
                (Some(exe), Some(blocked)) => {
                    let dirs: Vec<Dir> = match dir.as_str() {
                        "in" => vec![Dir::In],
                        "out" => vec![Dir::Out],
                        _ => vec![Dir::Out, Dir::In],
                    };
                    // Run every direction, then re-read the rules to confirm the result.
                    let mut errors: Vec<String> = Vec::new();
                    let mut dirs_done = Vec::new();
                    for d in &dirs {
                        let r = if blocked { firewall::block_dir(&exe, *d) } else { firewall::unblock_dir(&exe, *d) };
                        match r {
                            Ok(()) => dirs_done.push(*d),
                            Err(e) => errors.push(e),
                        }
                    }
                    let fresh = firewall::try_blocked();
                    if let Ok(nb) = &fresh {
                        for d in &dirs_done {
                            let on = nb.iter().any(|b| b.exe.eq_ignore_ascii_case(&exe) && if *d == Dir::In { b.inbound } else { b.outbound });
                            if on != blocked {
                                errors.push(format!("rule for {exe} was not {} ({})", if blocked { "created" } else { "removed" }, if *d == Dir::In { "in" } else { "out" }));
                            }
                        }
                    }
                    {
                        let mut st = state.lock().unwrap();
                        match fresh {
                            Ok(nb) => {
                                st.blocked = nb;
                                st.fw_error = None;
                            }
                            Err(e) => st.fw_error = Some(e),
                        }
                    }
                    if errors.is_empty() {
                        json_resp(json!({"ok": true}), 200)
                    } else {
                        errors.dedup();
                        json_resp(json!({"error": errors.join("; ")}), 500)
                    }
                }
                _ => json_resp(json!({"error": "missing exe/blocked"}), 400),
            }
        }
        (Method::Post, "/api/notify/test") => match conwatch_core::notify::toast_blocking("ConWatch", "Notifications work.") {
            Ok(()) => json_resp(json!({"ok": true}), 200),
            Err(e) => json_resp(json!({"error": e}), 500),
        },
        (Method::Get, "/api/explain") => {
            // What happened in a selected part of the chart: apps, hosts and alerts.
            let from = q.get("from").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
            let to = q.get("to").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
            if to <= from || to - from > 31 * 86400 {
                json_resp(json!({"error": "bad range"}), 400)
            } else {
                let (bd, tot, alerts) = {
                    let st = store.lock().unwrap();
                    let (r, t) = st.usage_between(from, to).unwrap_or((0, 0));
                    (st.breakdown_between(from / 60 * 60, to, 8, 500).unwrap_or_default(), (r, t), st.alerts_between(from, to, 30).unwrap_or_default())
                };
                let s = state.lock().unwrap();
                let hosts: Vec<Value> = bd
                    .hosts
                    .iter()
                    .take(8)
                    .map(|h| {
                        let ip: Option<IpAddr> = h.ip.parse().ok();
                        let name = ip.and_then(|ip| s.lookup_host(ip));
                        let cc = ip.and_then(|ip| s.geo.as_ref().and_then(|g| g.country(ip)));
                        json!({"name": name.unwrap_or_else(|| h.ip.clone()), "ip": h.ip, "rx": h.rx, "tx": h.tx, "app": h.top_app, "country": cc})
                    })
                    .collect();
                json_resp(
                    json!({
                        "from": from, "to": to, "total": {"rx": tot.0, "tx": tot.1},
                        "apps": bd.apps.iter().map(|(a, e, r, t)| json!({"name": a, "exe": e, "rx": r, "tx": t})).collect::<Vec<_>>(),
                        "hosts": hosts,
                        "alerts": alerts.iter().map(|r| json!({"ts": r.ts, "level": r.alert.level, "source": r.alert.source, "message": r.alert.message})).collect::<Vec<_>>(),
                        "flows_available": s.procnet_error.is_none(),
                    }),
                    200,
                )
            }
        }
        (Method::Get, "/api/budget") => {
            let (limit_gb, day) = {
                let s = state.lock().unwrap();
                (s.settings.budget_gb, s.settings.budget_day)
            };
            let start = conwatch_core::budget::cycle_start(now_secs(), day);
            let (rx, tx) = store.lock().unwrap().usage_since(start).unwrap_or((0, 0));
            json_resp(json!({"limit_gb": limit_gb, "cycle_start": start, "used": rx + tx, "rx": rx, "tx": tx}), 200)
        }
        (Method::Get, "/api/stats") => {
            let st = store.lock().unwrap().stats();
            let s = state.lock().unwrap();
            let geo_date = ["dbip-country-lite.mmdb", "GeoLite2-Country.mmdb"]
                .iter()
                .filter_map(|n| std::fs::metadata(data_dir().join(n)).ok())
                .filter_map(|m| m.modified().ok())
                .filter_map(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .max();
            json_resp(
                json!({
                    "storage": st, "etw": s.procnet_error.is_none(), "etw_error": s.procnet_error,
                    "geo_updated": geo_date, "modules": s.modules.len(), "resolver_on": s.settings.reverse_dns,
                    "sys_samples": s.sys_hist.len(), "connections": s.conns.len(),
                }),
                200,
            )
        }
        (Method::Get, "/api/export.csv") => {
            let since = (now_secs() - range) / 60 * 60;
            let bd = store.lock().unwrap().breakdown_since(since, 100_000, 100_000).unwrap_or_default();
            let csv_cell = |v: &str| {
                // Quote, and defuse spreadsheet formulas.
                let v = if v.starts_with(['=', '+', '-', '@']) { format!("'{v}") } else { v.to_string() };
                format!("\"{}\"", v.replace('"', "\"\""))
            };
            let mut out = String::from("kind,name,rx_bytes,tx_bytes,top_app_or_path\r\n");
            for (a, e, r, t) in &bd.apps {
                out += &format!("app,{},{r},{t},{}\r\n", csv_cell(a), csv_cell(e));
            }
            for h in &bd.hosts {
                out += &format!("host,{},{},{},{}\r\n", csv_cell(&h.ip), h.rx, h.tx, csv_cell(&h.top_app));
            }
            for (p, udp, r, t) in &bd.ports {
                out += &format!("port,{},{r},{t},\r\n", csv_cell(&format!("{}/{p}", if *udp { "udp" } else { "tcp" })));
            }
            let resp = Response::from_string(out)
                .with_header(Header::from_bytes("Content-Type", "text/csv; charset=utf-8").unwrap())
                .with_header(Header::from_bytes("Content-Disposition", "attachment; filename=\"conwatch-export.csv\"").unwrap());
            let _ = req.respond(resp);
            return;
        }
        (Method::Post, "/api/network/name") => {
            let b = read_body(&mut req);
            match (b["mac"].as_str(), b["name"].as_str()) {
                (Some(mac), Some(name)) if mac.len() <= 32 => match store.lock().unwrap().set_device_name(mac, name) {
                    Ok(()) => json_resp(json!({"ok": true}), 200),
                    Err(e) => json_resp(json!({"error": e}), 500),
                },
                _ => json_resp(json!({"error": "missing mac/name"}), 400),
            }
        }
        (Method::Post, "/api/profiles") => {
            let b = read_body(&mut req);
            let (action, name) = (b["action"].as_str().unwrap_or(""), b["name"].as_str().unwrap_or("").trim().to_string());
            if name.is_empty() || name.len() > 40 {
                json_resp(json!({"error": "profile name must be 1-40 characters"}), 400)
            } else {
                match action {
                    "save" | "delete" => {
                        let mut new = state.lock().unwrap().settings.clone();
                        if action == "save" {
                            let exes: Vec<String> = firewall::blocked().into_iter().filter(|b| b.inbound && b.outbound).map(|b| b.exe).collect();
                            new.profiles.insert(name.clone(), exes);
                        } else {
                            new.profiles.remove(&name);
                        }
                        let new = new.sanitized();
                        match new.save(&settings_path()) {
                            Ok(()) => {
                                state.lock().unwrap().settings = new;
                                json_resp(json!({"ok": true}), 200)
                            }
                            Err(e) => json_resp(json!({"error": e}), 500),
                        }
                    }
                    "preview" | "apply" => {
                        let want: Vec<String> = state.lock().unwrap().settings.profiles.get(&name).cloned().unwrap_or_default();
                        let cur: Vec<String> = match firewall::try_blocked() {
                            Ok(c) => c.into_iter().filter(|b| b.inbound && b.outbound).map(|b| b.exe).collect(),
                            Err(e) => {
                                let _ = req.respond(json_resp(json!({"error": e}), 500));
                                return;
                            }
                        };
                        let has = |l: &[String], e: &str| l.iter().any(|x| x.eq_ignore_ascii_case(e));
                        let to_block: Vec<String> = want.iter().filter(|e| !has(&cur, e) && !is_protected(e)).cloned().collect();
                        let to_unblock: Vec<String> = cur.iter().filter(|e| !has(&want, e)).cloned().collect();
                        let mut errors: Vec<String> = Vec::new();
                        if action == "apply" {
                            for e in &to_block {
                                if let Err(err) = firewall::block(e) {
                                    errors.push(format!("{e}: {err}"));
                                }
                            }
                            for e in &to_unblock {
                                if let Err(err) = firewall::unblock(e) {
                                    errors.push(format!("{e}: {err}"));
                                }
                            }
                            if let Ok(nb) = firewall::try_blocked() {
                                state.lock().unwrap().blocked = nb;
                            }
                        }
                        json_resp(json!({"ok": errors.is_empty(), "block": to_block, "unblock": to_unblock, "errors": errors, "applied": action == "apply"}), if errors.is_empty() { 200 } else { 500 })
                    }
                    _ => json_resp(json!({"error": "unknown action"}), 400),
                }
            }
        }
        (Method::Get, "/api/alerts") => {
            let important = q.get("filter").map(|f| f != "all").unwrap_or(true);
            let since = if range >= 31 * 86400 { 0 } else { now_secs() - range };
            let needle = q.get("q").map(|s| s.to_lowercase()).unwrap_or_default();
            let rows = store.lock().unwrap().recent_alerts(500, important, since, &needle).unwrap_or_default();
            // "<app> initiated its first network connection ..." -> executable, so the UI can offer "Block".
            let exe_for: HashMap<i64, String> = {
                let st = store.lock().unwrap();
                rows.iter()
                    .filter(|r| r.alert.source == "new-app-alert")
                    .filter_map(|r| {
                        let name = r.alert.message.split(" initiated its first network connection").next()?;
                        st.exe_of(name).map(|e| (r.id, e))
                    })
                    .collect()
            };
            let s = state.lock().unwrap();
            let items: Vec<Value> = rows
                .into_iter()
                .map(|r| {
                    // "... first network connection to <ip>" -> attach a host name when known.
                    let host = r.alert.message.rsplit_once(" to ").and_then(|(_, ip)| ip.parse::<IpAddr>().ok()).and_then(|ip| s.lookup_host(ip));
                    json!({"id": r.id, "ts": r.ts, "level": r.alert.level, "source": r.alert.source, "message": r.alert.message, "read": r.read, "host": host, "exe": exe_for.get(&r.id)})
                })
                .collect();
            json_resp(json!({"alerts": items, "now": now_secs()}), 200)
        }
        (Method::Post, "/api/alerts/read") => {
            let _ = store.lock().unwrap().mark_alerts_read();
            json_resp(json!({"ok": true}), 200)
        }
        (Method::Get, "/api/network") => {
            let (devs, dev_names) = {
                let st = store.lock().unwrap();
                (st.devices().unwrap_or_default(), st.device_names())
            };
            let s = state.lock().unwrap();
            let mut devs = devs;
            let gws = lan::default_gateways();
            let me: HashSet<String> = lan::local_ifaces().iter().map(|i| i.ip.to_string()).collect();
            // Show this computer too (it is not in its own ARP cache).
            let ips: Vec<String> = devs.iter().map(|d| d.ip.clone()).collect();
            for (ip, mac) in lan::local_devices_for(&ips).into_iter().rev() {
                if !devs.iter().any(|d| d.mac == mac) {
                    let now = now_secs();
                    devs.insert(0, conwatch_core::storage::DeviceRow { mac, ip, first_seen: now, last_seen: now });
                }
            }
            let list: Vec<Value> = devs
                .into_iter()
                .map(|d| {
                    let v = vendor::vendor(&d.mac);
                    let is_me = me.contains(&d.ip);
                    let gateway = gws.contains(&d.ip) || (gws.is_empty() && d.ip.ends_with(".1"));
                    let kind = if is_me { "computer" } else { vendor::kind(v, gateway) };
                    json!({"ip": d.ip, "mac": d.mac, "name": dev_names.get(&d.mac), "vendor": v, "kind": kind, "me": is_me, "online": is_me || s.online.contains(&d.mac), "first_seen": d.first_seen, "last_seen": d.last_seen})
                })
                .collect();
            json_resp(json!({"devices": list, "scanning": s.scanning, "auto_scan": s.settings.auto_scan}), 200)
        }
        (Method::Post, "/api/network/scan") => {
            let mut s = state.lock().unwrap();
            if !s.scanning {
                s.scanning = true;
                spawn_scan(state.clone(), store.clone());
            }
            json_resp(json!({"ok": true}), 200)
        }
        (Method::Get, "/api/system") => {
            let s = state.lock().unwrap();
            let since = now_secs() - range.min(3600);
            let v: Vec<Value> = s.sys_hist.iter().filter(|x| x.ts >= since).map(|x| json!([x.ts, x.cpu, x.mem_used, x.mem_total, x.disk_read, x.disk_write])).collect();
            json_resp(json!({"samples": v}), 200)
        }
        (Method::Post, "/api/settings") => {
            let body = read_body(&mut req);
            match serde_json::from_value::<Settings>(body) {
                Err(e) => json_resp(json!({"error": e.to_string()}), 400),
                Ok(new) => {
                    let new = new.sanitized();
                    // Persist first; only a successful save changes the running settings.
                    match new.save(&settings_path()) {
                        Ok(()) => {
                            let mut s = state.lock().unwrap();
                            s.spike_bps.store(new.spike_mb_s as u64 * 1024 * 1024, Ordering::Relaxed);
                            s.new_app_alerts.store(new.alert_new_apps, Ordering::Relaxed);
                            s.settings = new;
                            json_resp(json!({"ok": true}), 200)
                        }
                        Err(e) => json_resp(json!({"error": e}), 500),
                    }
                }
            }
        }
        (Method::Post, "/api/geo/download") => {
            let dest = data_dir().join("dbip-country-lite.mmdb");
            match conwatch_core::geodb::download(&dest) {
                Ok(()) => {
                    state.lock().unwrap().geo = Geo::open(&dest);
                    json_resp(json!({"ok": true}), 200)
                }
                Err(e) => json_resp(json!({"error": e}), 500),
            }
        }
        (Method::Post, "/api/elevate") => json_resp(elevate(), 200),
        _ => json_resp(json!({"error": "not found"}), 404),
    };
    let _ = req.respond(resp);
}

/// Relaunch this program elevated (UAC prompt). On success the current instance exits shortly after.
fn elevate() -> Value {
    if !cfg!(windows) {
        return json!({"error": "only available on Windows"});
    }
    let Ok(exe) = std::env::current_exe() else { return json!({"error": "cannot locate executable"}) };
    let q = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let mut args: Vec<String> = std::env::args().skip(1).filter(|a| a != "--relaunch").map(|a| q(&a)).collect();
    args.push(q("--relaunch"));
    let mut cmd = format!("Start-Process -FilePath {} -Verb RunAs", q(&exe.to_string_lossy()));
    if !args.is_empty() {
        cmd.push_str(&format!(" -ArgumentList {}", args.join(",")));
    }
    let mut c = std::process::Command::new("powershell");
    c.args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &cmd]);
    match conwatch_core::no_window(&mut c).status() {
        Ok(s) if s.success() => {
            thread::spawn(|| {
                thread::sleep(Duration::from_millis(800));
                std::process::exit(0);
            });
            json!({"ok": true})
        }
        _ => json!({"error": "elevation was cancelled or failed"}),
    }
}
