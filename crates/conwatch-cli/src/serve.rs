//! Local dashboard server. Binds to 127.0.0.1 only.

use crate::{build_engine, data_dir};
use crate as conwatch_cli_infos;
use conwatch_core::event::{Alert, AlertLevel, Event};
use conwatch_core::firewall::{self, Blocked, Dir};
use conwatch_core::icons;
use conwatch_core::lan::{self, LanScanner};
use conwatch_core::monitor::ConnectionMonitor;
use conwatch_core::procnet::{self, ProcCounters};
use conwatch_core::resolve::{is_public, Geo, HostResolver};
use conwatch_core::settings::{ProfileRule, Settings};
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
    module_infos: Vec<conwatch_cli_infos::ModuleInfo>,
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

/// Settings as the dashboard needs them: profiles reduced to their size (the full lists are large and are
/// only ever read through the profile endpoints), module approvals left out.
///
/// The bulky parts are moved out while the rest is serialized and put back afterwards, so the cost does not grow
/// with the number of rules (the caller holds the state lock, nobody else sees the gap).
fn settings_for_ui(s: &mut Settings) -> Value {
    let profiles = std::mem::take(&mut s.profiles);
    let trusted = std::mem::take(&mut s.trusted_modules);
    let mut v = serde_json::to_value(&*s).unwrap_or(Value::Null);
    if let Some(o) = v.as_object_mut() {
        let counts: serde_json::Map<String, Value> = profiles.iter().map(|(n, r)| (n.clone(), json!({"count": r.len()}))).collect();
        o.insert("profiles".into(), Value::Object(counts));
        o.remove("trusted_modules");
    }
    s.profiles = profiles;
    s.trusted_modules = trusted;
    v
}

/// Bind the dashboard, start background collection and serving threads, return immediately.
pub fn start(port: u16) -> Result<String, String> {
    let server = Server::http(("127.0.0.1", port)).map_err(|e| format!("cannot listen on 127.0.0.1:{port}: {e}"))?;
    let db_path = data_dir().join("conwatch.db");
    let store: Store = Arc::new(Mutex::new(Storage::open(&db_path)?));
    let state: Shared = Arc::new(Mutex::new(State::default()));
    {
        let mut s = state.lock().unwrap();
        s.fw_error = Some("not read yet".into());
        s.settings = Settings::load(&settings_path());
        // The dashboard can change the selected interface before the first periodic budget check.
        if let Err(e) = import_initial_budget(&store.lock().unwrap(), &s.settings, now_secs()) {
            note_write_error(&format!("initial budget migration: {e}"));
        }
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
            let b = read_rules_locked();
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

/// One rule change needed to make the firewall match a profile.
struct Change {
    exe: String,
    dir: Dir,
    block: bool,
}

/// Per-direction difference between a profile and the current ConWatch rules.
/// Protected system files are never newly blocked by a profile.
fn plan_profile(want: &[ProfileRule], cur: &[Blocked]) -> Vec<Change> {
    let mut exes: Vec<String> = Vec::new();
    for e in want.iter().map(|r| &r.exe).chain(cur.iter().map(|b| &b.exe)) {
        if !exes.iter().any(|x| x.eq_ignore_ascii_case(e)) {
            exes.push(e.clone());
        }
    }
    let mut out = Vec::new();
    for exe in exes {
        let w = want.iter().find(|r| r.exe.eq_ignore_ascii_case(&exe));
        let c = cur.iter().find(|b| b.exe.eq_ignore_ascii_case(&exe));
        for (dir, want_on, have_on) in [
            (Dir::Out, w.map(|r| r.outbound).unwrap_or(false), c.map(|b| b.outbound).unwrap_or(false)),
            (Dir::In, w.map(|r| r.inbound).unwrap_or(false), c.map(|b| b.inbound).unwrap_or(false)),
        ] {
            if want_on != have_on && !(want_on && is_protected(&exe)) {
                out.push(Change { exe: exe.clone(), dir, block: want_on });
            }
        }
    }
    out
}

fn plan_id(changes: &[Change]) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for c in changes {
        (c.exe.to_lowercase(), c.dir.tag(), c.block).hash(&mut h);
    }
    format!("{:016x}-{}", h.finish(), changes.len())
}

/// Only one firewall-changing operation at a time (a rollback must not undo someone else's change).
static FW_LOCK: Mutex<()> = Mutex::new(());

fn read_rules_locked() -> Result<Vec<Blocked>, String> {
    let _fw = fw_guard();
    firewall::try_blocked()
}

fn block_locked(exe: &str) -> Result<(), String> {
    let _fw = fw_guard();
    firewall::block(exe)
}

fn fw_guard() -> std::sync::MutexGuard<'static, ()> {
    FW_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// What a rollback achieved.
#[derive(Debug, PartialEq)]
enum Rollback {
    /// The rules were read back and match the state before the operation.
    Restored,
    /// Rules that still differ from the original (or "unknown" if the state could not be read).
    Differs(Vec<String>),
}

/// The firewall as the profile code sees it (a fake one is used in tests).
trait Fw {
    fn read(&self) -> Result<Vec<Blocked>, String>;
    fn set(&self, c: &Change) -> Result<(), String>;
}

struct RealFw;

impl Fw for RealFw {
    fn read(&self) -> Result<Vec<Blocked>, String> {
        firewall::try_blocked()
    }
    fn set(&self, c: &Change) -> Result<(), String> {
        if c.block {
            firewall::block_dir(&c.exe, c.dir)
        } else {
            firewall::unblock_dir(&c.exe, c.dir)
        }
    }
}

fn is_on(rules: &[Blocked], exe: &str, dir: Dir) -> bool {
    rules.iter().any(|b| b.exe.eq_ignore_ascii_case(exe) && if dir == Dir::In { b.inbound } else { b.outbound })
}

/// Apply the changes, verify by reading the rules back, and on any failure undo ONLY the exe/direction pairs
/// this operation touched (other rules, e.g. an automatic block made meanwhile, are left alone). The rollback
/// is itself verified by a final read; Err = (errors, rollback result).
fn apply_changes(fw: &dyn Fw, changes: &[Change], before: &[Blocked]) -> Result<(), (Vec<String>, Rollback)> {
    let mut errors: Vec<String> = Vec::new();
    let mut attempted: Vec<&Change> = Vec::new();
    for c in changes {
        attempted.push(c);
        if let Err(e) = fw.set(c) {
            errors.push(format!("{} ({}): {e}", c.exe, c.dir.tag()));
            break;
        }
    }
    if errors.is_empty() {
        match fw.read() {
            Err(e) => errors.push(format!("could not verify the result: {e}")),
            Ok(now) => {
                for c in changes {
                    if is_on(&now, &c.exe, c.dir) != c.block {
                        errors.push(format!("{} ({}) was not {}", c.exe, c.dir.tag(), if c.block { "blocked" } else { "allowed" }));
                    }
                }
            }
        }
    }
    if errors.is_empty() {
        return Ok(());
    }
    Err((errors, rollback(fw, &attempted, before)))
}

/// Put every touched pair back to its state in `before` (not stopping at the first failure), then read
/// again and report each touched pair that still differs.
fn rollback(fw: &dyn Fw, touched: &[&Change], before: &[Blocked]) -> Rollback {
    let mut problems: Vec<String> = Vec::new();
    match fw.read() {
        Ok(now) => {
            for c in touched {
                let orig = is_on(before, &c.exe, c.dir);
                if is_on(&now, &c.exe, c.dir) != orig {
                    let undo = Change { exe: c.exe.clone(), dir: c.dir, block: orig };
                    if let Err(e) = fw.set(&undo) {
                        problems.push(format!("{} ({}): {e}", c.exe, c.dir.tag()));
                    }
                }
            }
        }
        Err(e) => problems.push(format!("could not read the rules to undo: {e}")),
    }
    match fw.read() {
        Ok(now) => {
            for c in touched {
                let orig = is_on(before, &c.exe, c.dir);
                if is_on(&now, &c.exe, c.dir) != orig {
                    problems.push(format!("{} ({}) is still {}", c.exe, c.dir.tag(), if orig { "allowed" } else { "blocked" }));
                }
            }
        }
        Err(e) => problems.push(format!("final state unknown: {e}")),
    }
    problems.sort();
    problems.dedup();
    if problems.is_empty() {
        Rollback::Restored
    } else {
        Rollback::Differs(problems)
    }
}

/// Store (Some) or remove (None) a profile; the settings file is written before memory changes.
fn update_profile(state: &Shared, name: &str, rules: Option<Vec<ProfileRule>>) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut s = state.lock().unwrap();
    let mut new = s.settings.clone();
    match rules {
        Some(r) => {
            new.profiles.insert(name.to_string(), r);
        }
        None => {
            if new.profiles.remove(name).is_none() {
                return json_resp(json!({"error": format!("no such profile: {name}")}), 404);
            }
        }
    }
    if let Err(e) = new.check_profiles() {
        return json_resp(json!({"error": e}), 400);
    }
    let new = new.sanitized();
    match new.save(&settings_path()) {
        Ok(()) => {
            s.settings = new;
            json_resp(json!({"ok": true}), 200)
        }
        Err(e) => json_resp(json!({"error": e}), 500),
    }
}

/// Bytes used in the billing cycle: all interfaces, or only the chosen one.
fn budget_usage(store: &Store, iface: &str, start: i64) -> (u64, u64) {
    let st = store.lock().unwrap();
    if iface.is_empty() {
        st.usage_since(start).unwrap_or((0, 0))
    } else {
        st.usage_iface_since(iface, start).unwrap_or((0, 0))
    }
}

fn process_stem(exe: &str) -> String {
    std::path::Path::new(exe).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| exe.to_string())
}

/// (app, exe, remote ip, port, udp, rx, tx, lan)
type Row = (String, String, String, u16, bool, u64, u64, bool);

/// Work handed to the database writer thread.
static DB_DROPPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static DB_ERRORS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static DB_LAST_ERROR: Mutex<String> = Mutex::new(String::new());

fn note_write_error(e: &str) {
    DB_ERRORS.fetch_add(1, Ordering::Relaxed);
    *DB_LAST_ERROR.lock().unwrap_or_else(|p| p.into_inner()) = e.to_string();
    eprintln!("database write failed: {e}");
}

static DB_LOST_BATCHES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static DB_LOST_SAMPLES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static BUDGET_RESET: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static SHUTDOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static SHUTDOWN_DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// True while this process runs its own collector (a plain `attach` to another server has none).
static COLLECTOR_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Outcome of the final flush: 0 = not finished, 1 = saved, 2 = the database refused it, 3 = timed out.
static SHUTDOWN_RESULT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
static DB_LOST_IFACE_BUCKETS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlushResult {
    /// Everything held in memory is in the database.
    Saved,
    /// The database refused the final write; the data is lost.
    Failed,
    /// No answer in time; the write may or may not have happened.
    TimedOut,
    /// This process has no collector, so nothing was waiting in memory.
    NoCollector,
}

/// Ask the collector to write everything it still holds in memory and wait (at most 6 s) for the database
/// to have it. Call before the process exits (e.g. from the tray's Quit).
pub fn shutdown_flush() -> FlushResult {
    if !COLLECTOR_ACTIVE.load(Ordering::SeqCst) {
        return FlushResult::NoCollector;
    }
    SHUTDOWN.store(true, Ordering::SeqCst);
    for _ in 0..60 {
        if SHUTDOWN_DONE.load(Ordering::SeqCst) {
            return match SHUTDOWN_RESULT.load(Ordering::SeqCst) {
                1 => FlushResult::Saved,
                2 => FlushResult::Failed,
                _ => FlushResult::TimedOut,
            };
        }
        thread::sleep(Duration::from_millis(100));
    }
    FlushResult::TimedOut
}

struct Batch {
    flows: Vec<(i64, Row)>,
    events: Vec<(i64, Event)>,
    ifaces: Vec<conwatch_core::storage::IfaceBatch>,
    /// State committed atomically with the batch (budget alert level).
    kv: Vec<(String, String)>,
    prune_days: Option<i64>,
    /// Signalled once this batch has been processed (used by the shutdown flush).
    done: Option<std::sync::mpsc::Sender<bool>>,
}

fn note_lost_batch(b: &Batch) {
    DB_LOST_BATCHES.fetch_add(1, Ordering::Relaxed);
    let samples = b.events.iter().filter(|(_, e)| matches!(e, Event::TrafficSample { .. })).count();
    DB_LOST_SAMPLES.fetch_add(samples as u64, Ordering::Relaxed);
    let buckets: usize = b.ifaces.iter().map(|(_, v)| v.len()).sum();
    DB_LOST_IFACE_BUCKETS.fetch_add(buckets as u64, Ordering::Relaxed);
    if !b.kv.is_empty() {
        BUDGET_RESET.store(true, Ordering::Relaxed);
    }
}

// 09246d7 stored the exact key. Older releases only knew the cycle, so associate
// that format once with the budget active when the upgrade starts.
fn legacy_budget_entry(raw: &str, start: i64, current_key: &str) -> Option<(String, u8)> {
    let (key, level) = if let Some((key, level)) = raw.rsplit_once('#') {
        let mut fields = key.splitn(3, '|');
        if fields.next()?.parse::<i64>().ok()? != start || fields.next()?.parse::<u32>().ok()? == 0 {
            return None;
        }
        fields.next()?;
        (key, level)
    } else {
        let (cycle, level) = raw.split_once(':')?;
        if cycle.parse::<i64>().ok()? != start {
            return None;
        }
        (current_key, level)
    };
    let n = level.parse::<u8>().ok()?;
    (n <= 2).then(|| (key.to_owned(), n))
}

// Bind the cycle-only format to the settings loaded from disk before serving API requests.
// Keep the collector's normal import as a fallback for disabled budgets or a failed write.
fn import_initial_budget(store: &Storage, settings: &Settings, now: i64) -> Result<(), String> {
    if settings.budget_gb == 0 || store.kv_get("budget_levels").is_some_and(|s| !s.is_empty()) {
        return Ok(());
    }
    let Some(raw) = store.kv_get("budget_state") else { return Ok(()) };
    let start = conwatch_core::budget::cycle_start(now, settings.budget_day);
    let current = format!("{start}|{}|{}", settings.budget_gb, settings.budget_iface);
    if let Some((key, level)) = legacy_budget_entry(&raw, start, &current) {
        store.write_batch(&[], &[], &[], &[("budget_levels".into(), format!("{key}#{level}"))])?;
    }
    Ok(())
}

fn collector(state: Shared, store: Store) {
    let (spike, newapp, trusted) = {
        let s = state.lock().unwrap();
        (s.spike_bps.clone(), s.new_app_alerts.clone(), s.settings.trusted_modules.clone())
    };
    let (mut engine, names, errors, infos) = build_engine(spike, newapp, &trusted);
    {
        let mut s = state.lock().unwrap();
        s.modules = names;
        s.module_errors = errors;
        s.module_infos = infos;
    }
    COLLECTOR_ACTIVE.store(true, Ordering::SeqCst);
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
    let mut saved_exes: HashSet<String> = HashSet::new();
    let mut etw_seen: HashSet<String> = HashSet::new();
    let started = std::time::Instant::now();
    let mut pending_flows: Vec<(i64, Row)> = Vec::new();
    // Per-interface bytes by (minute of the sample, interface); written every 30 s and at minute changes.
    let mut iface_acc: HashMap<(i64, String), (u64, u64)> = HashMap::new();
    let mut iface_last_flush = std::time::Instant::now();
    let writer = {
        // Bounded queue: if the disk stalls we count dropped ticks instead of growing without limit.
        let (tx, rx) = std::sync::mpsc::sync_channel::<Batch>(256);
        let store = store.clone();
        thread::spawn(move || {
            for b in rx {
                let flows: Vec<Flow> = b
                    .flows
                    .iter()
                    .map(|(m, (a, x, ip, p, u, rx, tx, lan))| Flow { minute: *m, app: a, exe: x, ip, port: *p, udp: *u, rx: *rx, tx: *tx, lan: *lan })
                    .collect();
                // A failed transaction is retried (the data is still in memory); only after three failures is
                // the batch given up, and then it is counted as lost.
                let mut saved = false;
                for attempt in 1..=3 {
                    let res = store.lock().unwrap().write_batch(&flows, &b.events, &b.ifaces, &b.kv);
                    match res {
                        Ok(()) => {
                            saved = true;
                            break;
                        }
                        Err(e) => {
                            note_write_error(&e);
                            if attempt == 3 {
                                note_lost_batch(&b);
                            } else {
                                thread::sleep(Duration::from_millis(800));
                            }
                        }
                    }
                }
                if let Some(days) = b.prune_days {
                    if let Err(e) = store.lock().unwrap().prune(days) {
                        note_write_error(&format!("prune: {e}"));
                    }
                }
                if let Some(d) = b.done {
                    let _ = d.send(saved);
                }
            }
        });
        tx
    };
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
    let mut last_drain = std::time::Instant::now();
    // Budget alert level already raised, per (cycle start | limit | interface), persisted together with the alert
    // so a restart does not repeat it and a lost write is not mistaken for a sent warning.
    let load_levels = |store: &Store| -> HashMap<String, u8> {
        store
            .lock()
            .unwrap()
            .kv_get("budget_levels")
            .map(|v| v.lines().filter_map(|l| l.rsplit_once('#').and_then(|(k, n)| Some((k.to_string(), n.parse().ok()?)))).collect())
            .unwrap_or_default()
    };
    let mut budget_levels = load_levels(&store);
    let legacy = if budget_levels.is_empty() { store.lock().unwrap().kv_get("budget_state") } else { None };
    let mut budget_kv: Vec<(String, String)> = Vec::new();
    loop {
        thread::sleep(Duration::from_secs(1));
        let final_flush = SHUTDOWN.load(Ordering::SeqCst);
        if BUDGET_RESET.swap(false, Ordering::Relaxed) {
            budget_levels = load_levels(&store);
        }
        let mut events = mon.poll().unwrap_or_default();
        // Per-flow bytes from ETW -> per-minute rows and per-app rates.
        let mut rates: HashMap<String, (u64, u64)> = HashMap::new();
        if session.is_some() {
            if names.len() > 5000 {
                names.clear();
                exes.clear();
            }
            // Elapsed time between two drains of the ETW counters (monotonic) -> bytes per second.
            let dt = last_drain.elapsed().as_secs_f64().max(0.2);
            last_drain = std::time::Instant::now();
            let drained = counters.take();
            let minute = now_secs() / 60 * 60;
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
                    None => {
                        // Process already gone. The image recorded at its start is authoritative: a PID can be
                        // reused, so it wins over names remembered from an earlier process with the same PID.
                        match counters.image_of(k.pid) {
                            Some(p) => {
                                exes.insert(k.pid, p.clone());
                                std::path::Path::new(&p).file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or(p)
                            }
                            None => names.get(&k.pid).cloned().unwrap_or_else(|| format!("pid {}", k.pid)),
                        }
                    }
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
                // ETW sees every flow, so it also catches apps the 1-second socket poll misses
                // (very short connections, UDP-only programs). The first seconds only prime the list.
                if is_public(&k.remote) {
                    let key = if exe_path.is_empty() { app.to_lowercase() } else { exe_path.to_lowercase() };
                    if etw_seen.insert(key) {
                        if started.elapsed() < Duration::from_secs(15) {
                            let _ = store.lock().unwrap().mark_known(if exe_path.is_empty() { &app } else { &exe_path });
                        } else {
                            events.push(Event::AppFirstSeen { process: app.clone(), exe: if exe_path.is_empty() { None } else { Some(exe_path.clone()) }, remote: Some(k.remote.to_string()) });
                        }
                    }
                }
                rows.push((app, exe_path, k.remote.to_string(), k.port, k.udp, rx, tx, !is_public(&k.remote)));
            }
            pending_flows.extend(rows.into_iter().map(|r| (minute, r)));
            for v in rates.values_mut() {
                *v = ((v.0 as f64 / dt) as u64, (v.1 as f64 / dt) as u64);
            }
        }
        // "New application" means never seen before, across restarts.
        if events.iter().any(|e| matches!(e, Event::AppFirstSeen { .. })) {
            let st = store.lock().unwrap();
            events.retain(|e| match e {
                Event::AppFirstSeen { process, exe, .. } => {
                    if let Some(x) = exe {
                        // Remember the path right away: the process may be gone before the periodic save.
                        if saved_exes.insert(x.to_lowercase()) {
                            let _ = st.set_exes(&[(process.clone(), x.clone())]);
                        }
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
                    let (level, msg) = match block_locked(exe) {
                        Ok(()) => (AlertLevel::Warning, format!("Automatically blocked new application: {process}")),
                        Err(e) => (AlertLevel::Critical, format!("Could not block {process}: {e}")),
                    };
                    extra.push(Event::Alert(Alert { level, source: "auto-block".into(), message: msg, exe: Some(exe.clone()) }));
                }
            }
            all.extend(extra);
        }

        // Data budget: warn once at 80% and once at 100% per billing cycle.
        if tick % 60 == 7 {
            let (limit_gb, day, iface) = {
                let s = state.lock().unwrap();
                (s.settings.budget_gb, s.settings.budget_day, s.settings.budget_iface.clone())
            };
            if limit_gb > 0 {
                let start = conwatch_core::budget::cycle_start(now_secs(), day);
                let used = { let (r, t) = budget_usage(&store, &iface, start); r + t };
                let limit = limit_gb as u64 * 1_000_000_000;
                let level: u8 = if used >= limit { 2 } else if used * 10 >= limit * 8 { 1 } else { 0 };
                let key = format!("{start}|{limit_gb}|{iface}");
                let mut imported = false;
                if budget_levels.is_empty() {
                    if let Some((k, n)) = legacy.as_deref().and_then(|v| legacy_budget_entry(v, start, &key)) {
                        budget_levels.insert(k, n);
                        imported = true;
                    }
                }
                let prev = budget_levels.get(&key).copied().unwrap_or(0);
                if level > prev {
                    let (lvl, msg) = if level == 2 {
                        (AlertLevel::Critical, format!("Data budget reached: {:.1} GB of {} GB used this cycle", used as f64 / 1e9, limit_gb))
                    } else {
                        (AlertLevel::Warning, format!("80% of the data budget used: {:.1} GB of {} GB this cycle", used as f64 / 1e9, limit_gb))
                    };
                    all.push(Event::Alert(Alert { level: lvl, source: "data-budget".into(), message: msg, exe: None }));
                }
                // Persist an import even when the previous warning already covers this level.
                if level > prev || imported {
                    budget_levels.insert(key, level.max(prev));
                    // Only the current cycle's levels are kept; they are saved in the same transaction as the alert.
                    budget_levels.retain(|k, _| k.starts_with(&format!("{start}|")));
                    let text: Vec<String> = budget_levels.iter().map(|(k, n)| format!("{k}#{n}")).collect();
                    budget_kv.push(("budget_levels".into(), text.join("\n")));
                }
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
                            exe: Some(exe.clone()),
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

        // Database writes go to a writer thread (original timestamps kept), so the sampler never waits
        // for a report that happens to hold the database.
        let stamp = now_secs();
        let prune_days = if tick.is_multiple_of(3600) { Some(state.lock().unwrap().settings.retention_days as i64) } else { None };
        for (n, r, t) in traffic.ifaces() {
            let e = iface_acc.entry((stamp / 60 * 60, n.clone())).or_insert((0, 0));
            e.0 += r;
            e.1 += t;
        }
        let this_minute = stamp / 60 * 60;
        let mut ifaces: Vec<conwatch_core::storage::IfaceBatch> = Vec::new();
        if final_flush || iface_last_flush.elapsed() >= Duration::from_secs(30) || iface_acc.keys().any(|(m, _)| *m < this_minute) {
            let mut by_min: std::collections::BTreeMap<i64, Vec<(String, u64, u64)>> = Default::default();
            for ((m, n), (r, t)) in iface_acc.drain() {
                by_min.entry(m).or_default().push((n, r, t));
            }
            ifaces = by_min.into_iter().collect();
            iface_last_flush = std::time::Instant::now();
        }
        if !pending_flows.is_empty() || !all.is_empty() || prune_days.is_some() || !ifaces.is_empty() || !budget_kv.is_empty() || final_flush {
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let batch = Batch {
                flows: std::mem::take(&mut pending_flows),
                events: all.into_iter().map(|e| (stamp, e)).collect(),
                ifaces,
                kv: std::mem::take(&mut budget_kv),
                prune_days,
                done: if final_flush { Some(done_tx) } else { None },
            };
            if final_flush {
                // Blocking send: at shutdown we wait for the queue instead of dropping.
                let outcome = match writer.send(batch) {
                    Err(e) => {
                        note_lost_batch(&e.0);
                        2
                    }
                    Ok(()) => match done_rx.recv_timeout(Duration::from_secs(5)) {
                        Ok(true) => 1,
                        Ok(false) => 2,
                        Err(_) => 3,
                    },
                };
                SHUTDOWN_RESULT.store(outcome, Ordering::SeqCst);
            } else if let Err(e) = writer.try_send(batch) {
                // Queue full (disk stalled) or writer gone: the tick is lost, and we say so.
                DB_DROPPED.fetch_add(1, Ordering::Relaxed);
                use std::sync::mpsc::TrySendError::{Disconnected, Full};
                let (Full(batch) | Disconnected(batch)) = &e;
                note_lost_batch(batch);
                note_write_error(&format!("write queue unavailable: {e}"));
            }
        }
        if final_flush {
            if SHUTDOWN_RESULT.load(Ordering::SeqCst) == 0 {
                SHUTDOWN_RESULT.store(1, Ordering::SeqCst); // nothing was pending
            }
            COLLECTOR_ACTIVE.store(false, Ordering::SeqCst);
            SHUTDOWN_DONE.store(true, Ordering::SeqCst);
            return;
        }

        // CPU/memory/disk history is only for the System view: while nobody has looked at the dashboard
        // for two minutes (tray only), sample it every 10th second instead of every second.
        let watched = now_secs() - LAST_API.load(Ordering::Relaxed) < 120;
        let mut s = state.lock().unwrap();
        if watched || tick.is_multiple_of(10) {
            let sample = sysmon.sample(now_secs());
            s.sys_hist.push_back(sample);
            if s.sys_hist.len() > 3600 {
                s.sys_hist.pop_front();
            }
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
        let pairs: Vec<(String, String)> = pairs.into_iter().filter(|p| saved_exes.insert(p.1.to_lowercase())).collect();
        if !pairs.is_empty() {
            let _ = store.lock().unwrap().set_exes(&pairs);
        }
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
    let _ = std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), 262_144), &mut body);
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

/// Unix time of the last request from a dashboard window (idle = running in the tray only).
static LAST_API: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

fn handle(mut req: Request, state: &Shared, store: &Store) {
    LAST_API.store(now_secs(), Ordering::Relaxed);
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
    let range = q.get("range").and_then(|r| r.parse::<i64>().ok()).unwrap_or(300).clamp(60, 400 * 86400);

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
            let mut s = state.lock().unwrap();
            let settings_ui = settings_for_ui(&mut s.settings);
            json_resp(
                json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "settings": settings_ui,
                    "procnet_error": s.procnet_error,
                    "geo": s.geo.is_some(),
                    "modules": s.modules,
                    "module_errors": s.module_errors,
                    "module_list": s.module_infos,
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
            let mut country_apps: HashMap<String, HashMap<(String, String), u64>> = HashMap::new();
            let mut unclassified = (0u64, 0u64);
            // Every (host, app) pair counts towards its own country, not just the host's top app.
            for (ip, app, exe, bytes) in &pairs {
                if let Some(cc) = ip.parse::<IpAddr>().ok().and_then(|ip| s.geo.as_ref().and_then(|g| g.country(ip))) {
                    *country_apps.entry(cc).or_default().entry((app.clone(), exe.clone())).or_insert(0) += bytes;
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
                    hosts.push(json!({"name": name.unwrap_or_else(|| h.ip.clone()), "ip": h.ip, "rx": h.rx, "tx": h.tx, "app": h.top_app, "exe": h.top_exe, "country": cc}));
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
                        let mut apps: Vec<(&(String, String), &u64)> = country_apps.get(c).map(|m| m.iter().collect()).unwrap_or_default();
                        apps.sort_by_key(|(_, b)| std::cmp::Reverse(**b));
                        let top: Vec<&(String, String)> = apps.iter().take(3).map(|(k, _)| *k).collect();
                        // Same program name from two different folders: show the folder to tell them apart.
                        let label = |k: &(String, String)| {
                            if top.iter().filter(|o| o.0.eq_ignore_ascii_case(&k.0)).count() > 1 && !k.1.is_empty() {
                                let dir = std::path::Path::new(&k.1).parent().and_then(|d| d.file_name()).map(|d| d.to_string_lossy().into_owned()).unwrap_or_default();
                                format!("{} ({dir})", k.0)
                            } else {
                                k.0.clone()
                            }
                        };
                        json!({"code": c, "rx": r, "tx": x, "apps": top.iter().map(|k| label(k)).collect::<Vec<_>>()})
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
            json_resp(json!({"apps": list, "auto_block": s.settings.auto_block_new_apps, "can_block": cfg!(windows) && s.fw_error.is_none() && firewall::can_modify(), "needs_admin": cfg!(windows) && !firewall::can_modify(), "fw_error": s.fw_error}), 200)
        }
        (Method::Post, "/api/firewall") => {
            let b = read_body(&mut req);
            let _fw = fw_guard();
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
                    if let Err(e) = &fresh {
                        errors.push(format!("could not confirm the result: {e}"));
                    }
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
        (Method::Post, "/api/modules/trust") => {
            // Approve or revoke one module version ("name:fingerprint"); takes effect after a restart.
            let v = read_body(&mut req);
            let (id, trust) = (v["id"].as_str().unwrap_or("").to_string(), v["trust"].as_bool().unwrap_or(false));
            let mut s = state.lock().unwrap();
            // Only ids of modules that are actually on disk can be approved.
            if !s.module_infos.iter().any(|m| format!("{}:{}", m.name, m.fingerprint) == id) {
                json_resp(json!({"error": "unknown module (changed or removed since the list was loaded)"}), 404)
            } else {
                let id_str = id.clone();
                let mut new = s.settings.clone();
                new.trusted_modules.retain(|t| *t != id);
                if trust {
                    new.trusted_modules.push(id);
                }
                let new = new.sanitized();
                match new.save(&settings_path()) {
                    Ok(()) => {
                        for m in s.module_infos.iter_mut() {
                            if format!("{}:{}", m.name, m.fingerprint) == id_str {
                                m.trusted = trust;
                            }
                        }
                        s.settings = new;
                        json_resp(json!({"ok": true, "restart_required": true}), 200)
                    }
                    Err(e) => json_resp(json!({"error": e}), 500),
                }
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
                    let aligned = st.usage_between(from / 60 * 60, (to / 60 + 1) * 60 - 1).unwrap_or((0, 0));
                    let (r, t) = st.usage_between(from, to).unwrap_or((0, 0));
                    (st.breakdown_between(from / 60 * 60, to, 8, 500).unwrap_or_default(), (r, t, aligned), st.alerts_between(from, to, 30).unwrap_or_default())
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
                        json!({"name": name.unwrap_or_else(|| h.ip.clone()), "ip": h.ip, "rx": h.rx, "tx": h.tx, "app": h.top_app, "exe": h.top_exe, "country": cc})
                    })
                    .collect();
                json_resp(
                    json!({
                        "from": from, "to": to, "total": {"rx": tot.0, "tx": tot.1},
                        // Applications and hosts come from per-minute flow rows: they cover whole minutes.
                        "flows_from": from / 60 * 60, "flows_to": (to / 60 + 1) * 60, "flows_total": {"rx": tot.2 .0, "tx": tot.2 .1},
                        "apps": bd.apps.iter().map(|(a, e, r, t)| json!({"name": a, "exe": e, "rx": r, "tx": t})).collect::<Vec<_>>(),
                        "hosts": hosts,
                        "alerts": alerts.iter().map(|r| json!({"ts": r.ts, "level": r.alert.level, "source": r.alert.source, "message": r.alert.message})).collect::<Vec<_>>(),
                        "flows_available": s.procnet_error.is_none(),
                    }),
                    200,
                )
            }
        }
        (Method::Get, "/api/app_history") => {
            // Whole history of one application (by executable path when known, else by name).
            let app = q.get("app").cloned().unwrap_or_default();
            let exe = q.get("exe").cloned().unwrap_or_default();
            if app.is_empty() && exe.is_empty() {
                json_resp(json!({"error": "missing app/exe"}), 400)
            } else {
                let since = (now_secs() - range) / 60 * 60;
                let bucket = (range / 150).max(60);
                let (series, hosts) = store.lock().unwrap().app_history(&app, &exe, since, bucket).unwrap_or_default();
                let s = state.lock().unwrap();
                let hosts: Vec<Value> = hosts
                    .iter()
                    .map(|(ip, r, t)| {
                        let a: Option<IpAddr> = ip.parse().ok();
                        let name = a.and_then(|a| s.lookup_host(a));
                        let cc = a.and_then(|a| s.geo.as_ref().and_then(|g| g.country(a)));
                        json!({"name": name.unwrap_or_else(|| ip.clone()), "ip": ip, "rx": r, "tx": t, "country": cc})
                    })
                    .collect();
                let (rx, tx) = series.iter().fold((0u64, 0u64), |a, x| (a.0 + x.1, a.1 + x.2));
                json_resp(json!({"retention_days": s.settings.retention_days, "app": app, "exe": exe, "range": range, "bucket": bucket, "now": now_secs(), "series": series, "hosts": hosts, "total": {"rx": rx, "tx": tx}, "flows_available": s.procnet_error.is_none()}), 200)
            }
        }
        (Method::Get, "/api/budget") => {
            let (limit_gb, day, iface) = {
                let s = state.lock().unwrap();
                (s.settings.budget_gb, s.settings.budget_day, s.settings.budget_iface.clone())
            };
            let start = conwatch_core::budget::cycle_start(now_secs(), day);
            let (rx, tx) = budget_usage(store, &iface, start);
            let next = conwatch_core::budget::cycle_start(start + 32 * 86400, day);
            let first = if iface.is_empty() { store.lock().unwrap().first_minute_since(start) } else { store.lock().unwrap().first_iface_minute_since(&iface, start) };
            json_resp(json!({"limit_gb": limit_gb, "cycle_start": start, "cycle_end": next, "iface": iface, "first_ts": first, "used": rx + tx, "rx": rx, "tx": tx}), 200)
        }
        (Method::Get, "/api/ifaces") => {
            let l = store.lock().unwrap().interfaces();
            let all: Vec<&String> = l.iter().map(|(n, _)| n).collect();
            let l: Vec<(String, u64)> = l.iter().filter(|(n, _)| !conwatch_core::traffic::is_duplicate_binding(n, &all)).cloned().collect();
            json_resp(json!({"interfaces": l.iter().map(|(n, b)| json!({"name": n, "bytes": b})).collect::<Vec<_>>()}), 200)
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
                    "modules_dropped": conwatch_core::external::dropped_events(), "db_dropped": DB_DROPPED.load(Ordering::Relaxed), "db_lost_batches": DB_LOST_BATCHES.load(Ordering::Relaxed), "db_lost_samples": DB_LOST_SAMPLES.load(Ordering::Relaxed), "db_lost_iface_buckets": DB_LOST_IFACE_BUCKETS.load(Ordering::Relaxed), "db_errors": DB_ERRORS.load(Ordering::Relaxed), "db_last_error": DB_LAST_ERROR.lock().map(|e| e.clone()).unwrap_or_default(), "sys_samples": s.sys_hist.len(), "connections": s.conns.len(),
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
                    "save" => match read_rules_locked() {
                        // Never overwrite a profile with a guess: if the rules cannot be read, change nothing.
                        Err(e) => json_resp(json!({"error": format!("cannot read firewall rules: {e}")}), 500),
                        Ok(cur) => {
                            let rules: Vec<ProfileRule> = cur.into_iter().map(|b| ProfileRule { exe: b.exe, inbound: b.inbound, outbound: b.outbound }).collect();
                            update_profile(state, &name, Some(rules))
                        }
                    },
                    "delete" => update_profile(state, &name, None),
                    "preview" | "apply" => {
                        let _fw = fw_guard();
                        let want = state.lock().unwrap().settings.profiles.get(&name).cloned();
                        let Some(want) = want else {
                            let _ = req.respond(json_resp(json!({"error": format!("no such profile: {name}")}), 404));
                            return;
                        };
                        let cur = match firewall::try_blocked() {
                            Ok(c) => c,
                            Err(e) => {
                                let _ = req.respond(json_resp(json!({"error": format!("cannot read firewall rules: {e}")}), 500));
                                return;
                            }
                        };
                        let changes = plan_profile(&want, &cur);
                        let plan_id = plan_id(&changes);
                        let view: Vec<Value> = changes.iter().map(|c| json!({"exe": c.exe, "dir": c.dir.tag(), "action": if c.block { "block" } else { "allow" }})).collect();
                        if action == "preview" {
                            json_resp(json!({"ok": true, "changes": view, "plan_id": plan_id}), 200)
                        } else if b["plan_id"].as_str() != Some(plan_id.as_str()) {
                            json_resp(json!({"error": "the firewall changed since the preview; preview again", "changes": view, "plan_id": plan_id}), 409)
                        } else {
                            let result = apply_changes(&RealFw, &changes, &cur);
                            if let Ok(nb) = firewall::try_blocked() {
                                state.lock().unwrap().blocked = nb;
                            }
                            match result {
                                Ok(()) => json_resp(json!({"ok": true, "applied": changes.len()}), 200),
                                Err((errs, rb)) => {
                                    let (restored, left) = match rb {
                                        Rollback::Restored => (true, Vec::new()),
                                        Rollback::Differs(v) => (false, v),
                                    };
                                    json_resp(json!({"ok": false, "errors": errs, "rolled_back": restored, "rollback_problems": left}), 500)
                                }
                            }
                        }
                    }
                    _ => json_resp(json!({"error": "unknown action"}), 400),
                }
            }
        }
        (Method::Get, "/api/alerts") => {
            let important = q.get("filter").map(|f| f != "all").unwrap_or(true);
            let since = if range >= 31 * 86400 { 0 } else { now_secs() - range };
            let needle = q.get("q").map(|s| s.to_lowercase()).unwrap_or_default();
            let offset = q.get("offset").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0).min(1_000_000);
            // A refresh may ask for everything already shown (up to 2000), so loaded pages are not cut back.
            let limit = q.get("limit").and_then(|v| v.parse::<usize>().ok()).unwrap_or(200).clamp(1, 2000);
            let before = q.get("before_ts").and_then(|v| v.parse::<i64>().ok()).zip(q.get("before_id").and_then(|v| v.parse::<i64>().ok()));
            let (rows, has_more) = store.lock().unwrap().alerts_page_before(limit, offset, important, since, &needle, before).unwrap_or_default();
            let s = state.lock().unwrap();
            let items: Vec<Value> = rows
                .into_iter()
                .map(|r| {
                    // "... first network connection to <ip>" -> attach a host name when known.
                    let host = r.alert.message.rsplit_once(" to ").and_then(|(_, ip)| ip.parse::<IpAddr>().ok()).and_then(|ip| s.lookup_host(ip));
                    json!({"id": r.id, "ts": r.ts, "level": r.alert.level, "source": r.alert.source, "message": r.alert.message, "read": r.read, "host": host, "exe": r.alert.exe, "protected": r.alert.exe.as_deref().map(is_protected).unwrap_or(false)})
                })
                .collect();
            json_resp(json!({"alerts": items, "now": now_secs(), "has_more": has_more, "offset": offset}), 200)
        }
        (Method::Post, "/api/alerts/read") => {
            match store.lock().unwrap().mark_alerts_read() {
                Ok(()) => json_resp(json!({"ok": true}), 200),
                Err(e) => json_resp(json!({"error": e}), 500),
            }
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
            conwatch_core::system::want_gpu(now_secs());
            let s = state.lock().unwrap();
            let since = now_secs() - range.min(3600);
            let v: Vec<Value> = s.sys_hist.iter().filter(|x| x.ts >= since).map(|x| json!([x.ts, x.cpu, x.mem_used, x.mem_total, x.disk_read, x.disk_write, x.gpu])).collect();
            json_resp(json!({"samples": v}), 200)
        }
        (Method::Post, "/api/settings") => {
            let body = read_body(&mut req);
            if body.is_null() {
                let _ = req.respond(json_resp(json!({"error": "invalid or oversized request body (limit 256 KiB)"}), 400));
                return;
            }
            // A patch: only the fields present are changed, everything else keeps its current value, so
            // two open dashboards (or a stale form) cannot overwrite each other's unrelated settings.
            let Value::Object(patch) = body else {
                let _ = req.respond(json_resp(json!({"error": "settings must be a JSON object"}), 400));
                return;
            };
            let mut s = state.lock().unwrap();
            // Profiles and module approvals are not part of a patch: keep them out of the JSON round trip.
            let profiles = std::mem::take(&mut s.settings.profiles);
            let trusted = std::mem::take(&mut s.settings.trusted_modules);
            let mut merged = serde_json::to_value(&s.settings).unwrap_or(Value::Null);
            s.settings.profiles = profiles;
            s.settings.trusted_modules = trusted;
            if let Some(o) = merged.as_object_mut() {
                for (k, v) in patch {
                    // Profiles and module approvals have their own endpoints.
                    if k != "profiles" && k != "trusted_modules" {
                        o.insert(k, v);
                    }
                }
            }
            match serde_json::from_value::<Settings>(merged) {
                Err(e) => json_resp(json!({"error": e.to_string()}), 400),
                Ok(mut new) => {
                    new.profiles = s.settings.profiles.clone();
                    new.trusted_modules = s.settings.trusted_modules.clone();
                    let new = new.sanitized();
                    // Persist first; only a successful save changes the running settings.
                    match new.save(&settings_path()) {
                        Ok(()) => {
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
                thread::sleep(Duration::from_millis(400));
                // The elevated copy is already starting: hand over what is still in memory first.
                let r = shutdown_flush();
                if r == FlushResult::Failed || r == FlushResult::TimedOut {
                    eprintln!("final write before the elevated restart: {r:?}");
                }
                std::process::exit(0);
            });
            json!({"ok": true})
        }
        _ => json!({"error": "elevation was cancelled or failed"}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_budget_key_is_bound_before_the_dashboard_can_change_interfaces() {
        let db = Storage::open_memory().unwrap();
        let now = 1_700_000_000;
        let start = conwatch_core::budget::cycle_start(now, 1);
        let mut s = Settings { budget_day: 1, budget_gb: 1, budget_iface: "A".into(), ..Settings::default() };
        db.kv_set("budget_state", &format!("{start}:1"));
        import_initial_budget(&db, &s, now).unwrap();
        assert_eq!(db.kv_get("budget_levels"), Some(format!("{start}|1|A#1")));
        s.budget_iface = "B".into();
        import_initial_budget(&db, &s, now).unwrap();
        assert_eq!(db.kv_get("budget_levels"), Some(format!("{start}|1|A#1")));
    }

    #[test]
    fn legacy_budget_preserves_the_original_limit_and_interface() {
        let current = "123|7|B";
        assert_eq!(legacy_budget_entry("123|1|A#1", 123, current), Some(("123|1|A".into(), 1)));
        assert_eq!(legacy_budget_entry("123|7|A#2#1", 123, current), Some(("123|7|A#2".into(), 1)));
        assert_eq!(legacy_budget_entry("123|7|#2", 123, current), Some(("123|7|".into(), 2)));
        assert_eq!(legacy_budget_entry("122|7|B#1", 123, current), None);
        assert_eq!(legacy_budget_entry("123|7|B#3", 123, current), None);
    }

    #[test]
    fn legacy_budget_cycle_only_applies_to_the_current_cycle() {
        assert_eq!(legacy_budget_entry("123:1", 123, "123|1|A"), Some(("123|1|A".into(), 1)));
        assert_eq!(legacy_budget_entry("122:1", 123, "123|1|A"), None);
    }

    #[test]
    fn flush_without_a_collector_returns_at_once() {
        let t = std::time::Instant::now();
        assert_eq!(shutdown_flush(), FlushResult::NoCollector);
        assert!(t.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn meta_settings_keep_profiles_and_approvals_intact() {
        let mut s = Settings::default();
        s.profiles.insert("work".into(), vec![]);
        s.trusted_modules.push("x:abc".into());
        let v = settings_for_ui(&mut s);
        assert_eq!(v["profiles"]["work"]["count"], 0);
        assert!(v.get("trusted_modules").is_none());
        assert_eq!(s.profiles.len(), 1);
        assert_eq!(s.trusted_modules, vec!["x:abc".to_string()]);
    }

    fn rule(exe: &str, inbound: bool, outbound: bool) -> ProfileRule {
        ProfileRule { exe: exe.into(), inbound, outbound }
    }
    fn blk(exe: &str, inbound: bool, outbound: bool) -> Blocked {
        Blocked { exe: exe.into(), inbound, outbound }
    }

    type Hook = Box<dyn FnMut(&mut Vec<Blocked>)>;

    /// In-memory firewall; `on_set` runs before each change (to simulate something happening meanwhile).
    struct FakeFw {
        rules: std::cell::RefCell<Vec<Blocked>>,
        fail_exe: &'static str,
        refuse_block_of: &'static str,
        hook: std::cell::RefCell<Option<Hook>>,
    }
    impl Fw for FakeFw {
        fn read(&self) -> Result<Vec<Blocked>, String> {
            Ok(self.rules.borrow().clone())
        }
        fn set(&self, c: &Change) -> Result<(), String> {
            if let Some(h) = self.hook.borrow_mut().as_mut() {
                h(&mut self.rules.borrow_mut());
            }
            if c.exe.eq_ignore_ascii_case(self.fail_exe) || (c.block && c.exe.eq_ignore_ascii_case(self.refuse_block_of)) {
                return Err("denied".into());
            }
            let mut r = self.rules.borrow_mut();
            if let Some(b) = r.iter_mut().find(|b| b.exe.eq_ignore_ascii_case(&c.exe)) {
                if c.dir == Dir::In { b.inbound = c.block } else { b.outbound = c.block }
            } else if c.block {
                r.push(Blocked { exe: c.exe.clone(), inbound: c.dir == Dir::In, outbound: c.dir == Dir::Out });
            }
            r.retain(|b| b.inbound || b.outbound);
            Ok(())
        }
    }

    #[test]
    fn rollback_keeps_a_block_made_meanwhile_and_restores_the_rest() {
        let before = vec![blk("C:\\a.exe", false, true), blk("C:\\b.exe", false, true), blk("C:\\z.exe", false, true)];
        let fw = FakeFw { rules: std::cell::RefCell::new(before.clone()), fail_exe: "C:\\z.exe", refuse_block_of: "", hook: std::cell::RefCell::new(None) };
        // While Z is being processed, an automatic block of N appears (both directions).
        *fw.hook.borrow_mut() = Some(Box::new(|r: &mut Vec<Blocked>| {
            if !r.iter().any(|b| b.exe == "C:\\n.exe") {
                r.push(Blocked { exe: "C:\\n.exe".into(), inbound: true, outbound: true });
            }
        }));
        let changes = plan_profile(&[], &before);
        let res = apply_changes(&fw, &changes, &before);
        let (errs, rb) = res.unwrap_err();
        assert!(!errs.is_empty());
        assert_eq!(rb, Rollback::Restored);
        let mut now = fw.rules.borrow().clone();
        now.sort_by(|a, b| a.exe.cmp(&b.exe));
        assert_eq!(now, vec![blk("C:\\a.exe", false, true), blk("C:\\b.exe", false, true), blk("C:\\n.exe", true, true), blk("C:\\z.exe", false, true)]);
    }

    #[test]
    fn rollback_reports_pairs_it_could_not_restore() {
        let before = vec![blk("C:\\a.exe", false, true), blk("C:\\z.exe", false, true)];
        // A can be unblocked, Z cannot; and re-blocking A is refused, so the rollback cannot finish.
        let fw = FakeFw { rules: std::cell::RefCell::new(before.clone()), fail_exe: "C:\\z.exe", refuse_block_of: "C:\\a.exe", hook: std::cell::RefCell::new(None) };
        let changes = plan_profile(&[], &before);
        let (errs, rb) = apply_changes(&fw, &changes, &before).unwrap_err();
        assert!(!errs.is_empty());
        match rb {
            Rollback::Differs(p) => assert!(p.iter().any(|x| x.contains("a.exe"))),
            Rollback::Restored => panic!("a failed restore must not be reported as success"),
        }
    }

    #[test]
    fn profile_plan_is_per_direction() {
        // Profile: only inbound blocked. Now: only outbound blocked -> allow out, block in.
        let plan = plan_profile(&[rule("C:\\x\\a.exe", true, false)], &[blk("c:\\X\\A.exe", false, true)]);
        let got: Vec<(Dir, bool)> = plan.iter().map(|c| (c.dir, c.block)).collect();
        assert_eq!(got.len(), 2);
        assert!(got.contains(&(Dir::Out, false)) && got.contains(&(Dir::In, true)));
        // Same state -> nothing to do; the plan id is stable.
        assert!(plan_profile(&[rule("C:\\x\\a.exe", true, true)], &[blk("C:\\x\\a.exe", true, true)]).is_empty());
        assert_eq!(plan_id(&plan), plan_id(&plan_profile(&[rule("C:\\x\\a.exe", true, false)], &[blk("C:\\x\\a.exe", false, true)])));
    }

    #[test]
    fn profile_never_newly_blocks_system_files() {
        let sys = format!("{}\\System32\\svchost.exe", std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()));
        assert!(plan_profile(&[rule(&sys, true, true)], &[]).is_empty());
    }

    #[test]
    fn ui_has_no_bom_or_mojibake() {
        assert!(!INDEX.starts_with('\u{feff}'));
        for bad in ["â€", "â–", "Ă", "Ĺ", "\u{fffd}"] {
            assert!(!INDEX.contains(bad), "mojibake sequence {bad:?} in index.html");
        }
        assert!(INDEX.contains('▼') && INDEX.contains('▲'));
    }
}
