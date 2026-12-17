//! SQLite persistence: traffic history, per-flow usage, alerts, devices, known apps.

use crate::event::{Alert, AlertLevel, Event};
use rusqlite::{params, Connection as Db};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// (rx, tx) byte totals.
pub type Bytes = (u64, u64);

pub struct Storage {
    db: Db,
}

pub fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq)]
pub struct AlertRow {
    pub id: i64,
    pub ts: i64,
    pub alert: Alert,
    pub read: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DeviceRow {
    pub mac: String,
    pub ip: String,
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HostUsage {
    pub ip: String,
    pub rx: u64,
    pub tx: u64,
    pub top_app: String,
}

/// Everything the Breakdown view needs, computed from one pass over `flows`.
#[derive(Debug, Default)]
pub struct Breakdown {
    /// (name, exe path or '', rx, tx): the same name with different paths is listed separately.
    pub apps: Vec<(String, String, u64, u64)>,
    pub hosts: Vec<HostUsage>,
    /// (port, udp, rx, tx), WAN only.
    pub ports: Vec<(u16, bool, u64, u64)>,
    /// Local-network (rx, tx).
    pub lan: (u64, u64),
    /// (ip, app, bytes) for every WAN pair, so callers can attribute hosts to several apps.
    pub pairs: Vec<(String, String, u64)>,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct StorageStats {
    pub db_bytes: u64,
    pub traffic_rows: u64,
    pub minute_rows: u64,
    pub flow_rows: u64,
    pub alert_rows: u64,
    pub oldest_ts: i64,
}

/// Row of the per-minute flow table (what ETW attributes to a process/remote/port).
pub struct Flow<'a> {
    pub minute: i64,
    pub app: &'a str,
    /// Executable path ('' if unknown): two different programs with the same name stay apart.
    pub exe: &'a str,
    pub ip: &'a str,
    pub port: u16,
    pub udp: bool,
    pub rx: u64,
    pub tx: u64,
    pub lan: bool,
}

impl Storage {
    pub fn open(path: &Path) -> Result<Self, String> {
        Self::init(Db::open(path).map_err(|e| e.to_string())?)
    }

    pub fn open_memory() -> Result<Self, String> {
        Self::init(Db::open_in_memory().map_err(|e| e.to_string())?)
    }

    /// Upgrade databases created before flows/app_exes were keyed by executable path.
    fn migrate_exe_identity(db: &Db) -> Result<(), String> {
        let has_col = |table: &str, col: &str| -> bool {
            db.query_row(&format!("SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name='{col}'"), [], |r| r.get::<_, i64>(0)).unwrap_or(0) > 0
        };
        let e = |e: rusqlite::Error| e.to_string();
        // app_exes: (app PRIMARY KEY, exe) -> (exe PRIMARY KEY, app)
        if has_col("app_exes", "app") && db.query_row("SELECT pk FROM pragma_table_info('app_exes') WHERE name='app'", [], |r| r.get::<_, i64>(0)).unwrap_or(0) == 1 {
            db.execute_batch(
                "BEGIN;
                 ALTER TABLE app_exes RENAME TO app_exes_old;
                 CREATE TABLE app_exes(exe TEXT PRIMARY KEY COLLATE NOCASE, app TEXT NOT NULL);
                 INSERT OR REPLACE INTO app_exes SELECT exe, app FROM app_exes_old;
                 DROP TABLE app_exes_old;
                 COMMIT;",
            )
            .map_err(e)?;
        }
        // flows: add exe to the key; old rows get the exe last known for their process name.
        if has_col("flows", "app") && !has_col("flows", "exe") {
            db.execute_batch(
                "BEGIN;
                 DROP INDEX IF EXISTS flows_ip_minute;
                 ALTER TABLE flows RENAME TO flows_old;
                 CREATE TABLE flows(
                     minute INTEGER NOT NULL, app TEXT NOT NULL, exe TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL, port INTEGER NOT NULL, udp INTEGER NOT NULL,
                     rx INTEGER NOT NULL, tx INTEGER NOT NULL, lan INTEGER NOT NULL,
                     PRIMARY KEY(minute, app, exe, ip, port, udp));
                 INSERT INTO flows
                     SELECT minute, app, COALESCE((SELECT exe FROM app_exes e WHERE lower(e.app) = lower(o.app) ORDER BY e.rowid DESC LIMIT 1), ''),
                            ip, port, udp, SUM(rx), SUM(tx), MAX(lan)
                     FROM flows_old o GROUP BY minute, app, 3, ip, port, udp;
                 DROP TABLE flows_old;
                 COMMIT;",
            )
            .map_err(e)?;
        }
        Ok(())
    }

    fn init(db: Db) -> Result<Self, String> {
        Self::migrate_exe_identity(&db)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS traffic(ts INTEGER NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL, ms INTEGER NOT NULL);
             CREATE INDEX IF NOT EXISTS traffic_ts ON traffic(ts);
             CREATE TABLE IF NOT EXISTS traffic_min(minute INTEGER PRIMARY KEY, rx INTEGER NOT NULL, tx INTEGER NOT NULL, ms INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS flows(
                 minute INTEGER NOT NULL, app TEXT NOT NULL, exe TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL, port INTEGER NOT NULL, udp INTEGER NOT NULL,
                 rx INTEGER NOT NULL, tx INTEGER NOT NULL, lan INTEGER NOT NULL,
                 PRIMARY KEY(minute, app, exe, ip, port, udp));
             CREATE INDEX IF NOT EXISTS flows_ip_minute ON flows(ip, minute);
             CREATE TABLE IF NOT EXISTS app_exes(exe TEXT PRIMARY KEY COLLATE NOCASE, app TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS exe_stamps(exe TEXT PRIMARY KEY COLLATE NOCASE, size INTEGER NOT NULL, mtime INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS known_apps(app TEXT PRIMARY KEY, first_seen INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS devices(mac TEXT PRIMARY KEY, ip TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS device_names(mac TEXT PRIMARY KEY, name TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS alerts(ts INTEGER NOT NULL, level TEXT NOT NULL, source TEXT NOT NULL, message TEXT NOT NULL);",
        )
        .map_err(|e| e.to_string())?;
        // Migration: alerts.read (ignore the error if the column already exists).
        let _ = db.execute("ALTER TABLE alerts ADD COLUMN read INTEGER NOT NULL DEFAULT 0", []);
        // Migration: build the per-minute rollup from existing per-second history (once).
        let empty: bool = db.query_row("SELECT NOT EXISTS(SELECT 1 FROM traffic_min)", [], |r| r.get(0)).unwrap_or(false);
        if empty {
            let _ = db.execute(
                "INSERT OR IGNORE INTO traffic_min SELECT ts/60*60, SUM(rx), SUM(tx), SUM(ms) FROM traffic GROUP BY ts/60*60",
                [],
            );
        }
        Ok(Self { db })
    }

    /// Persist the events worth keeping (traffic samples and alerts).
    pub fn record(&self, ev: &Event) -> Result<(), String> {
        let ts = now_secs();
        match ev {
            Event::TrafficSample { rx_bytes, tx_bytes, interval_ms } => {
                let (rx, tx, ms) = (*rx_bytes as i64, *tx_bytes as i64, *interval_ms as i64);
                self.db
                    .execute(
                        "INSERT INTO traffic_min VALUES(?1/60*60, ?2, ?3, ?4)
                         ON CONFLICT(minute) DO UPDATE SET rx = rx + ?2, tx = tx + ?3, ms = ms + ?4",
                        params![ts, rx, tx, ms],
                    )
                    .map_err(|e| e.to_string())?;
                self.db.execute("INSERT INTO traffic VALUES(?,?,?,?)", params![ts, rx, tx, ms])
            }
            Event::Alert(a) => self.db.execute(
                "INSERT INTO alerts(ts, level, source, message) VALUES(?,?,?,?)",
                params![ts, format!("{:?}", a.level).to_lowercase(), a.source, a.message],
            ),
            _ => return Ok(()),
        }
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    /// Persist many events in one transaction (one disk sync per tick instead of one per event).
    pub fn record_all(&self, evs: &[Event]) -> Result<(), String> {
        self.db.execute_batch("BEGIN").map_err(|e| e.to_string())?;
        let mut res = Ok(());
        for e in evs {
            res = res.and(self.record(e));
        }
        self.db.execute_batch(if res.is_ok() { "COMMIT" } else { "ROLLBACK" }).map_err(|e| e.to_string())?;
        res
    }

    // ---- known applications -------------------------------------------------

    /// Remember an application permanently. Returns true only the first time it is ever seen.
    pub fn mark_known(&self, app: &str) -> bool {
        self.db
            .execute("INSERT OR IGNORE INTO known_apps VALUES(?,?)", params![app.to_lowercase(), now_secs()])
            .map(|n| n == 1)
            .unwrap_or(false)
    }

    // ---- application executables --------------------------------------------

    /// Remember (process name, executable path) pairs; the path is the identity.
    pub fn set_exes(&self, pairs: &[(String, String)]) -> Result<(), String> {
        if pairs.is_empty() {
            return Ok(());
        }
        self.db.execute_batch("BEGIN").map_err(|e| e.to_string())?;
        for (app, exe) in pairs {
            let _ = self.db.execute("INSERT OR REPLACE INTO app_exes(exe, app) VALUES(?,?)", params![exe, app.to_lowercase()]);
        }
        self.db.execute_batch("COMMIT").map_err(|e| e.to_string())
    }

    /// Most recently seen executable for a process name.
    pub fn exe_of(&self, app: &str) -> Option<String> {
        self.db.query_row("SELECT exe FROM app_exes WHERE app=? ORDER BY rowid DESC LIMIT 1", [app.to_lowercase()], |r| r.get(0)).ok()
    }

    pub fn exe_known(&self, exe: &str) -> bool {
        self.db.query_row("SELECT 1 FROM app_exes WHERE exe=? LIMIT 1", [exe], |r| r.get::<_, i64>(0)).is_ok()
    }

    /// Previously recorded (size, mtime) of an executable, if any.
    pub fn exe_stamp(&self, exe: &str) -> Option<(i64, i64)> {
        self.db.query_row("SELECT size, mtime FROM exe_stamps WHERE exe=?", [exe], |r| Ok((r.get(0)?, r.get(1)?))).ok()
    }

    pub fn set_exe_stamp(&self, exe: &str, size: i64, mtime: i64) {
        let _ = self.db.execute("INSERT OR REPLACE INTO exe_stamps VALUES(?,?,?)", params![exe, size, mtime]);
    }

    // ---- flows --------------------------------------------------------------

    /// Add bytes to a per-minute flow row.
    pub fn add_flow(&self, f: &Flow) -> Result<(), String> {
        self.db
            .execute(
                "INSERT INTO flows VALUES(?,?,?,?,?,?,?,?,?)
                 ON CONFLICT(minute, app, exe, ip, port, udp) DO UPDATE SET rx = rx + excluded.rx, tx = tx + excluded.tx",
                params![f.minute, f.app, f.exe, f.ip, f.port as i64, f.udp as i64, f.rx as i64, f.tx as i64, f.lan as i64],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Add many flow rows in one transaction.
    pub fn add_flows(&self, rows: &[Flow]) -> Result<(), String> {
        if rows.is_empty() {
            return Ok(());
        }
        self.db.execute_batch("BEGIN").map_err(|e| e.to_string())?;
        let mut res = Ok(());
        for f in rows {
            res = res.and(self.add_flow(f));
        }
        self.db.execute_batch(if res.is_ok() { "COMMIT" } else { "ROLLBACK" }).map_err(|e| e.to_string())?;
        res
    }

    /// One scan of `flows` since `since` -> apps (top `app_limit`), hosts (top `host_limit`, WAN),
    /// ports and LAN totals. Ties are broken by name so results are deterministic.
    pub fn breakdown_since(&self, since: i64, app_limit: usize, host_limit: usize) -> Result<Breakdown, String> {
        self.breakdown_between(since, i64::MAX, app_limit, host_limit)
    }

    /// Same as `breakdown_since` for the minutes in `[since, until]`.
    pub fn breakdown_between(&self, since: i64, until: i64, app_limit: usize, host_limit: usize) -> Result<Breakdown, String> {
        use std::collections::HashMap;
        let mut st = self
            .db
            .prepare("SELECT app, ip, port, udp, lan, SUM(rx), SUM(tx), exe FROM flows WHERE minute >= ?1 AND minute <= ?2 GROUP BY app, exe, ip, port, udp, lan")
            .map_err(|e| e.to_string())?;
        let mut rows = st.query(params![since, until]).map_err(|e| e.to_string())?;
        let mut apps: HashMap<(String, String), (u64, u64)> = HashMap::new();
        let mut hosts: HashMap<String, (u64, u64, HashMap<String, u64>)> = HashMap::new();
        let mut ports: HashMap<(u16, bool), (u64, u64)> = HashMap::new();
        let mut lan = (0u64, 0u64);
        let mut pair_map: HashMap<(String, String), u64> = HashMap::new();
        while let Some(r) = rows.next().map_err(|e| e.to_string())? {
            let (app, ip): (String, String) = (r.get(0).map_err(|e| e.to_string())?, r.get(1).map_err(|e| e.to_string())?);
            let port = r.get::<_, i64>(2).map_err(|e| e.to_string())? as u16;
            let udp = r.get::<_, i64>(3).map_err(|e| e.to_string())? != 0;
            let is_lan = r.get::<_, i64>(4).map_err(|e| e.to_string())? != 0;
            let rx = r.get::<_, i64>(5).map_err(|e| e.to_string())? as u64;
            let tx = r.get::<_, i64>(6).map_err(|e| e.to_string())? as u64;
            if is_lan {
                lan.0 += rx;
                lan.1 += tx;
                continue;
            }
            let exe: String = r.get(7).map_err(|e| e.to_string())?;
            let a = apps.entry((app.clone(), exe)).or_default();
            a.0 += rx;
            a.1 += tx;
            *pair_map.entry((ip.clone(), app.clone())).or_default() += rx + tx;
            let h = hosts.entry(ip).or_default();
            h.0 += rx;
            h.1 += tx;
            *h.2.entry(app).or_default() += rx + tx;
            let p = ports.entry((port, udp)).or_default();
            p.0 += rx;
            p.1 += tx;
        }
        let mut apps: Vec<_> = apps.into_iter().map(|((a, x), (r, t))| (a, x, r, t)).collect();
        apps.sort_by(|a, b| (b.2 + b.3).cmp(&(a.2 + a.3)).then_with(|| a.0.cmp(&b.0)).then_with(|| a.1.cmp(&b.1)));
        apps.truncate(app_limit);
        let mut hosts: Vec<HostUsage> = hosts
            .into_iter()
            .map(|(ip, (rx, tx, by_app))| {
                let top_app = by_app.into_iter().max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0))).map(|(a, _)| a).unwrap_or_default();
                HostUsage { ip, rx, tx, top_app }
            })
            .collect();
        hosts.sort_by(|a, b| (b.rx + b.tx).cmp(&(a.rx + a.tx)).then_with(|| a.ip.cmp(&b.ip)));
        hosts.truncate(host_limit);
        let mut ports: Vec<_> = ports.into_iter().map(|((p, u), (r, t))| (p, u, r, t)).collect();
        ports.sort_by(|a, b| (b.2 + b.3).cmp(&(a.2 + a.3)).then_with(|| (a.0, a.1).cmp(&(b.0, b.1))));
        ports.truncate(200);
        let pairs = pair_map.into_iter().map(|((i, a), b)| (i, a, b)).collect();
        Ok(Breakdown { apps, hosts, ports, lan, pairs })
    }

    /// Top applications by total bytes since `since`: (app, rx, tx).
    pub fn app_usage_since(&self, since: i64, limit: usize) -> Result<Vec<(String, u64, u64)>, String> {
        let mut st = self
            .db
            .prepare("SELECT app, SUM(rx), SUM(tx) FROM flows WHERE minute>=? AND lan=0 GROUP BY app ORDER BY SUM(rx)+SUM(tx) DESC LIMIT ?")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map(params![since, limit as i64], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64)))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// Remote hosts by total bytes (WAN only) with the application that used them most.
    pub fn host_usage_since(&self, since: i64, limit: usize) -> Result<Vec<HostUsage>, String> {
        let mut st = self
            .db
            .prepare(
                "WITH x AS (SELECT ip, app, SUM(rx) r, SUM(tx) t FROM flows WHERE minute >= ?1 AND lan = 0 GROUP BY ip, app),
                      y AS (SELECT ip, app,
                                   ROW_NUMBER() OVER (PARTITION BY ip ORDER BY r + t DESC, app) rn,
                                   SUM(r) OVER (PARTITION BY ip) sr, SUM(t) OVER (PARTITION BY ip) st
                            FROM x)
                 SELECT ip, sr, st, app FROM y WHERE rn = 1 ORDER BY sr + st DESC, ip LIMIT ?2",
            )
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map(params![since, limit as i64], |r| {
                Ok(HostUsage { ip: r.get(0)?, rx: r.get::<_, i64>(1)? as u64, tx: r.get::<_, i64>(2)? as u64, top_app: r.get::<_, Option<String>>(3)?.unwrap_or_default() })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// Usage by (port, udp): (port, udp, rx, tx), WAN only.
    pub fn port_usage_since(&self, since: i64) -> Result<Vec<(u16, bool, u64, u64)>, String> {
        let mut st = self
            .db
            .prepare("SELECT port, udp, SUM(rx), SUM(tx) FROM flows WHERE minute>=? AND lan=0 GROUP BY port, udp ORDER BY SUM(rx)+SUM(tx) DESC LIMIT 200")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([since], |r| Ok((r.get::<_, i64>(0)? as u16, r.get::<_, i64>(1)? != 0, r.get::<_, i64>(2)? as u64, r.get::<_, i64>(3)? as u64)))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// ((lan_rx, lan_tx), (wan_rx, wan_tx)) since `since`.
    pub fn lan_wan_since(&self, since: i64) -> Result<(Bytes, Bytes), String> {
        let q = |lan: i64| -> Result<(u64, u64), String> {
            self.db
                .query_row("SELECT COALESCE(SUM(rx),0), COALESCE(SUM(tx),0) FROM flows WHERE minute>=? AND lan=?", params![since, lan], |r| {
                    Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))
                })
                .map_err(|e| e.to_string())
        };
        Ok((q(1)?, q(0)?))
    }

    // ---- traffic ------------------------------------------------------------

    /// (bucket_ts, rx_bytes_per_sec, tx_bytes_per_sec) averaged per bucket, oldest first.
    pub fn traffic_buckets(&self, since: i64, bucket_secs: i64) -> Result<Vec<(i64, u64, u64)>, String> {
        let b = bucket_secs.max(1);
        // Buckets of a minute or more come from the per-minute rollup (small, fast, kept longer).
        let sql = if b >= 60 {
            "SELECT (minute/?1)*?1, SUM(rx)*1000.0/SUM(ms), SUM(tx)*1000.0/SUM(ms)
             FROM traffic_min WHERE minute>=?2 AND ms>0 GROUP BY (minute/?1) ORDER BY 1"
        } else {
            "SELECT (ts/?1)*?1, SUM(rx)*1000.0/SUM(ms), SUM(tx)*1000.0/SUM(ms)
             FROM traffic WHERE ts>=?2 GROUP BY (ts/?1) ORDER BY 1"
        };
        let mut st = self
            .db
            .prepare(sql)
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map(params![b, since], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, f64>(1)? as u64, r.get::<_, f64>(2)? as u64)))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// Total (rx, tx) bytes since `since`.
    pub fn usage_since(&self, since: i64) -> Result<(u64, u64), String> {
        // Exact per-second data while it exists (last 24 h); the rollup for longer spans.
        let sql = if now_secs() - since >= 3600 {
            "SELECT COALESCE(SUM(rx),0), COALESCE(SUM(tx),0) FROM traffic_min WHERE minute>=?"
        } else {
            "SELECT COALESCE(SUM(rx),0), COALESCE(SUM(tx),0) FROM traffic WHERE ts>=?"
        };
        self.db
            .query_row(sql, [since], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))
            })
            .map_err(|e| e.to_string())
    }

    /// Total (rx, tx) bytes in `[from, to]`: exact per-second data while it exists (24 h), else per-minute.
    pub fn usage_between(&self, from: i64, to: i64) -> Result<(u64, u64), String> {
        let sql = if now_secs() - from < 86_000 {
            "SELECT COALESCE(SUM(rx),0), COALESCE(SUM(tx),0) FROM traffic WHERE ts>=?1 AND ts<=?2"
        } else {
            "SELECT COALESCE(SUM(rx),0), COALESCE(SUM(tx),0) FROM traffic_min WHERE minute>=?1/60*60 AND minute<=?2"
        };
        self.db
            .query_row(sql, params![from, to], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)))
            .map_err(|e| e.to_string())
    }

    // ---- alerts -------------------------------------------------------------

    /// Newest alerts first. `needle` (case-insensitive substring of source or message) is applied
    /// in SQL before `limit`, so old matches are still found.
    pub fn recent_alerts(&self, limit: usize, important_only: bool, since: i64, needle: &str) -> Result<Vec<AlertRow>, String> {
        let sql = if important_only {
            "SELECT rowid, ts, level, source, message, read FROM alerts WHERE ts>=?1 AND level != 'info' AND (?2 = '' OR instr(lower(message), ?2) > 0 OR instr(lower(source), ?2) > 0) ORDER BY ts DESC, rowid DESC LIMIT ?3"
        } else {
            "SELECT rowid, ts, level, source, message, read FROM alerts WHERE ts>=?1 AND (?2 = '' OR instr(lower(message), ?2) > 0 OR instr(lower(source), ?2) > 0) ORDER BY ts DESC, rowid DESC LIMIT ?3"
        };
        let needle = needle.to_lowercase();
        let mut st = self.db.prepare(sql).map_err(|e| e.to_string())?;
        let rows = st
            .query_map(params![since, needle, limit as i64], |r| {
                let lvl: String = r.get(2)?;
                let level = match lvl.as_str() {
                    "critical" => AlertLevel::Critical,
                    "warning" => AlertLevel::Warning,
                    _ => AlertLevel::Info,
                };
                Ok(AlertRow {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    alert: Alert { level, source: r.get(3)?, message: r.get(4)? },
                    read: r.get::<_, i64>(5)? != 0,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// Alerts with `from <= ts <= to`, newest first.
    pub fn alerts_between(&self, from: i64, to: i64, limit: usize) -> Result<Vec<AlertRow>, String> {
        let mut st = self
            .db
            .prepare("SELECT rowid, ts, level, source, message, read FROM alerts WHERE ts>=?1 AND ts<=?2 ORDER BY ts DESC, rowid DESC LIMIT ?3")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map(params![from, to, limit as i64], |r| {
                let lvl: String = r.get(2)?;
                let level = match lvl.as_str() {
                    "critical" => AlertLevel::Critical,
                    "warning" => AlertLevel::Warning,
                    _ => AlertLevel::Info,
                };
                Ok(AlertRow { id: r.get(0)?, ts: r.get(1)?, alert: Alert { level, source: r.get(3)?, message: r.get(4)? }, read: r.get::<_, i64>(5)? != 0 })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    pub fn unread_alerts(&self) -> usize {
        self.db.query_row("SELECT COUNT(*) FROM alerts WHERE read=0", [], |r| r.get::<_, i64>(0)).unwrap_or(0) as usize
    }

    pub fn mark_alerts_read(&self) -> Result<(), String> {
        self.db.execute("UPDATE alerts SET read=1 WHERE read=0", []).map(|_| ()).map_err(|e| e.to_string())
    }

    // ---- devices ------------------------------------------------------------

    /// Insert or refresh a device. Returns true if the MAC is new.
    pub fn upsert_device(&self, mac: &str, ip: &str) -> bool {
        let now = now_secs();
        let new = self
            .db
            .execute("INSERT OR IGNORE INTO devices VALUES(?,?,?,?)", params![mac, ip, now, now])
            .map(|n| n == 1)
            .unwrap_or(false);
        if !new {
            let _ = self.db.execute("UPDATE devices SET ip=?, last_seen=? WHERE mac=?", params![ip, now, mac]);
        }
        new
    }

    pub fn devices(&self) -> Result<Vec<DeviceRow>, String> {
        let mut st = self.db.prepare("SELECT mac, ip, first_seen, last_seen FROM devices ORDER BY last_seen DESC, ip").map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| Ok(DeviceRow { mac: r.get(0)?, ip: r.get(1)?, first_seen: r.get(2)?, last_seen: r.get(3)? }))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// Custom device names (mac -> name). An empty name removes the entry.
    pub fn set_device_name(&self, mac: &str, name: &str) -> Result<(), String> {
        let name = name.trim();
        if name.is_empty() {
            self.db.execute("DELETE FROM device_names WHERE mac=?", [mac]).map(|_| ()).map_err(|e| e.to_string())
        } else {
            self.db
                .execute("INSERT OR REPLACE INTO device_names VALUES(?,?)", params![mac, name.chars().take(60).collect::<String>()])
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
    }

    pub fn device_names(&self) -> std::collections::HashMap<String, String> {
        let Ok(mut st) = self.db.prepare("SELECT mac, name FROM device_names") else { return Default::default() };
        st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    /// Size and extent of stored history, for the transparency panel.
    pub fn stats(&self) -> StorageStats {
        let one = |sql: &str| self.db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap_or(0);
        StorageStats {
            db_bytes: (one("PRAGMA page_count") * one("PRAGMA page_size")).max(0) as u64,
            traffic_rows: one("SELECT COUNT(*) FROM traffic").max(0) as u64,
            minute_rows: one("SELECT COUNT(*) FROM traffic_min").max(0) as u64,
            flow_rows: one("SELECT COUNT(*) FROM flows").max(0) as u64,
            alert_rows: one("SELECT COUNT(*) FROM alerts").max(0) as u64,
            oldest_ts: one("SELECT COALESCE(MIN(minute),0) FROM traffic_min"),
        }
    }

    // ---- retention ----------------------------------------------------------

    /// Delete history older than `days`: per-second samples after 24 h, minute rollups, flows and alerts after `days`.
    pub fn prune(&self, days: i64) -> Result<(), String> {
        let cut = now_secs() - days * 86400;
        // Per-second samples are only needed for the last 24 hours.
        let raw_cut = cut.max(now_secs() - 86400);
        self.db
            .execute_batch(&format!(
                "DELETE FROM traffic WHERE ts<{raw_cut}; DELETE FROM traffic_min WHERE minute<{cut};
                 DELETE FROM flows WHERE minute<{cut}; DELETE FROM alerts WHERE ts<{cut};"
            ))
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(minute: i64, app: &'static str, ip: &'static str, port: u16, rx: u64, tx: u64, lan: bool) -> Flow<'static> {
        Flow { minute, app, exe: "", ip, port, udp: false, rx, tx, lan }
    }

    #[test]
    fn traffic_and_alerts() {
        let s = Storage::open_memory().unwrap();
        s.record(&Event::TrafficSample { rx_bytes: 2000, tx_bytes: 1000, interval_ms: 1000 }).unwrap();
        s.record(&Event::Alert(Alert { level: AlertLevel::Warning, source: "t".into(), message: "m".into() })).unwrap();
        s.record(&Event::Alert(Alert { level: AlertLevel::Info, source: "t".into(), message: "i".into() })).unwrap();
        assert_eq!(s.traffic_buckets(0, 60).unwrap()[0].1, 2000);
        assert_eq!(s.usage_since(0).unwrap(), (2000, 1000));
        assert_eq!(s.recent_alerts(5, false, 0, "").unwrap().len(), 2);
        assert_eq!(s.recent_alerts(5, true, 0, "").unwrap().len(), 1);
        assert_eq!(s.unread_alerts(), 2);
        s.mark_alerts_read().unwrap();
        assert_eq!(s.unread_alerts(), 0);
    }

    #[test]
    fn breakdown_matches_individual_queries() {
        let s = Storage::open_memory().unwrap();
        s.add_flow(&flow(60, "a.exe", "1.1.1.1", 443, 100, 10, false)).unwrap();
        s.add_flow(&flow(60, "b.exe", "1.1.1.1", 443, 300, 10, false)).unwrap();
        s.add_flow(&flow(120, "a.exe", "2.2.2.2", 80, 50, 50, false)).unwrap();
        s.add_flow(&flow(60, "c.exe", "192.168.1.5", 445, 999, 999, true)).unwrap();
        let b = s.breakdown_since(0, 15, 3000).unwrap();
        assert_eq!(b.apps.iter().map(|a| (a.0.clone(), a.2, a.3)).collect::<Vec<_>>(), s.app_usage_since(0, 15).unwrap());
        assert_eq!(b.hosts, s.host_usage_since(0, 3000).unwrap());
        assert_eq!(b.ports, s.port_usage_since(0).unwrap());
        assert_eq!(b.lan, (999, 999));
        assert_eq!(b.hosts[0].top_app, "b.exe");
    }

    #[test]
    fn same_name_different_paths_stay_apart() {
        let s = Storage::open_memory().unwrap();
        let mk = |exe: &'static str, rx| Flow { minute: 60, app: "app.exe", exe, ip: "1.1.1.1", port: 443, udp: false, rx, tx: 0, lan: false };
        s.add_flow(&mk("C:\\a\\app.exe", 100)).unwrap();
        s.add_flow(&mk("C:\\b\\app.exe", 300)).unwrap();
        s.add_flow(&mk("C:\\a\\app.exe", 50)).unwrap();
        let b = s.breakdown_since(0, 15, 100).unwrap();
        assert_eq!(b.apps.len(), 2);
        assert_eq!((b.apps[0].1.as_str(), b.apps[0].2), ("C:\\b\\app.exe", 300));
        assert_eq!((b.apps[1].1.as_str(), b.apps[1].2), ("C:\\a\\app.exe", 150));
        // A time window excludes other minutes.
        assert!(s.breakdown_between(120, 180, 15, 100).unwrap().apps.is_empty());
    }

    #[test]
    fn old_schema_is_migrated_with_exe_paths() {
        let db = Db::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE app_exes(app TEXT PRIMARY KEY, exe TEXT NOT NULL);
             INSERT INTO app_exes VALUES('chrome.exe','C:\\c\\chrome.exe');
             CREATE TABLE flows(minute INTEGER NOT NULL, app TEXT NOT NULL, ip TEXT NOT NULL, port INTEGER NOT NULL, udp INTEGER NOT NULL,
                 rx INTEGER NOT NULL, tx INTEGER NOT NULL, lan INTEGER NOT NULL, PRIMARY KEY(minute, app, ip, port, udp));
             INSERT INTO flows VALUES(60,'chrome.exe','1.1.1.1',443,0,10,5,0);
             INSERT INTO flows VALUES(60,'other.exe','1.1.1.1',443,0,7,1,0);",
        )
        .unwrap();
        let s = Storage::init(db).unwrap();
        let b = s.breakdown_since(0, 15, 100).unwrap();
        assert_eq!(b.apps[0], ("chrome.exe".to_string(), "C:\\c\\chrome.exe".to_string(), 10, 5));
        assert_eq!(b.apps[1].1, ""); // unknown executable stays unknown
        assert_eq!(s.exe_of("chrome.exe").as_deref(), Some("C:\\c\\chrome.exe"));
        assert!(s.exe_known("c:\\C\\CHROME.exe"));
    }

    #[test]
    fn minute_rollup_matches_raw_and_survives_prune() {
        let s = Storage::open_memory().unwrap();
        for _ in 0..5 {
            s.record(&Event::TrafficSample { rx_bytes: 1000, tx_bytes: 500, interval_ms: 1000 }).unwrap();
        }
        let raw = s.traffic_buckets(0, 1).unwrap().iter().map(|b| b.1).max().unwrap();
        let roll = s.traffic_buckets(0, 60).unwrap();
        assert_eq!(raw, 1000);
        assert_eq!(roll.len(), 1);
        assert_eq!(roll[0].1, 1000); // 5000 B / 5000 ms
        assert_eq!(s.usage_since(0).unwrap(), (5000, 2500));
        // Backdated rows: rollup keeps them after the per-second rows are pruned.
        s.db.execute("INSERT INTO traffic VALUES(?,?,?,?)", params![now_secs() - 3 * 86400, 10, 10, 1000]).unwrap();
        s.db.execute("INSERT INTO traffic_min VALUES(?,?,?,?)", params![(now_secs() - 3 * 86400) / 60 * 60, 10, 10, 1000]).unwrap();
        s.prune(30).unwrap();
        let n: i64 = s.db.query_row("SELECT COUNT(*) FROM traffic", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 5);
        assert_eq!(s.usage_since(now_secs() - 5 * 86400).unwrap().0, 5010);
    }

    #[test]
    fn alert_search_reaches_past_limit() {
        let s = Storage::open_memory().unwrap();
        s.record(&Event::Alert(Alert { level: AlertLevel::Warning, source: "t".into(), message: "Needle-OLD".into() })).unwrap();
        for i in 0..20 {
            s.record(&Event::Alert(Alert { level: AlertLevel::Warning, source: "t".into(), message: format!("filler {i}") })).unwrap();
        }
        assert!(!s.recent_alerts(5, true, 0, "").unwrap().iter().any(|a| a.alert.message == "Needle-OLD"));
        let hit = s.recent_alerts(5, true, 0, "needle-old").unwrap();
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].alert.message, "Needle-OLD");
    }

    #[test]
    fn flows_aggregate() {
        let s = Storage::open_memory().unwrap();
        s.add_flow(&flow(60, "a.exe", "1.1.1.1", 443, 10, 5, false)).unwrap();
        s.add_flow(&flow(60, "a.exe", "1.1.1.1", 443, 10, 5, false)).unwrap();
        s.add_flow(&flow(60, "b.exe", "1.1.1.1", 443, 1, 1, false)).unwrap();
        s.add_flow(&flow(60, "a.exe", "192.168.1.2", 445, 100, 0, true)).unwrap();
        assert_eq!(s.app_usage_since(0, 5).unwrap()[0], ("a.exe".to_string(), 20, 10));
        let h = s.host_usage_since(0, 5).unwrap();
        assert_eq!((h.len(), h[0].top_app.as_str(), h[0].rx), (1, "a.exe", 21));
        assert_eq!(s.port_usage_since(0).unwrap()[0].0, 443);
        assert_eq!(s.lan_wan_since(0).unwrap(), ((100, 0), (21, 11)));
    }

    #[test]
    fn known_apps_and_devices() {
        let s = Storage::open_memory().unwrap();
        assert!(s.mark_known("C:\\A.exe"));
        assert!(!s.mark_known("c:\\a.exe"));
        s.set_exes(&[("A.exe".into(), "C:\\x\\A.exe".into())]).unwrap();
        assert_eq!(s.exe_of("a.EXE").as_deref(), Some("C:\\x\\A.exe"));
        assert!(s.exe_known("C:\\x\\A.exe") && !s.exe_known("C:\\nope.exe"));
        assert!(s.upsert_device("aa:bb", "1.2.3.4"));
        assert!(!s.upsert_device("aa:bb", "1.2.3.5"));
        assert_eq!(s.devices().unwrap()[0].ip, "1.2.3.5");
        s.prune(1).unwrap();
    }
}
