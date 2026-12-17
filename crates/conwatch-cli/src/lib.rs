//! ConWatch application library: dashboard server and engine assembly.
pub mod flags;
pub mod serve;

use conwatch_core::builtin::{NewAppAlert, NewDeviceAlert, SpikeAlert};
use conwatch_core::{external, Engine};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Arc;

/// Engine with default settings (CLI use). Only modules the user approved are started.
pub fn default_engine() -> (Engine, Vec<String>, Vec<String>) {
    let trusted = conwatch_core::settings::Settings::load(&data_dir().join("settings.json")).trusted_modules;
    let (e, names, errors, _) = build_engine(Arc::new(AtomicU64::new(50 * 1024 * 1024)), Arc::new(AtomicBool::new(true)), &trusted);
    (e, names, errors)
}

pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("."));
    let d = base.join("ConWatch");
    let _ = std::fs::create_dir_all(&d);
    d
}

/// A user module found on disk and whether it is approved/running.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ModuleInfo {
    pub name: String,
    pub description: String,
    pub command: String,
    pub permissions: Vec<String>,
    pub dir: String,
    pub fingerprint: String,
    pub trusted: bool,
    pub running: bool,
}

/// Engine with built-in modules plus the *approved* user modules from `<data>/modules`.
/// Unapproved modules are listed (second list) but never started. The current working directory is
/// deliberately not searched; set `CONWATCH_MODULES_DIR` to add one explicitly.
pub fn build_engine(spike_bps: Arc<AtomicU64>, new_app_alerts: Arc<AtomicBool>, trusted: &[String]) -> (Engine, Vec<String>, Vec<String>, Vec<ModuleInfo>) {
    let mut engine = Engine::new();
    engine.register(Box::new(NewAppAlert { enabled: new_app_alerts }));
    engine.register(Box::new(NewDeviceAlert));
    engine.register(Box::new(SpikeAlert::shared(spike_bps)));
    let mut names = vec!["new-app-alert".to_string(), "new-device-alert".into(), "spike-alert".into()];
    let mut errors = Vec::new();
    let mut infos = Vec::new();
    let mut dirs = vec![data_dir().join("modules")];
    if let Some(extra) = std::env::var_os("CONWATCH_MODULES_DIR") {
        dirs.push(PathBuf::from(extra));
    }
    for dir in dirs {
        let (cands, errs) = external::scan_dir(&dir);
        errors.extend(errs);
        for c in cands {
            let is_trusted = trusted.contains(&c.trust_id());
            let mut running = false;
            if is_trusted {
                match external::start(&c) {
                    Ok(m) => {
                        names.push(c.manifest.name.clone());
                        engine.register(Box::new(m));
                        running = true;
                    }
                    Err(e) => errors.push(format!("{}: {e}", c.dir.display())),
                }
            }
            infos.push(ModuleInfo {
                name: c.manifest.name.clone(),
                description: c.manifest.description.clone(),
                command: format!("{} {}", c.manifest.command, c.manifest.args.join(" ")).trim().to_string(),
                permissions: c.manifest.permissions.clone(),
                dir: c.dir.display().to_string(),
                fingerprint: c.fingerprint.clone(),
                trusted: is_trusted,
                running,
            });
        }
    }
    (engine, names, errors, infos)
}
