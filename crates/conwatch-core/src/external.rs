//! User modules: external processes speaking JSON lines over stdio.
//!
//! `module.toml`:
//! ```toml
//! name = "my-module"
//! version = "0.1.0"
//! description = "..."
//! command = "python"
//! args = ["main.py"]
//! permissions = ["events:read", "alerts:emit"]
//! ```
//! ConWatch writes each [`Event`] as one JSON line to the module's stdin
//! (requires `events:read`). The module may print action lines to stdout, e.g.
//! `{"action":"alert","level":"warning","message":"text"}` (requires `alerts:emit`).

use crate::event::{AlertLevel, Event};
use crate::module::{Context, Module};
use serde::Deserialize;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::Receiver;
use std::thread;

#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub description: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Action {
    Alert {
        #[serde(default = "default_level")]
        level: AlertLevel,
        message: String,
    },
    Log {
        message: String,
    },
}

fn default_level() -> AlertLevel {
    AlertLevel::Info
}

/// Events or module replies discarded because a module could not keep up (all modules together).
static DROPPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn dropped_events() -> u64 {
    DROPPED.load(std::sync::atomic::Ordering::Relaxed)
}

pub struct ExternalModule {
    manifest: Manifest,
    child: Child,
    /// Bounded queue to a writer thread: a slow module can never stall the sampler.
    out: Option<std::sync::mpsc::SyncSender<String>>,
    /// Events dropped because the module did not keep up.
    dropped: u64,
    actions: Receiver<Action>,
}

impl ExternalModule {
    fn can(&self, perm: &str) -> bool {
        self.manifest.permissions.iter().any(|p| p == perm)
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub fn spawn(dir: &Path, manifest: Manifest) -> Result<Self, String> {
        let mut cmd = Command::new(&manifest.command);
        cmd.args(&manifest.args).current_dir(dir).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        let mut child = crate::no_window(&mut cmd)
            .spawn()
            .map_err(|e| format!("{}: cannot start '{}': {e}", manifest.name, manifest.command))?;
        let mut stdin: Option<ChildStdin> = child.stdin.take();
        let (otx, orx) = std::sync::mpsc::sync_channel::<String>(1024);
        thread::spawn(move || {
            if let Some(stdin) = stdin.as_mut() {
                for line in orx {
                    if writeln!(stdin, "{line}").and_then(|_| stdin.flush()).is_err() {
                        break;
                    }
                }
            }
        });
        let stdout = child.stdout.take().ok_or("no stdout")?;
        let (tx, rx) = std::sync::mpsc::sync_channel::<Action>(1024);
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(a) = serde_json::from_str::<Action>(&line) {
                    match tx.try_send(a) {
                        Ok(()) => {}
                        Err(std::sync::mpsc::TrySendError::Full(_)) => {
                            DROPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        Err(std::sync::mpsc::TrySendError::Disconnected(_)) => break,
                    }
                }
            }
        });
        Ok(Self { manifest, child, out: Some(otx), dropped: 0, actions: rx })
    }
}

impl Drop for ExternalModule {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Module for ExternalModule {
    fn name(&self) -> &str {
        &self.manifest.name
    }

    fn on_event(&mut self, event: &Event, ctx: &mut Context) {
        // Never feed a module its own alerts back (avoid loops).
        if let Event::Alert(a) = event {
            if a.source == self.manifest.name {
                return;
            }
        }
        if self.can("events:read") {
            if let (Some(out), Ok(line)) = (self.out.as_ref(), serde_json::to_string(event)) {
                match out.try_send(line) {
                    Ok(()) => {}
                    Err(std::sync::mpsc::TrySendError::Full(_)) => {
                        self.dropped += 1;
                        DROPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if self.dropped.is_power_of_two() {
                            eprintln!("[{}] module is not keeping up; {} events dropped", self.manifest.name, self.dropped);
                        }
                    }
                    Err(std::sync::mpsc::TrySendError::Disconnected(_)) => self.out = None, // module exited
                }
            }
        }
        while let Ok(action) = self.actions.try_recv() {
            match action {
                Action::Alert { level, message } if self.can("alerts:emit") => {
                    let name = self.manifest.name.clone();
                    ctx.alert(level, &name, message)
                }
                Action::Log { message } => eprintln!("[{}] {message}", self.manifest.name),
                _ => {}
            }
        }
    }
}

/// Load every `<dir>/*/module.toml`. Returns modules and human-readable errors.
pub fn load_dir(dir: &Path) -> (Vec<ExternalModule>, Vec<String>) {
    let (mut mods, mut errs) = (Vec::new(), Vec::new());
    let Ok(rd) = std::fs::read_dir(dir) else { return (mods, errs) };
    let mut dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.join("module.toml").is_file()).collect();
    dirs.sort();
    for d in dirs {
        let res = std::fs::read_to_string(d.join("module.toml"))
            .map_err(|e| e.to_string())
            .and_then(|t| toml::from_str::<Manifest>(&t).map_err(|e| e.to_string()))
            .and_then(|m| ExternalModule::spawn(&d, m));
        match res {
            Ok(m) => mods.push(m),
            Err(e) => errs.push(format!("{}: {e}", d.display())),
        }
    }
    (mods, errs)
}

#[cfg(test)]
mod tests {
    #[test]
    fn fingerprint_changes_with_the_script() {
        let d = std::env::temp_dir().join(format!("cw-fp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("module.toml"), "name = \"m\"\ncommand = \"python\"\nargs = [\"m.py\"]\n").unwrap();
        std::fs::write(d.join("m.py"), "print(1)").unwrap();
        let a = super::scan_dir(d.parent().unwrap()).0.into_iter().find(|c| c.dir == d).unwrap();
        std::fs::write(d.join("m.py"), "print(2)").unwrap();
        let b = super::scan_dir(d.parent().unwrap()).0.into_iter().find(|c| c.dir == d).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        assert_ne!(a.trust_id(), b.trust_id());
        assert!(a.trust_id().starts_with("m:"));
    }

    use super::*;

    #[test]
    fn manifest_parses() {
        let m: Manifest = toml::from_str("name='x'\ncommand='python'\npermissions=['events:read']").unwrap();
        assert_eq!(m.name, "x");
        assert!(m.args.is_empty());
    }

    #[test]
    fn action_parses() {
        let a: Action = serde_json::from_str(r#"{"action":"alert","level":"critical","message":"m"}"#).unwrap();
        assert!(matches!(a, Action::Alert { level: AlertLevel::Critical, .. }));
    }
}

/// A module found on disk (not started yet).
#[derive(Debug, Clone)]
pub struct Candidate {
    pub dir: PathBuf,
    pub manifest: Manifest,
    /// SHA-256 over the manifest and every file named in its arguments (inside the module folder).
    pub fingerprint: String,
}

impl Candidate {
    /// "name:fingerprint" - what the user approves. Any change to the code changes the id.
    pub fn trust_id(&self) -> String {
        format!("{}:{}", self.manifest.name, self.fingerprint)
    }
}

fn fingerprint_of(dir: &Path, manifest_text: &str, manifest: &Manifest) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(manifest_text.as_bytes());
    for a in &manifest.args {
        let p = dir.join(a);
        // Only files inside the module folder count; anything else is hashed by name.
        match p.canonicalize().ok().zip(dir.canonicalize().ok()) {
            Some((f, d)) if f.starts_with(&d) && f.is_file() => {
                h.update(std::fs::read(&f).unwrap_or_default());
            }
            _ => h.update(a.as_bytes()),
        }
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// List modules without starting them. Returns candidates and human-readable errors.
pub fn scan_dir(dir: &Path) -> (Vec<Candidate>, Vec<String>) {
    let (mut out, mut errs) = (Vec::new(), Vec::new());
    let Ok(rd) = std::fs::read_dir(dir) else { return (out, errs) };
    let mut dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.join("module.toml").is_file()).collect();
    dirs.sort();
    for d in dirs {
        let text = match std::fs::read_to_string(d.join("module.toml")) {
            Ok(t) => t,
            Err(e) => {
                errs.push(format!("{}: {e}", d.display()));
                continue;
            }
        };
        match toml::from_str::<Manifest>(&text) {
            Ok(m) => {
                let fingerprint = fingerprint_of(&d, &text, &m);
                out.push(Candidate { dir: d, manifest: m, fingerprint });
            }
            Err(e) => errs.push(format!("{}: {e}", d.display())),
        }
    }
    (out, errs)
}

/// Start an approved candidate.
pub fn start(c: &Candidate) -> Result<ExternalModule, String> {
    ExternalModule::spawn(&c.dir, c.manifest.clone())
}
