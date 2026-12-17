//! User settings persisted as JSON.

use serde::{Deserialize, Serialize};
use std::path::Path;

/// One firewall rule in a profile: which directions of an executable are blocked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(from = "RuleRepr")]
pub struct ProfileRule {
    pub exe: String,
    pub inbound: bool,
    pub outbound: bool,
}

/// Older versions stored a bare path (= both directions).
#[derive(Deserialize)]
#[serde(untagged)]
enum RuleRepr {
    Legacy(String),
    Full { exe: String, inbound: bool, outbound: bool },
}

impl From<RuleRepr> for ProfileRule {
    fn from(r: RuleRepr) -> Self {
        match r {
            RuleRepr::Legacy(exe) => ProfileRule { exe, inbound: true, outbound: true },
            RuleRepr::Full { exe, inbound, outbound } => ProfileRule { exe, inbound, outbound },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// "auto" | "light" | "dark"
    pub theme: String,
    /// How long traffic history is kept.
    pub retention_days: u32,
    /// Spike alert threshold in MB/s.
    pub spike_mb_s: u32,
    /// Alert when a new application uses the network.
    pub alert_new_apps: bool,
    /// Automatically add a firewall block for every newly seen application (needs Administrator).
    pub auto_block_new_apps: bool,
    /// Actively scan the local network every few minutes (ping sweep).
    pub auto_scan: bool,
    /// Resolve host names (reverse DNS). Off = show IP addresses only, no DNS traffic.
    pub reverse_dns: bool,
    /// Power-saving mode: the dashboard animates and refreshes less often.
    pub power_save: bool,
    /// Monthly data budget in GB (0 = off). Alerts at 80% and 100%.
    pub budget_gb: u32,
    /// Day of the month (1..=28) on which the billing cycle starts (UTC).
    pub budget_day: u32,
    /// Windows notifications for warning/critical alerts.
    pub notify: bool,
    /// Alert sources that are dropped (not stored, no notification).
    pub muted_sources: Vec<String>,
    /// Firewall profiles: name -> executables to block (applied on request).
    /// Network interface the budget counts ('' = all interfaces).
    pub budget_iface: String,
    /// Modules the user has approved ("name:fingerprint"); others are listed but never started.
    pub trusted_modules: Vec<String>,
    pub profiles: std::collections::BTreeMap<String, Vec<ProfileRule>>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: "auto".into(),
            retention_days: 90,
            spike_mb_s: 50,
            alert_new_apps: true,
            auto_block_new_apps: false,
            auto_scan: false,
            reverse_dns: true,
            power_save: false,
            budget_gb: 0,
            budget_day: 1,
            notify: true,
            muted_sources: Vec::new(),
            budget_iface: String::new(),
            trusted_modules: Vec::new(),
            profiles: Default::default(),
        }
    }
}

impl Settings {
    /// Clamp/normalize untrusted values.
    pub fn sanitized(mut self) -> Self {
        if !["auto", "light", "dark"].contains(&self.theme.as_str()) {
            self.theme = "auto".into();
        }
        self.retention_days = self.retention_days.clamp(1, 3650);
        self.spike_mb_s = self.spike_mb_s.clamp(1, 10_000);
        self.budget_iface.truncate(120);
        self.trusted_modules.retain(|s| !s.is_empty() && s.len() <= 200);
        self.trusted_modules.sort();
        self.trusted_modules.dedup();
        self.trusted_modules.truncate(200);
        self.muted_sources.retain(|s| !s.is_empty() && s.len() <= 80);
        self.muted_sources.sort();
        self.muted_sources.dedup();
        self.muted_sources.truncate(100);
        self.budget_gb = self.budget_gb.min(1_000_000);
        self.budget_day = self.budget_day.clamp(1, 28);
        self.profiles.retain(|n, _| !n.trim().is_empty() && n.len() <= 40);
        while self.profiles.len() > 20 {
            let k = self.profiles.keys().next_back().cloned().unwrap();
            self.profiles.remove(&k);
        }
        for v in self.profiles.values_mut() {
            v.truncate(500);
        }
        self
    }

    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str::<Settings>(&t).ok())
            .unwrap_or_default()
            .sanitized()
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let t = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        // Write a temp file and rename it over the real one, so a crash cannot leave half a file.
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, t).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profiles_keep_directions_and_read_legacy_paths() {
        let s: Settings = serde_json::from_str(r#"{"profiles":{"Old":["C:\\a.exe"],"New":[{"exe":"C:\\b.exe","inbound":true,"outbound":false}]}}"#).unwrap();
        assert_eq!(s.profiles["Old"], vec![ProfileRule { exe: "C:\\a.exe".into(), inbound: true, outbound: true }]);
        assert_eq!(s.profiles["New"][0], ProfileRule { exe: "C:\\b.exe".into(), inbound: true, outbound: false });
        let back: Settings = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn sanitizes() {
        let s = Settings { theme: "neon".into(), retention_days: 0, spike_mb_s: 999_999, budget_day: 99, ..Settings::default() }.sanitized();
        assert_eq!(s.budget_day, 28);
        assert_eq!((s.theme.as_str(), s.retention_days, s.spike_mb_s), ("auto", 1, 10_000));
        let p: Settings = serde_json::from_str(r#"{"theme":"dark"}"#).unwrap();
        assert_eq!(p.retention_days, 90);
    }
}
