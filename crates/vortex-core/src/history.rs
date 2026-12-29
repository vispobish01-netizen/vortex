use crate::error::{Result, ResultExt, VortexError};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use tracing::warn;

pub fn default_history_path() -> PathBuf {
    crate::crypto::user_data_dir().join("history.json")
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TrafficRecord {
    pub timestamp: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct TrafficHistory {
    pub hourly: Vec<TrafficRecord>,
    pub daily: Vec<TrafficRecord>,
    pub total_rx: u64,
    pub total_tx: u64,
    #[serde(default)]
    pub per_node: std::collections::HashMap<String, (u64, u64)>,
}

/// Escapes a CSV cell according to RFC 4180 and neutralizes spreadsheet formula injection (`=`, `+`, `-`, `@`).
fn csv_escape_cell(raw: &str) -> String {
    let cleaned = raw.replace(['\r', '\n'], " ");
    let neutralized = if cleaned.starts_with(['=', '+', '-', '@', '\t']) {
        format!("'{cleaned}")
    } else {
        cleaned
    };
    if neutralized.contains([',', '"']) {
        format!("\"{}\"", neutralized.replace('"', "\"\""))
    } else {
        neutralized
    }
}

impl TrafficHistory {
    pub fn load_from(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let data = fs::read_to_string(path).map_err(|e| {
            VortexError::Config(format!(
                "{}: {e}",
                format!("Failed to read history from {path:?}")
            ))
        })?;
        let history: Self = serde_json::from_str(&data).map_err(|e| {
            VortexError::Config(format!(
                "{}: {e}",
                format!("Failed to deserialize traffic history from {path:?}")
            ))
        })?;
        Ok(history)
    }

    pub fn load() -> Self {
        let p = default_history_path();
        match Self::load_from(&p) {
            Ok(h) => h,
            Err(e) => {
                if p.is_file() {
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    let backup = p.with_extension(format!("json.corrupt.{ts}"));
                    warn!("Corrupt traffic history at {p:?} ({e}); backing up to {backup:?}");
                    let _ = fs::rename(&p, &backup);
                }
                Self::default()
            }
        }
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(self)
            .err_ctx(VortexError::Config, "Failed to serialize traffic history")?;
        crate::crypto::atomic_write_mode(path, json.as_bytes(), 0o600)?;
        crate::crypto::fix_file_ownership(path);
        Ok(())
    }

    pub fn save(&self) -> Result<()> {
        let p = default_history_path();
        self.save_to(&p)
    }

    pub fn record_sample(
        &mut self,
        rx: u64,
        tx: u64,
        node_id: Option<&str>,
        node_name: Option<&str>,
        protocol: Option<&str>,
    ) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        self.total_rx = self.total_rx.saturating_add(rx);
        self.total_tx = self.total_tx.saturating_add(tx);
        if let Some(key) = node_name.or(node_id).filter(|s| !s.is_empty()) {
            let entry = self.per_node.entry(key.to_string()).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(rx);
            entry.1 = entry.1.saturating_add(tx);
        }

        let hour_ts = (now / 3600) * 3600;
        let day_ts = (now / 86400) * 86400;

        if let Some(last) = self.hourly.last_mut().filter(|h| h.timestamp == hour_ts) {
            last.rx_bytes = last.rx_bytes.saturating_add(rx);
            last.tx_bytes = last.tx_bytes.saturating_add(tx);
        } else {
            self.hourly.push(TrafficRecord {
                timestamp: hour_ts,
                rx_bytes: rx,
                tx_bytes: tx,
                node_id: node_id.map(String::from),
                node_name: node_name.map(String::from),
                protocol: protocol.map(String::from),
            });
            if self.hourly.len() > 720 {
                self.hourly.remove(0);
            }
        }

        if let Some(last) = self.daily.last_mut().filter(|d| d.timestamp == day_ts) {
            last.rx_bytes = last.rx_bytes.saturating_add(rx);
            last.tx_bytes = last.tx_bytes.saturating_add(tx);
        } else {
            self.daily.push(TrafficRecord {
                timestamp: day_ts,
                rx_bytes: rx,
                tx_bytes: tx,
                node_id: node_id.map(String::from),
                node_name: node_name.map(String::from),
                protocol: protocol.map(String::from),
            });
            if self.daily.len() > 365 {
                self.daily.remove(0);
            }
        }
    }

    pub fn export_json(&self, since_secs: Option<u64>) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let cutoff = since_secs.map_or(0, |s| now.saturating_sub(s));

        let filtered_hourly: Vec<&TrafficRecord> = self
            .hourly
            .iter()
            .filter(|r| r.timestamp >= cutoff)
            .collect();
        let filtered_daily: Vec<&TrafficRecord> = self
            .daily
            .iter()
            .filter(|r| r.timestamp >= cutoff)
            .collect();

        serde_json::to_string_pretty(&serde_json::json!({
            "total_rx": self.total_rx,
            "total_tx": self.total_tx,
            "hourly": filtered_hourly,
            "daily": filtered_daily,
        }))
        .unwrap_or_default()
    }

    pub fn export_csv(&self, since_secs: Option<u64>) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let cutoff = since_secs.map_or(0, |s| now.saturating_sub(s));

        let mut out = String::from("type,timestamp,rx_bytes,tx_bytes,node_id,node_name,protocol\n");
        for r in self.daily.iter().filter(|r| r.timestamp >= cutoff) {
            out.push_str(&format!(
                "daily,{},{},{},{},{},{}\n",
                r.timestamp,
                r.rx_bytes,
                r.tx_bytes,
                csv_escape_cell(r.node_id.as_deref().unwrap_or("")),
                csv_escape_cell(r.node_name.as_deref().unwrap_or("")),
                csv_escape_cell(r.protocol.as_deref().unwrap_or("")),
            ));
        }
        for r in self.hourly.iter().filter(|r| r.timestamp >= cutoff) {
            out.push_str(&format!(
                "hourly,{},{},{},{},{},{}\n",
                r.timestamp,
                r.rx_bytes,
                r.tx_bytes,
                csv_escape_cell(r.node_id.as_deref().unwrap_or("")),
                csv_escape_cell(r.node_name.as_deref().unwrap_or("")),
                csv_escape_cell(r.protocol.as_deref().unwrap_or("")),
            ));
        }
        out
    }

    /// Returns nodes sorted descending by total bytes transferred `(label, rx, tx)`.
    pub fn node_totals(&self) -> Vec<(String, u64, u64)> {
        let mut v: Vec<(String, u64, u64)> = self
            .per_node
            .iter()
            .map(|(k, &(r, t))| (k.clone(), r, t))
            .collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.1.saturating_add(a.2)));
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_traffic_history_record_and_csv_sanitization() {
        let mut hist = TrafficHistory::default();
        hist.record_sample(
            1000,
            500,
            Some("n1"),
            Some("=CMD(\"evil\"),Node"),
            Some("vless"),
        );
        hist.record_sample(
            2000,
            1500,
            Some("n1"),
            Some("=CMD(\"evil\"),Node"),
            Some("vless"),
        );

        assert_eq!(hist.total_rx, 3000);
        assert_eq!(hist.total_tx, 2000);
        assert_eq!(hist.hourly.len(), 1);
        assert_eq!(hist.hourly[0].rx_bytes, 3000);
        assert_eq!(hist.hourly[0].tx_bytes, 2000);

        let json = hist.export_json(None);
        assert!(json.contains("3000"));

        let csv = hist.export_csv(None);
        assert!(csv.contains("hourly"));
        assert!(csv.contains("\"'=CMD(\"\"evil\"\"),Node\""));
    }

    #[test]
    fn test_node_totals_no_overflow() {
        let mut hist = TrafficHistory::default();
        hist.per_node.insert("big".into(), (u64::MAX - 10, 100));
        let totals = hist.node_totals();
        assert_eq!(totals.len(), 1);
    }
}
