#![forbid(unsafe_code)]

//! Lock-light in-memory ring buffer for live QorWeb Edge WAF & IP Quarantine events.

use serde::Serialize;
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_WAF_EVENTS: usize = 200;

#[derive(Debug, Clone, Serialize)]
pub struct WafEvent {
    pub ts_epoch: u64,
    pub ip: String,
    pub path: String,
    pub action: String,
    pub rule: String,
}

#[derive(Default)]
pub struct WafEventLog {
    events: Mutex<VecDeque<WafEvent>>,
}

impl WafEventLog {
    pub fn record(&self, ip: &str, path: &str, action: &str, rule: &str) {
        let ts_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(mut guard) = self.events.lock() {
            if guard.len() >= MAX_WAF_EVENTS {
                guard.pop_front();
            }
            guard.push_back(WafEvent {
                ts_epoch,
                ip: ip.to_string(),
                path: path.chars().take(160).collect(),
                action: action.to_string(),
                rule: rule.to_string(),
            });
        }
    }

    pub fn recent(&self, limit: usize) -> Vec<WafEvent> {
        if let Ok(guard) = self.events.lock() {
            guard
                .iter()
                .rev()
                .take(limit.clamp(1, MAX_WAF_EVENTS))
                .cloned()
                .collect()
        } else {
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_records_and_returns_newest_first() {
        let log = WafEventLog::default();
        log.record("1.2.3.4", "/a", "BLOCKED", "traversal");
        log.record("5.6.7.8", "/b", "RATE_LIMITED", "rl_429");
        let list = log.recent(10);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].ip, "5.6.7.8");
        assert_eq!(list[1].ip, "1.2.3.4");
    }
}
