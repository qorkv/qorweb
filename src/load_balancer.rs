#![forbid(unsafe_code)]

//! Multi-backend Round-Robin Load Balancer with automatic Circuit Breaker.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const FAILURE_THRESHOLD: u64 = 3;
const COOLDOWN_SECS: u64 = 15;

struct BackendNode {
    addr: String,
    failures: AtomicU64,
    open_until_epoch: AtomicU64,
}

pub struct LoadBalancer {
    nodes: Vec<BackendNode>,
    cursor: AtomicUsize,
}

impl LoadBalancer {
    pub fn new(addrs: Vec<String>) -> Self {
        let nodes = addrs
            .into_iter()
            .filter(|a| !a.trim().is_empty())
            .map(|addr| BackendNode {
                addr,
                failures: AtomicU64::new(0),
                open_until_epoch: AtomicU64::new(0),
            })
            .collect();
        Self {
            nodes,
            cursor: AtomicUsize::new(0),
        }
    }

    /// Selects the next healthy backend using Round-Robin, skipping open circuit breakers.
    pub fn next_healthy(&self) -> Option<(usize, &str)> {
        let len = self.nodes.len();
        if len == 0 {
            return None;
        }
        let now = now_secs();
        let start = self.cursor.fetch_add(1, Ordering::Relaxed);
        for offset in 0..len {
            let idx = (start + offset) % len;
            let node = &self.nodes[idx];
            if node.open_until_epoch.load(Ordering::Relaxed) <= now {
                return Some((idx, node.addr.as_str()));
            }
        }
        // All circuits open: half-open probe on the next slot
        let idx = start % len;
        Some((idx, self.nodes[idx].addr.as_str()))
    }

    pub fn report_success(&self, idx: usize) {
        if let Some(node) = self.nodes.get(idx) {
            node.failures.store(0, Ordering::Relaxed);
            node.open_until_epoch.store(0, Ordering::Relaxed);
        }
    }

    pub fn report_failure(&self, idx: usize) {
        if let Some(node) = self.nodes.get(idx) {
            let fails = node.failures.fetch_add(1, Ordering::Relaxed) + 1;
            if fails >= FAILURE_THRESHOLD {
                node.open_until_epoch
                    .store(now_secs() + COOLDOWN_SECS, Ordering::Relaxed);
            }
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_robin_and_circuit_breaker_failover() {
        let lb = LoadBalancer::new(vec!["10.0.0.1:8080".into(), "10.0.0.2:8080".into()]);
        let (i1, a1) = lb.next_healthy().unwrap();
        let (i2, a2) = lb.next_healthy().unwrap();
        assert_ne!(a1, a2);
        assert_eq!(i1, 0);
        assert_eq!(i2, 1);

        // Trip circuit breaker on node 0
        lb.report_failure(0);
        lb.report_failure(0);
        lb.report_failure(0);

        // Next 3 calls must all route to healthy node 1
        for _ in 0..3 {
            let (idx, addr) = lb.next_healthy().unwrap();
            assert_eq!(idx, 1);
            assert_eq!(addr, "10.0.0.2:8080");
        }
    }
}
