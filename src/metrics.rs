#![forbid(unsafe_code)]

//! Lock-free atomic telemetry, Prometheus `/_qorweb/metrics`, and embedded
//! Zero-Dependency QorWeb Studio Dashboard (`/_qorweb/ui`).

use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub struct EdgeMetrics {
    pub requests_total: AtomicU64,
    pub fpc_hits: AtomicU64,
    pub fpc_stale_hits: AtomicU64,
    pub fpc_bg_refreshes: AtomicU64,
    pub fpc_misses: AtomicU64,
    pub waf_blocked: AtomicU64,
    pub rate_limited: AtomicU64,
    pub ip_quarantined: AtomicU64,
    pub upstream_errors: AtomicU64,
}

impl EdgeMetrics {
    pub fn hit_ratio_pct(&self) -> f64 {
        let h = self.fpc_hits.load(Ordering::Relaxed);
        let m = self.fpc_misses.load(Ordering::Relaxed);
        let total = h + m;
        if total == 0 {
            0.0
        } else {
            (h as f64 / total as f64) * 100.0
        }
    }

    pub fn render_prometheus(&self) -> String {
        format!(
            "# HELP qorweb_requests_total Total HTTP requests handled by QorWeb Edge\n\
             # TYPE qorweb_requests_total counter\n\
             qorweb_requests_total {}\n\
             # HELP qorweb_fpc_hits_total Full-Page Cache HITs served directly from QorKV\n\
             # TYPE qorweb_fpc_hits_total counter\n\
             qorweb_fpc_hits_total {}\n\
             # HELP qorweb_fpc_stale_hits_total Stale-While-Revalidate instant HITs served while refreshing in background\n\
             # TYPE qorweb_fpc_stale_hits_total counter\n\
             qorweb_fpc_stale_hits_total {}\n\
             # HELP qorweb_fpc_bg_refreshes_total Proactive and SWR background cache refreshes completed\n\
             # TYPE qorweb_fpc_bg_refreshes_total counter\n\
             qorweb_fpc_bg_refreshes_total {}\n\
             # HELP qorweb_fpc_misses_total Full-Page Cache MISSes proxied to origin\n\
             # TYPE qorweb_fpc_misses_total counter\n\
             qorweb_fpc_misses_total {}\n\
             # HELP qorweb_waf_blocked_total Requests blocked by QorWeb Edge WAF signatures\n\
             # TYPE qorweb_waf_blocked_total counter\n\
             qorweb_waf_blocked_total {}\n\
             # HELP qorweb_rate_limited_total Requests throttled via QorKV QOR.RATELIMIT (HTTP 429)\n\
             # TYPE qorweb_rate_limited_total counter\n\
             qorweb_rate_limited_total {}\n\
             # HELP qorweb_ip_quarantined_total IPs quarantined across cluster in QorKV\n\
             # TYPE qorweb_ip_quarantined_total counter\n\
             qorweb_ip_quarantined_total {}\n\
             # HELP qorweb_upstream_errors_total Upstream 502/connection failures\n\
             # TYPE qorweb_upstream_errors_total counter\n\
             qorweb_upstream_errors_total {}\n",
            self.requests_total.load(Ordering::Relaxed),
            self.fpc_hits.load(Ordering::Relaxed),
            self.fpc_stale_hits.load(Ordering::Relaxed),
            self.fpc_bg_refreshes.load(Ordering::Relaxed),
            self.fpc_misses.load(Ordering::Relaxed),
            self.waf_blocked.load(Ordering::Relaxed),
            self.rate_limited.load(Ordering::Relaxed),
            self.ip_quarantined.load(Ordering::Relaxed),
            self.upstream_errors.load(Ordering::Relaxed),
        )
    }
}
