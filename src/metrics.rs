#![forbid(unsafe_code)]

//! Lock-free atomic telemetry, Prometheus `/_qorweb/metrics`, and embedded
//! Zero-Dependency QorWeb Studio Dashboard (`/_qorweb/ui`).

use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub struct EdgeMetrics {
    pub requests_total: AtomicU64,
    pub fpc_hits: AtomicU64,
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
            self.fpc_misses.load(Ordering::Relaxed),
            self.waf_blocked.load(Ordering::Relaxed),
            self.rate_limited.load(Ordering::Relaxed),
            self.ip_quarantined.load(Ordering::Relaxed),
            self.upstream_errors.load(Ordering::Relaxed),
        )
    }

    pub fn render_studio_html(&self, qorkv_addr: &str) -> String {
        let reqs = self.requests_total.load(Ordering::Relaxed);
        let hits = self.fpc_hits.load(Ordering::Relaxed);
        let misses = self.fpc_misses.load(Ordering::Relaxed);
        let waf = self.waf_blocked.load(Ordering::Relaxed);
        let rl = self.rate_limited.load(Ordering::Relaxed);
        let bans = self.ip_quarantined.load(Ordering::Relaxed);
        let ratio = self.hit_ratio_pct();
        format!(
            r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>QorWeb Studio</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:32px}}
h1{{margin:0 0 8px;font-size:24px;color:#38bdf8}}
.sub{{color:#94a3b8;margin-bottom:24px;font-size:14px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px;max-width:1080px}}
.card{{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:18px}}
.lbl{{font-size:12px;text-transform:uppercase;color:#94a3b8;letter-spacing:.05em}}
.val{{font-size:28px;font-weight:700;margin-top:6px;color:#f8fafc}}
.ok{{color:#34d399}}.warn{{color:#fbbf24}}.err{{color:#f87171}}
</style></head><body>
<h1>QorWeb Studio v0.3.0</h1>
<div class="sub">QorKV Edge Bridge: <code>{qorkv_addr}</code> · Prometheus: <a href="/_qorweb/metrics" style="color:#38bdf8">/_qorweb/metrics</a></div>
<div class="grid">
  <div class="card"><div class="lbl">Total Requests</div><div class="val">{reqs}</div></div>
  <div class="card"><div class="lbl">FPC Hit Ratio</div><div class="val ok">{ratio:.1}%</div></div>
  <div class="card"><div class="lbl">QorKV FPC HITs</div><div class="val ok">{hits}</div></div>
  <div class="card"><div class="lbl">Origin MISSes</div><div class="val">{misses}</div></div>
  <div class="card"><div class="lbl">WAF Blocked (403)</div><div class="val err">{waf}</div></div>
  <div class="card"><div class="lbl">Rate Limited (429)</div><div class="val warn">{rl}</div></div>
  <div class="card"><div class="lbl">IPs Quarantined</div><div class="val err">{bans}</div></div>
</div></body></html>"#
        )
    }
}
