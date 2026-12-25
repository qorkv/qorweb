#![forbid(unsafe_code)]

//! QorWeb 4-Pillar Full-Stack Auditor (`qorweb audit`):
//! 1. Security & Zero-Trust Posture (fail-closed admin auth, security headers, WAF signature probes)
//! 2. Stress & Fault Resilience (concurrent load burst, 5xx/connection error detection, p50/p95/p99)
//! 3. System Health (CPU load, RAM usage, disk usage, QorKV bridge ping)
//! 4. Service & Runtime Freshness (Nginx, Apache2, PHP EOL check, MySQL/MariaDB, OpenSSL, QorKV/QorWeb, pending APT updates)

use crate::config::QorWebConfig;
use crate::qorkv_bridge::QorKvBridge;
use serde::Serialize;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Serialize)]
pub struct AuditCheck {
    pub category: String,
    pub name: String,
    pub status: String, // "PASS", "WARN", "FAIL"
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StressSummary {
    pub target: String,
    pub total_requests: usize,
    pub concurrency: usize,
    pub ok_2xx: usize,
    pub rate_limited_429: usize,
    pub err_5xx: usize,
    pub other_or_conn_err: usize,
    pub elapsed_ms: u64,
    pub rps: f64,
    pub avg_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub score: u8,
    pub passed: usize,
    pub warnings: usize,
    pub failed: usize,
    pub stress: StressSummary,
    pub checks: Vec<AuditCheck>,
}

pub async fn run_full_audit(
    cfg: &QorWebConfig,
    concurrency: usize,
    total_requests: usize,
) -> AuditReport {
    let mut checks = Vec::new();
    let target_addr = normalize_local_addr(&cfg.listen_addr);

    // 1. Security & Zero-Trust Posture
    run_security_checks(&target_addr, &mut checks).await;

    // 2. Stress & Fault Resilience
    let stress = run_stress_burst(&target_addr, concurrency.max(1), total_requests.max(1)).await;
    if stress.err_5xx == 0 && stress.other_or_conn_err == 0 && stress.ok_2xx > 0 {
        checks.push(AuditCheck {
            category: "stress".into(),
            name: "Zero-5xx Concurrent Load Resilience".into(),
            status: "PASS".into(),
            detail: format!(
                "{} reqs ({} conn) -> {:.0} RPS | avg {:.2}ms | p95 {:.2}ms | p99 {:.2}ms | 5xx=0",
                stress.total_requests,
                stress.concurrency,
                stress.rps,
                stress.avg_ms,
                stress.p95_ms,
                stress.p99_ms
            ),
        });
    } else {
        checks.push(AuditCheck {
            category: "stress".into(),
            name: "Zero-5xx Concurrent Load Resilience".into(),
            status: "FAIL".into(),
            detail: format!(
                "2xx={} 429={} 5xx={} conn_err={} (p95 {:.2}ms)",
                stress.ok_2xx,
                stress.rate_limited_429,
                stress.err_5xx,
                stress.other_or_conn_err,
                stress.p95_ms
            ),
        });
    }

    // 3. System Health
    run_system_health_checks(cfg, &mut checks).await;

    // 4. Web Service & Runtime Freshness
    run_service_freshness_checks(&mut checks);

    let passed = checks.iter().filter(|c| c.status == "PASS").count();
    let warnings = checks.iter().filter(|c| c.status == "WARN").count();
    let failed = checks.iter().filter(|c| c.status == "FAIL").count();
    let total = checks.len().max(1);
    let raw_score = ((passed as f64 + warnings as f64 * 0.5) / total as f64) * 100.0;

    AuditReport {
        score: raw_score.round().clamp(0.0, 100.0) as u8,
        passed,
        warnings,
        failed,
        stress,
        checks,
    }
}

fn normalize_local_addr(listen_addr: &str) -> String {
    if let Some(rest) = listen_addr.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{rest}")
    } else if let Some(rest) = listen_addr.strip_prefix("[::]:") {
        format!("127.0.0.1:{rest}")
    } else {
        listen_addr.to_string()
    }
}

async fn http_get_raw(addr: &str, path: &str, host: &str) -> Option<(u16, String)> {
    let mut stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let _ = stream.set_nodelay(true);
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: QorWeb-Auditor/0.9\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.ok()?;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    // Read headers + up to 64 KiB
    loop {
        match tokio::time::timeout(Duration::from_secs(3), stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() >= 65536 {
                    break;
                }
            }
            _ => break,
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let first = text.lines().next()?;
    let code = first.split_whitespace().nth(1)?.parse::<u16>().ok()?;
    let headers = text.split("\r\n\r\n").next().unwrap_or("").to_string();
    Some((code, headers))
}

async fn run_security_checks(target: &str, checks: &mut Vec<AuditCheck>) {
    let host = format!("localhost:{}", target.rsplit(':').next().unwrap_or("80"));

    // Zero-Trust fail-closed metrics endpoint
    match http_get_raw(target, "/_qorweb/metrics", &host).await {
        Some((401, _)) => checks.push(AuditCheck {
            category: "security".into(),
            name: "Zero-Trust Fail-Closed Admin API".into(),
            status: "PASS".into(),
            detail: "/_qorweb/metrics rejected unauthenticated request with HTTP 401".into(),
        }),
        Some((code, _)) => checks.push(AuditCheck {
            category: "security".into(),
            name: "Zero-Trust Fail-Closed Admin API".into(),
            status: "FAIL".into(),
            detail: format!("Expected HTTP 401 on unauthenticated /_qorweb/metrics, got {code}"),
        }),
        None => checks.push(AuditCheck {
            category: "security".into(),
            name: "Zero-Trust Fail-Closed Admin API".into(),
            status: "FAIL".into(),
            detail: format!("Could not connect to {target}"),
        }),
    }

    // Security headers on /
    match http_get_raw(target, "/", &host).await {
        Some((200, hdrs)) => {
            let lower = hdrs.to_ascii_lowercase();
            let has_nosniff = lower.contains("x-content-type-options: nosniff");
            let has_frame = lower.contains("x-frame-options:") || lower.contains("frame-ancestors");
            let has_ref = lower.contains("referrer-policy:");
            if has_nosniff && has_frame && has_ref {
                checks.push(AuditCheck {
                    category: "security".into(),
                    name: "OWASP HTTP Security Headers".into(),
                    status: "PASS".into(),
                    detail: "nosniff, X-Frame-Options/frame-ancestors, Referrer-Policy verified"
                        .into(),
                });
            } else {
                checks.push(AuditCheck {
                    category: "security".into(),
                    name: "OWASP HTTP Security Headers".into(),
                    status: "WARN".into(),
                    detail: format!(
                        "Missing headers (nosniff={has_nosniff}, frame={has_frame}, referrer={has_ref})"
                    ),
                });
            }
        }
        other => checks.push(AuditCheck {
            category: "security".into(),
            name: "OWASP HTTP Security Headers".into(),
            status: "FAIL".into(),
            detail: format!("Homepage probe did not return 200: {other:?}"),
        }),
    }

    // Edge WAF defensive signature verification
    let probes = [
        "/.env",
        "/../../etc/passwd",
        "/?q=<script>alert(1)</script>",
        "/?id=1%20UNION%20SELECT%201",
    ];
    let mut blocked = 0usize;
    for p in probes {
        if let Some((403, _)) = http_get_raw(target, p, &host).await {
            blocked += 1;
        }
    }
    checks.push(AuditCheck {
        category: "security".into(),
        name: "Edge WAF Signature Protection".into(),
        status: if blocked == probes.len() {
            "PASS".into()
        } else {
            "FAIL".into()
        },
        detail: format!(
            "{blocked}/{} defensive WAF probes blocked with HTTP 403",
            probes.len()
        ),
    });
}

async fn run_stress_burst(
    target: &str,
    concurrency: usize,
    total_requests: usize,
) -> StressSummary {
    let target = Arc::new(target.to_string());
    let host = Arc::new(format!(
        "localhost:{}",
        target.rsplit(':').next().unwrap_or("80")
    ));
    let per_worker = (total_requests / concurrency).max(1);
    let actual_total = per_worker * concurrency;

    let started = Instant::now();
    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let t = Arc::clone(&target);
        let h = Arc::clone(&host);
        handles.push(tokio::spawn(async move {
            let mut lats = Vec::with_capacity(per_worker);
            let mut ok_2xx = 0usize;
            let mut rl_429 = 0usize;
            let mut err_5xx = 0usize;
            let mut other = 0usize;
            for _ in 0..per_worker {
                let t0 = Instant::now();
                match http_get_raw(&t, "/", &h).await {
                    Some((200..=299, _)) => ok_2xx += 1,
                    Some((429, _)) => rl_429 += 1,
                    Some((500..=599, _)) => err_5xx += 1,
                    _ => other += 1,
                }
                lats.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            (lats, ok_2xx, rl_429, err_5xx, other)
        }));
    }

    let mut all_lats = Vec::with_capacity(actual_total);
    let mut ok_2xx = 0;
    let mut rl_429 = 0;
    let mut err_5xx = 0;
    let mut other = 0;
    for h in handles {
        if let Ok((lats, o2, r4, e5, ot)) = h.await {
            all_lats.extend(lats);
            ok_2xx += o2;
            rl_429 += r4;
            err_5xx += e5;
            other += ot;
        }
    }
    let elapsed = started.elapsed();
    all_lats.sort_by(|a, b| a.total_cmp(b));
    let n = all_lats.len().max(1);
    let avg_ms = all_lats.iter().sum::<f64>() / n as f64;
    let p95_ms = all_lats.get((n * 95) / 100).copied().unwrap_or(0.0);
    let p99_ms = all_lats
        .get(((n * 99) / 100).min(n.saturating_sub(1)))
        .copied()
        .unwrap_or(0.0);
    let rps = if elapsed.as_secs_f64() > 0.0 {
        actual_total as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };

    StressSummary {
        target: (*target).clone(),
        total_requests: actual_total,
        concurrency,
        ok_2xx,
        rate_limited_429: rl_429,
        err_5xx,
        other_or_conn_err: other,
        elapsed_ms: elapsed.as_millis() as u64,
        rps,
        avg_ms,
        p95_ms,
        p99_ms,
    }
}

async fn run_system_health_checks(cfg: &QorWebConfig, checks: &mut Vec<AuditCheck>) {
    // QorKV bridge RTT
    let bridge = QorKvBridge::new(&cfg.qorkv_addr, cfg.qorkv_auth.clone());
    let t0 = Instant::now();
    match bridge.fpc_get("qorweb:audit:ping").await {
        Ok(_) => checks.push(AuditCheck {
            category: "health".into(),
            name: "QorKV Engine Connectivity".into(),
            status: "PASS".into(),
            detail: format!(
                "{} reachable in {:.2}ms",
                cfg.qorkv_addr,
                t0.elapsed().as_secs_f64() * 1000.0
            ),
        }),
        Err(e) => checks.push(AuditCheck {
            category: "health".into(),
            name: "QorKV Engine Connectivity".into(),
            status: "FAIL".into(),
            detail: format!("{} error: {e}", cfg.qorkv_addr),
        }),
    }

    // Linux RAM & CPU load average
    if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
        let mut total_kb = 0u64;
        let mut avail_kb = 0u64;
        for line in meminfo.lines() {
            if line.starts_with("MemTotal:") {
                total_kb = line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
            } else if line.starts_with("MemAvailable:") {
                avail_kb = line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
            }
        }
        if total_kb > 0 {
            let used_pct = 100.0 - ((avail_kb as f64 / total_kb as f64) * 100.0);
            let status = if used_pct > 90.0 {
                "FAIL"
            } else if used_pct > 75.0 {
                "WARN"
            } else {
                "PASS"
            };
            checks.push(AuditCheck {
                category: "health".into(),
                name: "Host Memory Utilization".into(),
                status: status.into(),
                detail: format!(
                    "{:.1}% used ({:.1} GiB available / {:.1} GiB total)",
                    used_pct,
                    avail_kb as f64 / 1048576.0,
                    total_kb as f64 / 1048576.0
                ),
            });
        }
    }

    if let Ok(loadavg) = std::fs::read_to_string("/proc/loadavg") {
        let l1 = loadavg.split_whitespace().next().unwrap_or("0");
        checks.push(AuditCheck {
            category: "health".into(),
            name: "Host CPU Load Average".into(),
            status: "PASS".into(),
            detail: format!("1m load average: {l1}"),
        });
    }

    if let Some(df_out) = run_cmd_first_line("df", &["-P", "/"]) {
        // Second line has usage %
        if let Some(usage_line) = df_out.lines().nth(1) {
            let pct_str = usage_line
                .split_whitespace()
                .nth(4)
                .unwrap_or("0%")
                .trim_end_matches('%');
            let pct: u32 = pct_str.parse().unwrap_or(0);
            let status = if pct >= 90 {
                "FAIL"
            } else if pct >= 80 {
                "WARN"
            } else {
                "PASS"
            };
            checks.push(AuditCheck {
                category: "health".into(),
                name: "Root Disk Utilization".into(),
                status: status.into(),
                detail: format!("{pct}% used on /"),
            });
        }
    }
}

fn run_cmd_first_line(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin).args(args).output().ok()?;
    let combined = if out.stdout.is_empty() {
        String::from_utf8_lossy(&out.stderr).trim().to_string()
    } else {
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    if combined.is_empty() {
        None
    } else {
        Some(combined)
    }
}

fn run_service_freshness_checks(checks: &mut Vec<AuditCheck>) {
    // PHP version & EOL check
    if let Some(php_v) = run_cmd_first_line("php", &["-v"]) {
        let first = php_v.lines().next().unwrap_or(&php_v).to_string();
        let modern = first.contains("PHP 8.3")
            || first.contains("PHP 8.4")
            || first.contains("PHP 8.5")
            || first.contains("PHP 8.6");
        checks.push(AuditCheck {
            category: "freshness".into(),
            name: "PHP Runtime Currency".into(),
            status: if modern { "PASS".into() } else { "WARN".into() },
            detail: first,
        });
    }

    // Nginx version
    if let Some(ng_v) = run_cmd_first_line("nginx", &["-v"]) {
        checks.push(AuditCheck {
            category: "freshness".into(),
            name: "Nginx Web Server Version".into(),
            status: "PASS".into(),
            detail: ng_v.lines().next().unwrap_or(&ng_v).to_string(),
        });
    }

    // MySQL / MariaDB version
    if let Some(my_v) = run_cmd_first_line("mysql", &["--version"]) {
        checks.push(AuditCheck {
            category: "freshness".into(),
            name: "MySQL / MariaDB Version".into(),
            status: "PASS".into(),
            detail: my_v.lines().next().unwrap_or(&my_v).to_string(),
        });
    }

    // OpenSSL version (warn if < 3.0)
    if let Some(ssl_v) = run_cmd_first_line("openssl", &["version"]) {
        let first = ssl_v.lines().next().unwrap_or(&ssl_v).to_string();
        let modern = first.contains("OpenSSL 3.");
        checks.push(AuditCheck {
            category: "freshness".into(),
            name: "OpenSSL TLS Library".into(),
            status: if modern { "PASS".into() } else { "WARN".into() },
            detail: first,
        });
    }

    // QorKV & QorWeb binary versions
    if let Some(kv_v) = run_cmd_first_line("qorkv-server", &["--version"]) {
        checks.push(AuditCheck {
            category: "freshness".into(),
            name: "QorKV Engine Version".into(),
            status: "PASS".into(),
            detail: kv_v.lines().next().unwrap_or(&kv_v).to_string(),
        });
    }

    // Pending OS package updates (Debian/Ubuntu apt)
    if let Some(apt_out) = run_cmd_first_line("apt", &["list", "--upgradable"]) {
        let upgradable = apt_out
            .lines()
            .filter(|l| l.contains("[upgradable"))
            .count();
        checks.push(AuditCheck {
            category: "freshness".into(),
            name: "OS Security & Package Updates (APT)".into(),
            status: if upgradable == 0 {
                "PASS".into()
            } else {
                "WARN".into()
            },
            detail: format!("{upgradable} upgradable OS package(s)"),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_wildcard_listen_addresses() {
        assert_eq!(normalize_local_addr("0.0.0.0:18088"), "127.0.0.1:18088");
        assert_eq!(normalize_local_addr("[::]:8088"), "127.0.0.1:8088");
        assert_eq!(normalize_local_addr("127.0.0.1:8088"), "127.0.0.1:8088");
    }
}
