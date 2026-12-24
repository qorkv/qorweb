#![forbid(unsafe_code)]

//! Async QorKV-Native Edge Reverse Proxy & Zero-PHP Full-Page Cache (`qorweb serve`).
//!
//! v0.3.0 High-Throughput Pipeline:
//! 1. Embedded Studio UI (`/_qorweb/ui`), Prometheus (`/_qorweb/metrics`), and Health (`/_qorweb/health`)
//! 2. Persistent QorKV Connection Pool (eliminates per-request TCP + AUTH overhead)
//! 3. Cluster-wide IP Quarantine (`qorweb:ban:<ip>`) + Edge WAF Signature Guard (auto-bans attackers)
//! 4. Edge Rate Limit via QorKV `QOR.RATELIMIT` (HTTP 429)
//! 5. Zero-PHP FPC HIT from QorKV + Multi-Backend Round-Robin Load Balancer & Circuit Breaker on MISS

use crate::config::QorWebConfig;
use crate::load_balancer::LoadBalancer;
use crate::metrics::EdgeMetrics;
use crate::qorkv_bridge::QorKvBridge;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct EdgeState {
    cfg: QorWebConfig,
    bridge: QorKvBridge,
    metrics: EdgeMetrics,
    lb: LoadBalancer,
}

pub async fn run_edge_proxy(cfg: QorWebConfig) -> Result<(), String> {
    let listener = TcpListener::bind(&cfg.listen_addr)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", cfg.listen_addr))?;

    let mut upstream_addrs: Vec<String> = Vec::new();
    for s in &cfg.sites {
        for part in s.upstream.split(',') {
            let cleaned = part
                .trim()
                .trim_start_matches("http://")
                .trim_start_matches("https://")
                .split('/')
                .next()
                .unwrap_or("")
                .to_string();
            if !cleaned.is_empty() {
                upstream_addrs.push(cleaned);
            }
        }
    }
    if upstream_addrs.is_empty() {
        upstream_addrs.push("127.0.0.1:8080".into());
    }

    println!(
        "QorWeb v0.3.0 Edge Proxy listening on http://{} (Studio: http://{}/_qorweb/ui | Metrics: http://{}/_qorweb/metrics | QorKV={})",
        cfg.listen_addr, cfg.listen_addr, cfg.listen_addr, cfg.qorkv_addr
    );

    let bridge = QorKvBridge::new(&cfg.qorkv_addr, cfg.qorkv_auth.clone());
    let state = Arc::new(EdgeState {
        cfg,
        bridge,
        metrics: EdgeMetrics::default(),
        lb: LoadBalancer::new(upstream_addrs),
    });

    loop {
        let (socket, peer) = listener
            .accept()
            .await
            .map_err(|e| format!("accept error: {e}"))?;
        let _ = socket.set_nodelay(true);
        let st = Arc::clone(&state);
        let peer_ip = peer.ip().to_string();
        tokio::spawn(async move {
            let _ = handle_connection(socket, peer_ip, st).await;
        });
    }
}

async fn handle_connection(
    mut client: TcpStream,
    peer_ip: String,
    st: Arc<EdgeState>,
) -> Result<(), String> {
    let mut req_buf = vec![0u8; 65536];
    let n = client
        .read(&mut req_buf)
        .await
        .map_err(|e| format!("client read error: {e}"))?;
    if n == 0 {
        return Ok(());
    }
    req_buf.truncate(n);

    let req_str = String::from_utf8_lossy(&req_buf);
    let first_line = req_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path = parts.next().unwrap_or("/");

    // Internal control endpoints (health, Prometheus metrics, embedded Studio UI)
    if method == "GET" && path == "/_qorweb/health" {
        let body = r#"{"ok":true,"service":"qorweb","version":"0.3.0"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }
    if method == "GET" && path == "/_qorweb/metrics" {
        let body = st.metrics.render_prometheus();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }
    if method == "GET" && (path == "/_qorweb/ui" || path == "/_qorweb/ui/") {
        let body = st.metrics.render_studio_html(&st.cfg.qorkv_addr);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    st.metrics.requests_total.fetch_add(1, Ordering::Relaxed);

    let mut host = String::new();
    let mut origin_header = String::new();
    let mut client_ip = peer_ip;
    let mut has_session_cookie = false;

    for line in req_str.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "host" => host = val.to_ascii_lowercase(),
                "x-qorweb-origin" => origin_header = val.to_string(),
                "x-real-ip" => client_ip = val.to_string(),
                "cookie" => {
                    let lower = val.to_ascii_lowercase();
                    if lower.contains("session")
                        || lower.contains("phpsessid")
                        || lower.contains("cart")
                    {
                        has_session_cookie = true;
                    }
                }
                _ => {}
            }
        }
    }

    // 0. Cluster-wide IP Quarantine check in QorKV
    if let Ok(true) = st.bridge.is_ip_quarantined(&client_ip).await {
        st.metrics.waf_blocked.fetch_add(1, Ordering::Relaxed);
        let body = "Access Denied (IP Quarantined)";
        let resp = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nX-QorWeb-WAF: IP_BANNED\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    // 1. Built-in Edge WAF Signature Guard (blocks & auto-quarantines attacker IP in QorKV for 30m)
    if is_malicious_request(path) {
        st.metrics.waf_blocked.fetch_add(1, Ordering::Relaxed);
        if client_ip != "127.0.0.1" && client_ip != "::1" {
            let _ = st
                .bridge
                .quarantine_ip(&client_ip, "waf_signature", 1800)
                .await;
            st.metrics.ip_quarantined.fetch_add(1, Ordering::Relaxed);
        }
        let body = "Access Denied";
        let resp = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nX-QorWeb-WAF: BLOCKED\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    // 2. Edge WAF Rate Limit via QorKV persistent pool
    if st.cfg.rate_limit_per_min > 0 {
        if let Ok(false) = st
            .bridge
            .allow_rate_limit(&client_ip, st.cfg.rate_limit_per_min)
            .await
        {
            st.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
            let body = "Too Many Requests";
            let resp = format!(
                "HTTP/1.1 429 Too Many Requests\r\nContent-Type: text/plain\r\nRetry-After: 60\r\nX-QorWeb-WAF: RATE_LIMITED\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = client.write_all(resp.as_bytes()).await;
            return Ok(());
        }
    }

    let cacheable = method == "GET"
        && !has_session_cookie
        && !path.contains("admin")
        && !path.contains("checkout");
    let cache_key = format!("qorweb:fpc:{host}:{path}");

    // 3. Zero-PHP FPC HIT from QorKV persistent pool
    if cacheable {
        if let Ok(Some(cached_html)) = st.bridge.fpc_get(&cache_key).await {
            st.metrics.fpc_hits.fetch_add(1, Ordering::Relaxed);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: SAMEORIGIN\r\nReferrer-Policy: strict-origin-when-cross-origin\r\nX-QorWeb-Cache: HIT\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                cached_html.len(),
                cached_html
            );
            let _ = client.write_all(resp.as_bytes()).await;
            return Ok(());
        }
    }

    st.metrics.fpc_misses.fetch_add(1, Ordering::Relaxed);

    // 4. Resolve upstream via explicit header or Round-Robin Circuit Breaker Load Balancer
    let (lb_idx, upstream_addr): (Option<usize>, String) = if !origin_header.is_empty() {
        let clean = origin_header
            .trim_start_matches("http://")
            .trim_start_matches("https://")
            .split('/')
            .next()
            .unwrap_or("127.0.0.1:8080")
            .to_string();
        (None, clean)
    } else if let Some((idx, addr)) = st.lb.next_healthy() {
        (Some(idx), addr.to_string())
    } else {
        (None, "127.0.0.1:8080".to_string())
    };

    let mut upstream = match TcpStream::connect(&upstream_addr).await {
        Ok(s) => {
            if let Some(i) = lb_idx {
                st.lb.report_success(i);
            }
            s
        }
        Err(_) => {
            if let Some(i) = lb_idx {
                st.lb.report_failure(i);
            }
            st.metrics.upstream_errors.fetch_add(1, Ordering::Relaxed);
            let body = "Bad Gateway";
            let resp = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nX-QorWeb-Cache: BYPASS\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = client.write_all(resp.as_bytes()).await;
            return Ok(());
        }
    };

    upstream
        .write_all(&req_buf)
        .await
        .map_err(|e| format!("upstream write error: {e}"))?;
    let mut resp_buf = Vec::with_capacity(16384);
    let _ = upstream.read_to_end(&mut resp_buf).await;

    // 5. Populate QorKV FPC on HTTP/1.0 or HTTP/1.1 200 OK responses
    let is_http_200 =
        resp_buf.starts_with(b"HTTP/1.1 200") || resp_buf.starts_with(b"HTTP/1.0 200");
    if cacheable && is_http_200 {
        if let Some(split_idx) = find_header_end(&resp_buf) {
            let body_slice = &resp_buf[split_idx + 4..];
            if !body_slice.is_empty() && body_slice.len() <= 2 * 1024 * 1024 {
                if let Ok(body_text) = std::str::from_utf8(body_slice) {
                    let _ = st
                        .bridge
                        .fpc_set(&cache_key, body_text, st.cfg.fpc_ttl_seconds)
                        .await;
                }
            }
        }
    }

    let _ = client.write_all(&resp_buf).await;
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn is_malicious_request(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("..")
        || lower.contains("%2e%2e")
        || lower.contains("/etc/passwd")
        || lower.contains("<script")
        || lower.contains("%3cscript")
        || lower.contains("union+select")
        || lower.contains("union%20select")
        || lower.contains('\r')
        || lower.contains('\n')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_http_header_delimiter() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>Hi</h1>";
        let idx = find_header_end(raw).unwrap();
        assert_eq!(&raw[idx + 4..], b"<h1>Hi</h1>");
    }

    #[test]
    fn detects_waf_attack_signatures() {
        assert!(is_malicious_request("/../../etc/passwd"));
        assert!(is_malicious_request("/search?q=<script>alert(1)</script>"));
        assert!(!is_malicious_request("/products/winter-boots"));
    }
}
