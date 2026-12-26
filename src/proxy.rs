#![forbid(unsafe_code)]

//! Async QorKV-Native Edge Reverse Proxy & Zero-PHP Full-Page Cache (`qorweb serve`).
//!
//! v0.3.0 High-Throughput Pipeline:
//! 1. Embedded Studio UI (`/_qorweb/ui`), Prometheus (`/_qorweb/metrics`), and Health (`/_qorweb/health`)
//! 2. Persistent QorKV Connection Pool (eliminates per-request TCP + AUTH overhead)
//! 3. Cluster-wide IP Quarantine (`qorweb:ban:<ip>`) + Edge WAF Signature Guard (auto-bans attackers)
//! 4. Edge Rate Limit via QorKV `QOR.RATELIMIT` (HTTP 429)
//! 5. Zero-PHP FPC HIT from QorKV + Multi-Backend Round-Robin Load Balancer & Circuit Breaker on MISS

use crate::autopilot;
use crate::bootstrap::{self, BootstrapSpec, SslProvider};
use crate::config::{BackendEngine, QorWebConfig, SiteConfig};
use crate::database::{self, DbEngine, DbProvisionSpec};
use crate::generator;
use crate::load_balancer::LoadBalancer;
use crate::metrics::EdgeMetrics;
use crate::qorkv_bridge::QorKvBridge;
use crate::security_stack::{self, FirewallProvider, WafProvider};
use crate::studio;
use crate::waf_log::WafEventLog;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;

#[derive(Debug, Clone)]
struct WarmEntry {
    host: String,
    path: String,
    fresh_until: u64,
}

struct EdgeState {
    cfg: QorWebConfig,
    sites: RwLock<Vec<SiteConfig>>,
    bridge: QorKvBridge,
    metrics: EdgeMetrics,
    waf_log: WafEventLog,
    lb: LoadBalancer,
    warm_registry: RwLock<HashMap<String, WarmEntry>>,
    inflight_revalidations: Mutex<HashSet<String>>,
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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
        "QorWeb v0.8.0 Edge Proxy listening on http://{} (Studio: http://{}/_qorweb/ui | Metrics: http://{}/_qorweb/metrics | QorKV={} | SWR={}s | GuestFPC={})",
        cfg.listen_addr,
        cfg.listen_addr,
        cfg.listen_addr,
        cfg.qorkv_addr,
        cfg.stale_grace_seconds,
        cfg.guest_fpc_mode
    );

    let bridge = QorKvBridge::new(&cfg.qorkv_addr, cfg.qorkv_auth.clone());
    let initial_sites = cfg.sites.clone();
    let state = Arc::new(EdgeState {
        cfg,
        sites: RwLock::new(initial_sites),
        bridge,
        metrics: EdgeMetrics::default(),
        waf_log: WafEventLog::default(),
        lb: LoadBalancer::new(upstream_addrs),
        warm_registry: RwLock::new(HashMap::new()),
        inflight_revalidations: Mutex::new(HashSet::new()),
    });

    if state.cfg.auto_warm_interval_secs > 0 || !state.cfg.warm_urls.is_empty() {
        let warmer_state = Arc::clone(&state);
        tokio::spawn(async move {
            auto_warmer_loop(warmer_state).await;
        });
    }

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

    // Parse request headers & body early for Zero-Trust Studio & Edge routing
    let mut host = String::new();
    let mut origin_header = String::new();
    let mut client_ip = peer_ip;
    let mut auth_header = String::new();
    let mut admin_token_hdr = String::new();
    let mut cookie_header = String::new();
    let mut accept_header = String::new();
    let mut upgrade_header = String::new();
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
                "authorization" => auth_header = val.to_string(),
                "x-qorweb-admin-token" => admin_token_hdr = val.to_string(),
                "accept" => accept_header = val.to_ascii_lowercase(),
                "upgrade" => upgrade_header = val.to_ascii_lowercase(),
                "cookie" => {
                    cookie_header = val.to_string();
                    let lower = val.to_ascii_lowercase();
                    if st.cfg.guest_fpc_mode {
                        if st
                            .cfg
                            .bypass_cookies
                            .iter()
                            .any(|c| !c.is_empty() && lower.contains(&c.to_ascii_lowercase()))
                        {
                            has_session_cookie = true;
                        }
                    } else if lower.contains("session")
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

    let req_body = find_header_end(&req_buf)
        .map(|idx| String::from_utf8_lossy(&req_buf[idx + 4..]).to_string())
        .unwrap_or_default();

    // Internal control endpoints (health, Zero-Trust Studio UI, Admin API, Prometheus metrics)
    if method == "GET" && path == "/_qorweb/health" {
        let body = r#"{"ok":true,"service":"qorweb","version":"0.4.0"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    if path.starts_with("/_qorweb/") {
        return handle_studio_route(
            &mut client,
            method,
            path,
            &req_body,
            &auth_header,
            &admin_token_hdr,
            &cookie_header,
            &st,
        )
        .await;
    }

    st.metrics.requests_total.fetch_add(1, Ordering::Relaxed);

    // 0. Cluster-wide IP Quarantine check in QorKV
    if let Ok(true) = st.bridge.is_ip_quarantined(&client_ip).await {
        st.metrics.waf_blocked.fetch_add(1, Ordering::Relaxed);
        st.waf_log
            .record(&client_ip, path, "IP_BANNED", "qorkv_quarantine");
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
        st.waf_log
            .record(&client_ip, path, "BLOCKED", "edge_signature");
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
            st.waf_log
                .record(&client_ip, path, "RATE_LIMITED", "qorkv_ratelimit_429");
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

    let cacheable = method == "GET" && !has_session_cookie && is_cacheable_path(path);
    let cache_key = format!("qorweb:fpc:{host}:{path}");

    // 3. Zero-PHP FPC HIT (Fresh or Stale-While-Revalidate instant HIT)
    if cacheable {
        if let Ok(Some(cached_raw)) = st.bridge.fpc_get(&cache_key).await {
            let (fresh_until, cached_html) = decode_fpc_envelope(&cached_raw);
            let now = unix_now_secs();
            let is_stale = fresh_until > 0 && now > fresh_until;

            st.metrics.fpc_hits.fetch_add(1, Ordering::Relaxed);
            if is_stale {
                st.metrics.fpc_stale_hits.fetch_add(1, Ordering::Relaxed);
                spawn_singleflight_revalidate(
                    Arc::clone(&st),
                    cache_key.clone(),
                    host.clone(),
                    path.to_string(),
                );
            }

            let cache_hdr = if is_stale { "STALE" } else { "HIT" };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: SAMEORIGIN\r\nReferrer-Policy: strict-origin-when-cross-origin\r\nX-QorWeb-Cache: {cache_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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

    let _ = upstream.set_nodelay(true);

    // 4b. Pingora-inspired Unbuffered Bypass for SSE (AI chat streaming), WebSockets, and non-cacheable paths:
    // Streams bytes directly with 0 full-body buffering (O(1) RAM & instant TTFB).
    if is_streaming_request(path, &accept_header, &upgrade_header) {
        upstream
            .write_all(&req_buf)
            .await
            .map_err(|e| format!("stream upstream write error: {e}"))?;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    if !cacheable {
        let upstream_req = build_upstream_http10_request(&req_buf);
        upstream
            .write_all(&upstream_req)
            .await
            .map_err(|e| format!("upstream write error: {e}"))?;
        let mut chunk = [0u8; 16384];
        loop {
            match upstream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    if client.write_all(&chunk[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        return Ok(());
    }

    // Force HTTP/1.0 + Connection: close on cacheable upstream requests so keep-alive/chunked
    // encoding never stalls read_to_end() or pollutes cached FPC HTML with chunk framing.
    let upstream_req = build_upstream_http10_request(&req_buf);
    upstream
        .write_all(&upstream_req)
        .await
        .map_err(|e| format!("upstream write error: {e}"))?;
    let mut resp_buf = Vec::with_capacity(16384);
    let _ = upstream.read_to_end(&mut resp_buf).await;

    // 5. Populate QorKV FPC on HTTP/1.0 or HTTP/1.1 200 OK HTML responses (with SWR grace envelope)
    let is_http_200 =
        resp_buf.starts_with(b"HTTP/1.1 200") || resp_buf.starts_with(b"HTTP/1.0 200");
    if cacheable && is_http_200 {
        if let Some(split_idx) = find_header_end(&resp_buf) {
            let hdr_text = String::from_utf8_lossy(&resp_buf[..split_idx]).to_ascii_lowercase();
            let is_html = hdr_text.contains("content-type: text/html");
            let body_slice = &resp_buf[split_idx + 4..];
            if is_html && !body_slice.is_empty() && body_slice.len() <= 2 * 1024 * 1024 {
                if let Ok(body_text) = std::str::from_utf8(body_slice) {
                    store_fpc_entry(&st, &cache_key, &host, path, body_text).await;
                }
            }
        }
    }

    let _ = client.write_all(&resp_buf).await;
    Ok(())
}

fn is_streaming_request(path: &str, accept_hdr: &str, upgrade_hdr: &str) -> bool {
    if !upgrade_hdr.is_empty() || accept_hdr.contains("text/event-stream") {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    lower.contains("/stream")
        || lower.contains("/sse")
        || lower.contains("/events")
        || lower.ends_with("/ws")
}

fn is_cacheable_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let blocked_parts = [
        "/admin",
        "/checkout",
        "/sepet",
        "/odeme",
        "/giris",
        "/uye",
        "/hesabim",
        "/cart",
        "/login",
        "/logout",
        "/register",
        "/api/",
        "/_qorweb/",
    ];
    if blocked_parts.iter().any(|p| lower.contains(p)) {
        return false;
    }
    let clean = lower.split('?').next().unwrap_or(&lower);
    let static_exts = [
        ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".woff", ".woff2",
        ".ttf", ".eot", ".map", ".json", ".xml", ".txt", ".pdf", ".mp4",
    ];
    !static_exts.iter().any(|ext| clean.ends_with(ext))
}

fn encode_fpc_envelope(fresh_until: u64, html: &str) -> String {
    format!("QORWEB1:{fresh_until}\n{html}")
}

fn decode_fpc_envelope(raw: &str) -> (u64, &str) {
    if let Some(rest) = raw.strip_prefix("QORWEB1:") {
        if let Some((ts_str, body)) = rest.split_once('\n') {
            if let Ok(ts) = ts_str.trim().parse::<u64>() {
                return (ts, body);
            }
        }
    }
    (0, raw)
}

async fn store_fpc_entry(st: &EdgeState, cache_key: &str, host: &str, path: &str, html: &str) {
    let now = unix_now_secs();
    let fresh_until = now.saturating_add(st.cfg.fpc_ttl_seconds.max(1));
    let total_ttl = st
        .cfg
        .fpc_ttl_seconds
        .max(1)
        .saturating_add(st.cfg.stale_grace_seconds);
    let payload = encode_fpc_envelope(fresh_until, html);
    if st
        .bridge
        .fpc_set(cache_key, &payload, total_ttl)
        .await
        .is_ok()
    {
        let mut reg = st.warm_registry.write().await;
        if reg.len() < 5000 || reg.contains_key(cache_key) {
            reg.insert(
                cache_key.to_string(),
                WarmEntry {
                    host: host.to_string(),
                    path: path.to_string(),
                    fresh_until,
                },
            );
        }
    }
}

fn spawn_singleflight_revalidate(
    st: Arc<EdgeState>,
    cache_key: String,
    host: String,
    path: String,
) {
    {
        let mut inflight = match st.inflight_revalidations.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if !inflight.insert(cache_key.clone()) {
            return;
        }
    }
    tokio::spawn(async move {
        let _ = refresh_url_from_upstream(&st, &cache_key, &host, &path).await;
        if let Ok(mut inflight) = st.inflight_revalidations.lock() {
            inflight.remove(&cache_key);
        }
    });
}

async fn refresh_url_from_upstream(
    st: &EdgeState,
    cache_key: &str,
    host: &str,
    path: &str,
) -> Result<(), String> {
    let (lb_idx, upstream_addr) = match st.lb.next_healthy() {
        Some((idx, addr)) => (Some(idx), addr.to_string()),
        None => (None, "127.0.0.1:8080".to_string()),
    };
    let mut upstream = match TcpStream::connect(&upstream_addr).await {
        Ok(s) => {
            if let Some(i) = lb_idx {
                st.lb.report_success(i);
            }
            s
        }
        Err(e) => {
            if let Some(i) = lb_idx {
                st.lb.report_failure(i);
            }
            return Err(format!("bg warm connect failed: {e}"));
        }
    };
    let req_host = if host.is_empty() { "localhost" } else { host };
    let raw_req = format!(
        "GET {path} HTTP/1.0\r\nHost: {req_host}\r\nUser-Agent: QorWeb-AutoWarmer/0.8\r\nConnection: close\r\n\r\n"
    );
    upstream
        .write_all(raw_req.as_bytes())
        .await
        .map_err(|e| format!("bg warm write error: {e}"))?;
    let mut resp_buf = Vec::with_capacity(32768);
    let _ = upstream.read_to_end(&mut resp_buf).await;
    let is_http_200 =
        resp_buf.starts_with(b"HTTP/1.1 200") || resp_buf.starts_with(b"HTTP/1.0 200");
    if is_http_200 {
        if let Some(split_idx) = find_header_end(&resp_buf) {
            let hdr_text = String::from_utf8_lossy(&resp_buf[..split_idx]).to_ascii_lowercase();
            let body_slice = &resp_buf[split_idx + 4..];
            if hdr_text.contains("content-type: text/html")
                && !body_slice.is_empty()
                && body_slice.len() <= 2 * 1024 * 1024
            {
                if let Ok(body_text) = std::str::from_utf8(body_slice) {
                    store_fpc_entry(st, cache_key, req_host, path, body_text).await;
                    st.metrics.fpc_bg_refreshes.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
    Ok(())
}

async fn auto_warmer_loop(st: Arc<EdgeState>) {
    // Initial proactive warm-up of configured warm_urls
    if !st.cfg.warm_urls.is_empty() {
        let default_host = st
            .cfg
            .sites
            .first()
            .map(|s| s.domain.clone())
            .unwrap_or_else(|| "localhost".into());
        let port_suffix = st
            .cfg
            .listen_addr
            .rsplit_once(':')
            .map(|(_, p)| format!(":{p}"))
            .unwrap_or_default();
        let warm_host = format!("{default_host}{port_suffix}");
        for url in &st.cfg.warm_urls {
            let path = if url.starts_with('/') {
                url.clone()
            } else {
                format!("/{url}")
            };
            let key = format!("qorweb:fpc:{warm_host}:{path}");
            let _ = refresh_url_from_upstream(&st, &key, &warm_host, &path).await;
        }
    }

    if st.cfg.auto_warm_interval_secs == 0 {
        return;
    }
    let mut ticker =
        tokio::time::interval(Duration::from_secs(st.cfg.auto_warm_interval_secs.max(5)));
    ticker.tick().await; // skip immediate first tick
    loop {
        ticker.tick().await;
        let now = unix_now_secs();
        let lead = (st.cfg.fpc_ttl_seconds / 5).max(5);
        let due: Vec<(String, WarmEntry)> = {
            let reg = st.warm_registry.read().await;
            reg.iter()
                .filter(|(_, e)| now.saturating_add(lead) >= e.fresh_until)
                .take(8)
                .map(|(k, e)| (k.clone(), e.clone()))
                .collect()
        };
        for (key, entry) in due {
            spawn_singleflight_revalidate(Arc::clone(&st), key, entry.host, entry.path);
        }
    }
}

fn build_upstream_http10_request(req_buf: &[u8]) -> Vec<u8> {
    let Some(hdr_end) = find_header_end(req_buf) else {
        return req_buf.to_vec();
    };
    let head = String::from_utf8_lossy(&req_buf[..hdr_end]);
    let mut out = String::with_capacity(head.len() + 32);
    for (idx, line) in head.split("\r\n").enumerate() {
        if idx == 0 {
            if let Some(prefix) = line.strip_suffix(" HTTP/1.1") {
                out.push_str(prefix);
                out.push_str(" HTTP/1.0\r\n");
            } else {
                out.push_str(line);
                out.push_str("\r\n");
            }
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("connection:") || lower.starts_with("accept-encoding:") {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&req_buf[hdr_end + 4..]);
    bytes
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[allow(clippy::too_many_arguments)]
async fn handle_studio_route(
    client: &mut TcpStream,
    method: &str,
    path: &str,
    body: &str,
    auth_header: &str,
    admin_token_hdr: &str,
    cookie_header: &str,
    st: &EdgeState,
) -> Result<(), String> {
    let authed = studio::is_authorized(
        st.cfg.admin_token.as_deref(),
        auth_header,
        admin_token_hdr,
        cookie_header,
    );

    if method == "POST" && path == "/_qorweb/api/login" {
        let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
        let tok = parsed.get("token").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(expected) = st.cfg.admin_token.as_deref() {
            if studio::ct_eq(tok.trim(), expected.trim()) {
                let res = r#"{"ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nSet-Cookie: qorweb_admin={}; HttpOnly; SameSite=Strict; Path=/_qorweb\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    expected.trim(),
                    res.len(),
                    res
                );
                let _ = client.write_all(resp.as_bytes()).await;
                return Ok(());
            }
        }
        let res = r#"{"ok":false,"error":"unauthorized"}"#;
        let resp = format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            res.len(),
            res
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    if method == "POST" && path == "/_qorweb/api/logout" {
        let res = r#"{"ok":true}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: qorweb_admin=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/_qorweb\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            res.len(),
            res
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    if method == "GET" && (path == "/_qorweb/ui" || path == "/_qorweb/ui/") {
        let html = if authed {
            let sites = st.sites.read().await;
            studio::render_dashboard_html(&st.cfg.qorkv_addr, &sites)
        } else {
            studio::render_login_html().to_string()
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            html.len(),
            html
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    // All remaining /_qorweb/* endpoints (metrics & admin APIs) strictly require Zero-Trust auth!
    if !authed {
        let res = r#"{"ok":false,"error":"unauthorized","message":"Valid admin_token required"}"#;
        let resp = format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            res.len(),
            res
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    if method == "GET" && path == "/_qorweb/metrics" {
        let out = st.metrics.render_prometheus();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            out.len(),
            out
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    if method == "GET" && path == "/_qorweb/api/status" {
        let sites = st.sites.read().await;
        let payload = serde_json::json!({
            "ok": true,
            "qorkv": st.cfg.qorkv_addr,
            "sites_count": sites.len(),
            "metrics": {
                "requests_total": st.metrics.requests_total.load(Ordering::Relaxed),
                "fpc_hits": st.metrics.fpc_hits.load(Ordering::Relaxed),
                "fpc_misses": st.metrics.fpc_misses.load(Ordering::Relaxed),
                "hit_ratio_pct": st.metrics.hit_ratio_pct(),
                "waf_blocked": st.metrics.waf_blocked.load(Ordering::Relaxed),
                "rate_limited": st.metrics.rate_limited.load(Ordering::Relaxed),
                "ip_quarantined": st.metrics.ip_quarantined.load(Ordering::Relaxed),
            }
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    if method == "POST" && path == "/_qorweb/api/sites" {
        let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
        let domain = v
            .get("domain")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let engine = v.get("engine").and_then(|x| x.as_str()).unwrap_or("nginx");
        let upstream = v
            .get("upstream")
            .and_then(|x| x.as_str())
            .unwrap_or("http://127.0.0.1:8080")
            .trim()
            .to_string();
        let email = v
            .get("email")
            .and_then(|x| x.as_str())
            .unwrap_or("ops@example.com");
        if domain.is_empty() || domain.contains(' ') {
            let err = r#"{"ok":false,"error":"invalid_domain"}"#;
            let resp = format!("HTTP/1.1 422 Unprocessable Entity\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", err.len(), err);
            let _ = client.write_all(resp.as_bytes()).await;
            return Ok(());
        }
        let eng = match engine {
            "apache2" => BackendEngine::Apache2,
            "traefik" => BackendEngine::EdgeProxy,
            _ => BackendEngine::Nginx,
        };
        let site = SiteConfig {
            domain: domain.clone(),
            aliases: vec![format!("www.{domain}")],
            backend_engine: eng,
            upstream,
            document_root: Some(format!("/var/www/{domain}/public")),
            http3: v.get("http3").and_then(|x| x.as_bool()).unwrap_or(true),
            auto_ssl: v.get("auto_ssl").and_then(|x| x.as_bool()).unwrap_or(true),
            qorkv_fpc: v.get("qorkv_fpc").and_then(|x| x.as_bool()).unwrap_or(true),
            waf_headers: v
                .get("waf_headers")
                .and_then(|x| x.as_bool())
                .unwrap_or(true),
            tenant_prefix: Some(format!("{domain}:")),
        };
        let preview = match engine {
            "apache2" => generator::render_apache2_vhost(&site, &st.cfg.listen_addr),
            "traefik" => bootstrap::render_traefik_qorkv_compose(&domain, email),
            _ => generator::render_nginx_vhost(&site, &st.cfg.listen_addr),
        };
        st.sites.write().await.push(site);
        let payload = serde_json::json!({"ok": true, "domain": domain, "config_preview": preview})
            .to_string();
        let resp = format!(
            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    if method == "POST" && path == "/_qorweb/api/purge" {
        let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
        let tenant = v
            .get("tenant")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim();
        let payload = match st.bridge.epoch_bump(tenant).await {
            Ok(ep) => serde_json::json!({"ok": true, "tenant": tenant, "epoch": ep.unwrap_or_else(|| "1".into())}).to_string(),
            Err(e) => serde_json::json!({"ok": false, "error": e}).to_string(),
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    if method == "POST" && path == "/_qorweb/api/bootstrap-plan" {
        let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
        let domain = v.get("domain").and_then(|x| x.as_str()).map(str::to_string);
        let email = v.get("email").and_then(|x| x.as_str()).map(str::to_string);
        let web_engine = v
            .get("web_engine")
            .and_then(|x| x.as_str())
            .unwrap_or("nginx")
            .to_string();
        let php_version = v
            .get("php_version")
            .and_then(|x| x.as_str())
            .unwrap_or("8.3")
            .to_string();
        let waf = match v
            .get("waf")
            .and_then(|x| x.as_str())
            .unwrap_or("modsecurity-owasp")
        {
            "modsecurity-comodo" => WafProvider::ModsecurityComodo,
            "qorkv-edge-waf" => WafProvider::QorkvEdgeWaf,
            "none" => WafProvider::None,
            _ => WafProvider::ModsecurityOwasp,
        };
        let firewall = match v.get("firewall").and_then(|x| x.as_str()).unwrap_or("csf") {
            "ufw" => FirewallProvider::Ufw,
            "nftables" => FirewallProvider::Nftables,
            "none" => FirewallProvider::None,
            _ => FirewallProvider::Csf,
        };
        let ssl = match v.get("ssl").and_then(|x| x.as_str()).unwrap_or("certbot") {
            "acme-sh" => SslProvider::AcmeSh,
            "traefik-auto" => SslProvider::TraefikAuto,
            "none" => SslProvider::None,
            _ => SslProvider::Certbot,
        };
        let is_traefik = web_engine.eq_ignore_ascii_case("traefik");
        let spec = BootstrapSpec {
            profile: format!("custom-{web_engine}"),
            web_engine: web_engine.clone(),
            php_version: php_version.clone(),
            waf,
            firewall,
            fail2ban: v.get("fail2ban").and_then(|x| x.as_bool()).unwrap_or(true),
            crowdsec: v.get("crowdsec").and_then(|x| x.as_bool()).unwrap_or(true),
            docker: v.get("docker").and_then(|x| x.as_bool()).unwrap_or(true) || is_traefik,
            traefik: is_traefik,
            ssl,
            kernel_bbr_quic_tuning: v
                .get("kernel_bbr_quic_tuning")
                .and_then(|x| x.as_bool())
                .unwrap_or(true),
            domain: domain.clone(),
            acme_email: email.clone(),
        };
        let steps = bootstrap::build_bootstrap_plan(&spec);
        let mut rendered = format!(
            "# QorWeb v0.5.0 Profesyonel Kurulum Planı (Engine: {} | PHP: {} | WAF: {:?} | FW: {:?})\n\n",
            spec.web_engine, spec.php_version, spec.waf, spec.firewall
        );
        for (i, s) in steps.iter().enumerate() {
            rendered.push_str(&format!(
                "[{}/{}] {} — {}\n$ {}\n\n",
                i + 1,
                steps.len(),
                s.component,
                s.description,
                s.command
            ));
        }
        if spec.kernel_bbr_quic_tuning {
            rendered.push_str("# === /etc/sysctl.d/99-qorweb-net.conf ===\n");
            rendered.push_str(bootstrap::render_kernel_sysctl());
            if spec.web_engine.contains("nginx") {
                rendered.push_str("\n# === /etc/nginx/conf.d/99-qorweb-perf.conf ===\n");
                rendered.push_str(bootstrap::render_nginx_perf_conf());
            }
            if spec.php_version != "none" && !spec.php_version.is_empty() {
                rendered.push_str(&format!(
                    "\n# === /etc/php/{}/fpm/conf.d/99-qorweb-opcache.ini ===\n",
                    spec.php_version
                ));
                rendered.push_str(&bootstrap::render_php_opcache_ini(&spec.php_version));
            }
        }
        if spec.fail2ban {
            rendered.push_str("\n# === /etc/fail2ban/jail.d/qorweb.local ===\n");
            rendered.push_str(&security_stack::render_fail2ban_jail(
                &spec.web_engine,
                5,
                "30m",
            ));
        }
        if spec.traefik {
            rendered.push_str("\n# === /opt/qorweb/docker-compose.yml ===\n");
            rendered.push_str(&bootstrap::render_traefik_qorkv_compose(
                domain.as_deref().unwrap_or("shop.example.com"),
                email.as_deref().unwrap_or("ops@example.com"),
            ));
        }
        let payload = serde_json::json!({"ok": true, "rendered": rendered}).to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    if method == "GET" && path == "/_qorweb/api/waf" {
        let events = st.waf_log.recent(50);
        let payload = serde_json::json!({"ok": true, "events": events}).to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    if method == "POST" && path == "/_qorweb/api/ban" {
        let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
        let ip = v.get("ip").and_then(|x| x.as_str()).unwrap_or("").trim();
        let ttl = v.get("ttl_secs").and_then(|x| x.as_u64()).unwrap_or(1800);
        let payload = if ip.is_empty() {
            r#"{"ok":false,"error":"invalid_ip"}"#.to_string()
        } else {
            let _ = st.bridge.quarantine_ip(ip, "manual_admin_ban", ttl).await;
            st.waf_log
                .record(ip, "/_qorweb/api/ban", "MANUAL_BAN", "admin");
            st.metrics.ip_quarantined.fetch_add(1, Ordering::Relaxed);
            serde_json::json!({"ok": true, "ip": ip, "ttl_secs": ttl}).to_string()
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    if method == "POST" && path == "/_qorweb/api/unban" {
        let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
        let ip = v.get("ip").and_then(|x| x.as_str()).unwrap_or("").trim();
        let payload = if ip.is_empty() {
            r#"{"ok":false,"error":"invalid_ip"}"#.to_string()
        } else {
            let removed = st.bridge.unban_ip(ip).await.unwrap_or(false);
            st.waf_log
                .record(ip, "/_qorweb/api/unban", "UNBANNED", "admin");
            serde_json::json!({"ok": true, "ip": ip, "removed": removed}).to_string()
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    if method == "POST" && path == "/_qorweb/api/db-plan" {
        let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
        let engine = match v
            .get("engine")
            .and_then(|x| x.as_str())
            .unwrap_or("mariadb")
        {
            "mysql" => DbEngine::Mysql,
            "postgresql" | "postgres" => DbEngine::Postgresql,
            _ => DbEngine::Mariadb,
        };
        let spec = DbProvisionSpec {
            engine,
            db_name: v
                .get("db_name")
                .and_then(|x| x.as_str())
                .unwrap_or("shop_prod")
                .to_string(),
            db_user: v
                .get("db_user")
                .and_then(|x| x.as_str())
                .unwrap_or("shop_user")
                .to_string(),
            ram_gb: v.get("ram_gb").and_then(|x| x.as_u64()).unwrap_or(16) as u32,
            s3_bucket: v
                .get("s3_bucket")
                .and_then(|x| x.as_str())
                .map(str::to_string),
        };
        let rendered = database::render_db_provision_bundle(&spec);
        let payload = serde_json::json!({"ok": true, "rendered": rendered}).to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    if method == "POST" && path == "/_qorweb/api/autopilot" {
        let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
        let workload = v
            .get("workload")
            .and_then(|x| x.as_str())
            .unwrap_or("ecommerce");
        let domain = v.get("domain").and_then(|x| x.as_str()).map(str::to_string);
        let email = v.get("email").and_then(|x| x.as_str()).map(str::to_string);
        let host = autopilot::inspect_host();
        let dec = autopilot::decide_optimal_stack(host, workload, domain.clone(), email.clone());
        let steps = bootstrap::build_bootstrap_plan(&dec.bootstrap);
        let mut rendered = format!(
            "# QorWeb v0.7.0 BANA BIRAK (Auto-Pilot) Akıllı Teşhis & Kurulum Paketi\n# Sunucu: {} | {} vCPU | {} GiB RAM | Seviye: {}\n\n",
            dec.host.os_name, dec.host.cpu_cores, dec.host.ram_total_gb, dec.tier
        );
        for r in &dec.rationale {
            rendered.push_str(&format!("# ✓ {r}\n"));
        }
        rendered.push('\n');
        for (i, s) in steps.iter().enumerate() {
            rendered.push_str(&format!(
                "[{}/{}] {} — {}\n$ {}\n\n",
                i + 1,
                steps.len(),
                s.component,
                s.description,
                s.command
            ));
        }
        rendered.push_str("# === /etc/sysctl.d/99-qorweb-net.conf ===\n");
        rendered.push_str(bootstrap::render_kernel_sysctl());
        if dec.bootstrap.php_version != "none" {
            rendered.push_str(&format!(
                "\n# === /etc/php/{}/fpm/conf.d/99-qorweb-opcache.ini ===\n",
                dec.bootstrap.php_version
            ));
            rendered.push_str(&bootstrap::render_php_opcache_ini(
                &dec.bootstrap.php_version,
            ));
        }
        let db_bundle = database::render_db_provision_bundle(&DbProvisionSpec {
            engine: dec.recommended_db,
            db_name: "app_prod".into(),
            db_user: "app_user".into(),
            ram_gb: dec.recommended_db_ram_gb,
            s3_bucket: Some("s3://qorweb-backups/db".into()),
        });
        rendered.push('\n');
        rendered.push_str(&db_bundle);

        let payload = serde_json::json!({
            "ok": true,
            "decision": dec,
            "rendered": rendered
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    let nf = r#"{"ok":false,"error":"not_found"}"#;
    let resp = format!("HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", nf.len(), nf);
    let _ = client.write_all(resp.as_bytes()).await;
    Ok(())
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

    #[test]
    fn detects_sse_websocket_and_ai_streaming_bypass() {
        assert!(is_streaming_request("/api/chat", "text/event-stream", ""));
        assert!(is_streaming_request("/live", "", "websocket"));
        assert!(is_streaming_request(
            "/api/v1/ai/stream",
            "application/json",
            ""
        ));
        assert!(is_streaming_request("/notifications/sse", "*/*", ""));
        assert!(!is_streaming_request(
            "/products/winter-boots",
            "text/html",
            ""
        ));
    }
}
