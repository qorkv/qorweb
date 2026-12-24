#![forbid(unsafe_code)]

//! Async QorKV-Native Edge Reverse Proxy & Zero-PHP Full-Page Cache (`qorweb serve`).
//!
//! Pipeline per incoming HTTP request:
//! 1. Built-in liveness check (`GET /_qorweb/health`)
//! 2. Edge WAF / DDoS rate limit via QorKV `QOR.RATELIMIT` (returns 429 on abuse)
//! 3. Zero-PHP FPC lookup in QorKV for safe GET requests without session cookies (`X-QorWeb-Cache: HIT`)
//! 4. Transparent upstream TCP proxy on MISS + automatic FPC fill (`X-QorWeb-Cache: MISS`)

use crate::config::QorWebConfig;
use crate::qorkv_bridge::QorKvBridge;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub async fn run_edge_proxy(cfg: QorWebConfig) -> Result<(), String> {
    let listener = TcpListener::bind(&cfg.listen_addr)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", cfg.listen_addr))?;
    println!(
        "QorWeb Edge Proxy listening on {} (QorKV={}, FPC TTL={}s, RL={}/min)",
        cfg.listen_addr, cfg.qorkv_addr, cfg.fpc_ttl_seconds, cfg.rate_limit_per_min
    );

    let shared = Arc::new(cfg);
    loop {
        let (socket, peer) = listener
            .accept()
            .await
            .map_err(|e| format!("accept error: {e}"))?;
        let cfg_clone = Arc::clone(&shared);
        let peer_ip = peer.ip().to_string();
        tokio::spawn(async move {
            let _ = handle_connection(socket, peer_ip, cfg_clone).await;
        });
    }
}

async fn handle_connection(
    mut client: TcpStream,
    peer_ip: String,
    cfg: Arc<QorWebConfig>,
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

    if method == "GET" && path == "/_qorweb/health" {
        let body = r#"{"ok":true,"service":"qorweb"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    // 0. Built-in Edge WAF Signature Guard (path traversal, XSS, SQLi probes)
    if is_malicious_request(path) {
        let body = "Access Denied";
        let resp = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nX-QorWeb-WAF: BLOCKED\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return Ok(());
    }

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

    let bridge = QorKvBridge::new(&cfg.qorkv_addr, cfg.qorkv_auth.clone());

    // 1. Edge WAF Rate Limit via QorKV (fail-open only if QorKV unreachable)
    if cfg.rate_limit_per_min > 0 {
        if let Ok(false) = bridge
            .allow_rate_limit(&client_ip, cfg.rate_limit_per_min)
            .await
        {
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

    // 2. Zero-PHP FPC HIT from QorKV
    if cacheable {
        if let Ok(Some(cached_html)) = bridge.fpc_get(&cache_key).await {
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: SAMEORIGIN\r\nReferrer-Policy: strict-origin-when-cross-origin\r\nX-QorWeb-Cache: HIT\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                cached_html.len(),
                cached_html
            );
            let _ = client.write_all(resp.as_bytes()).await;
            return Ok(());
        }
    }

    // 3. Resolve upstream target
    let upstream_url = if !origin_header.is_empty() {
        origin_header
    } else {
        cfg.sites
            .iter()
            .find(|s| s.domain.eq_ignore_ascii_case(&host))
            .map(|s| s.upstream.clone())
            .or_else(|| cfg.sites.first().map(|s| s.upstream.clone()))
            .unwrap_or_else(|| "http://127.0.0.1:8080".into())
    };
    let upstream_addr = upstream_url
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or("127.0.0.1:8080");

    let mut upstream = match TcpStream::connect(upstream_addr).await {
        Ok(s) => s,
        Err(_) => {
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

    // 4. Populate QorKV FPC on HTTP/1.0 or HTTP/1.1 200 OK HTML responses
    let is_http_200 =
        resp_buf.starts_with(b"HTTP/1.1 200") || resp_buf.starts_with(b"HTTP/1.0 200");
    if cacheable && is_http_200 {
        if let Some(split_idx) = find_header_end(&resp_buf) {
            let body_slice = &resp_buf[split_idx + 4..];
            if !body_slice.is_empty() && body_slice.len() <= 2 * 1024 * 1024 {
                if let Ok(body_text) = std::str::from_utf8(body_slice) {
                    let _ = bridge
                        .fpc_set(&cache_key, body_text, cfg.fpc_ttl_seconds)
                        .await;
                }
            }
        }
    }

    let _ = client.write_all(&resp_buf).await;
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

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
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
}
