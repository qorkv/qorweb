#![forbid(unsafe_code)]

//! Lightweight, zero-unsafe async RESP2 client for QorWeb <-> QorKV native communication
//! (Zero-PHP Full-Page Cache, `QOR.RATELIMIT` Edge WAF, and `QOR.EPOCH.BUMP` instant purge).

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

pub struct QorKvBridge {
    addr: String,
    auth: Option<String>,
}

impl QorKvBridge {
    pub fn new(addr: impl Into<String>, auth: Option<String>) -> Self {
        Self {
            addr: addr.into(),
            auth,
        }
    }

    async fn send_cmd(&self, parts: &[&str]) -> Result<Option<String>, String> {
        let stream = TcpStream::connect(&self.addr)
            .await
            .map_err(|e| format!("QorKV connect error ({}): {e}", self.addr))?;
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);

        if let Some(ref auth) = self.auth {
            let auth_parts: Vec<&str> = auth.split_whitespace().collect();
            if auth_parts.len() == 2 {
                write_resp(&mut w, &["AUTH", auth_parts[0], auth_parts[1]]).await?;
            } else {
                write_resp(&mut w, &["AUTH", auth.as_str()]).await?;
            }
            let _ = read_resp(&mut reader).await?;
        }

        write_resp(&mut w, parts).await?;
        read_resp(&mut reader).await
    }

    pub async fn ping(&self) -> Result<bool, String> {
        Ok(self.send_cmd(&["PING"]).await?.as_deref() == Some("PONG"))
    }

    pub async fn fpc_get(&self, key: &str) -> Result<Option<String>, String> {
        self.send_cmd(&["GET", key]).await
    }

    pub async fn fpc_set(&self, key: &str, html: &str, ttl_secs: u64) -> Result<(), String> {
        let ttl = ttl_secs.to_string();
        let _ = self.send_cmd(&["SET", key, html, "EX", &ttl]).await?;
        Ok(())
    }

    pub async fn epoch_bump(&self, tenant_tag: &str) -> Result<Option<String>, String> {
        self.send_cmd(&["QOR.EPOCH.BUMP", tenant_tag]).await
    }

    pub async fn allow_rate_limit(&self, ip: &str, max_per_min: u64) -> Result<bool, String> {
        let key = format!("qorweb:rl:{ip}");
        let limit = max_per_min.to_string();
        let resp = self
            .send_cmd(&["QOR.RATELIMIT", &key, &limit, "60000"])
            .await?;
        Ok(resp.as_deref().map(|s| s.starts_with('1')).unwrap_or(true))
    }
}

async fn write_resp<W: AsyncWriteExt + Unpin>(w: &mut W, parts: &[&str]) -> Result<(), String> {
    let mut buf = format!("*{}\r\n", parts.len());
    for p in parts {
        buf.push_str(&format!("${}\r\n{}\r\n", p.len(), p));
    }
    w.write_all(buf.as_bytes())
        .await
        .map_err(|e| format!("QorKV write error: {e}"))?;
    w.flush()
        .await
        .map_err(|e| format!("QorKV flush error: {e}"))
}

async fn read_resp<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> Result<Option<String>, String> {
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .await
        .map_err(|e| format!("QorKV read error: {e}"))?;
    if n == 0 {
        return Ok(None);
    }
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
    if let Some(rest) = trimmed.strip_prefix('+') {
        return Ok(Some(rest.to_string()));
    }
    if let Some(rest) = trimmed.strip_prefix(':') {
        return Ok(Some(rest.to_string()));
    }
    if let Some(rest) = trimmed.strip_prefix('-') {
        return Err(rest.to_string());
    }
    if let Some(len_str) = trimmed.strip_prefix('$') {
        let len: isize = len_str.parse().unwrap_or(-1);
        if len < 0 {
            return Ok(None);
        }
        let mut buf = vec![0u8; len as usize + 2];
        reader
            .read_exact(&mut buf)
            .await
            .map_err(|e| format!("QorKV bulk read error: {e}"))?;
        buf.truncate(len as usize);
        return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
    }
    if let Some(count_str) = trimmed.strip_prefix('*') {
        let count: isize = count_str.parse().unwrap_or(0);
        if count <= 0 {
            return Ok(None);
        }
        let first = Box::pin(read_resp(reader)).await?;
        for _ in 1..count {
            let _ = Box::pin(read_resp(reader)).await?;
        }
        return Ok(first);
    }
    Ok(Some(trimmed.to_string()))
}
