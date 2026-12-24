# QorWeb — Competitor & Academic Architecture Analysis

## 1. Competitor Comparison Matrix

| Feature | QorWeb (Rust + QorKV) | Nginx Proxy Manager | Traefik v3 | Caddy v2 | Coolify / aaPanel |
|---|---|---|---|---|---|
| **Memory-Safe Binary (`#![forbid(unsafe_code)]`)** | ✅ ~4 MB Rust | ❌ Node.js + OpenResty | ⚠️ Go | ⚠️ Go | ❌ PHP/Laravel/Docker |
| **Native Sub-ms Full-Page Cache (QorKV FPC)** | ✅ `< 0.7 ms` + `O(1)` Epoch Purge | ❌ Manual config | ❌ Plugin only | ❌ Plugin only | ❌ Manual Redis/Varnish |
| **1-Command Nginx/Apache2 HTTP/3 + TLS 1.3 Generator** | ✅ Both Nginx & Apache2 | ⚠️ Nginx only | ❌ Replaces Nginx | ❌ Replaces Nginx | ⚠️ Panel-locked |
| **Modular Security Stack (ModSec OWASP/Comodo + CSF/UFW + Fail2Ban + CrowdSec)** | ✅ Built-in orchestrator | ❌ None | ⚠️ CrowdSec plugin | ❌ None | ⚠️ Partial (paid plugins) |
| **Docker + Traefik Auto-SSL Bootstrap** | ✅ `qorweb bootstrap` | ⚠️ Docker only | ✅ Native | ✅ Native | ✅ Heavy control plane |
| **Kernel BBR + HTTP/3 QUIC UDP Buffer Tuning** | ✅ `99-qorweb-net.conf` | ❌ None | ❌ None | ❌ None | ❌ None |

## 2. Academic & Systems Foundations Applied in QorWeb

1. **QUIC / HTTP/3 Transport Optimization (RFC 9000 & Google BBR, ACM Queue 2016):**
   - Eliminates TCP Head-of-Line (HoL) blocking on mobile/lossy networks via UDP/443 QUIC (`listen 443 quic; Alt-Svc: h3=":443"`).
   - Pairs BBR congestion control (`net.ipv4.tcp_congestion_control = bbr`) with `7.5 MiB` UDP socket buffers (`rmem_max`/`wmem_max`) so QUIC bursts do not drop packets under high concurrency.
2. **Zero-PHP Edge Caching with O(1) Epoch Invalidation:**
   - Instead of expensive wildcard `KEYS *` / `SCAN` purges on catalog updates, QorWeb integrates with QorKV's `QOR.EPOCH.BUMP` to invalidate an entire tenant's FPC tree in `O(1)` time.
3. **Defense-in-Depth Multi-Layer WAF & Collaborative IPS:**
   - Combines L3/L4 kernel packet filtering (`CSF` / `UFW` / `nftables`), L7 signature inspection (`ModSecurity v3 + OWASP CRS v4` or `Comodo CWAF`), shared-state sliding-window rate limiting (`QorKV QOR.RATELIMIT`), and collaborative threat intelligence (`Fail2Ban` + `CrowdSec`).
