# QorWeb (QorEdge) — QorKV-Native HTTP/3 Edge FPC Proxy & 1-Command Nginx/Apache2 Controller

**QorWeb** is a standalone, `#![forbid(unsafe_code)]` Rust companion project to **QorKV** designed to deliver:

1. **1-Command 100%-Configured Nginx & Apache2 Sites:** Automatically generates hardened HTTP/3 (QUIC) + HTTP/2 + TLS 1.3 + Let's Encrypt ACME SSL + Zero-Trust WAF security header virtual hosts.
2. **Native QorKV Edge Communication:** Connects directly to QorKV (`:6381`) for sub-millisecond Zero-PHP Full-Page Cache (`GET`/`SET`), edge DDoS/WAF throttling (`QOR.RATELIMIT`), and instant `O(1)` tenant cache invalidation (`QOR.EPOCH.BUMP`).

## Quick Examples

```bash
# 1. Generate a 100%-ready HTTP/3 + TLS 1.3 + ACME SSL + QorKV FPC Nginx config
qorweb site-add --domain shop.example.com --engine nginx --upstream http://127.0.0.1:8080

# 2. Generate a 100%-ready HTTP/2 + TLS 1.3 + ACME SSL + QorKV FPC Apache2 config
qorweb site-add --domain shop.example.com --engine apache2 --upstream http://127.0.0.1:8080

# 3. Verify live QorKV connection
qorweb check --qorkv 127.0.0.1:6381

# 4. Instantly invalidate a tenant's Full-Page Cache in O(1)
qorweb purge shop.example.com --qorkv 127.0.0.1:6381
```
