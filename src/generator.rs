#![forbid(unsafe_code)]

//! Hardened 1-Command Nginx & Apache2 Configuration Generator with:
//! - HTTP/3 (QUIC) + HTTP/2 + TLS 1.3
//! - Let's Encrypt / ACME HTTP-01 challenge location
//! - Zero-Trust Security Headers (HSTS, CSP-safe nosniff, X-Frame-Options, Referrer-Policy)
//! - Native QorKV Edge FPC upstream routing

use crate::config::SiteConfig;

/// Generates a production-ready Nginx server block with HTTP/3 (QUIC), TLS 1.3,
/// ACME SSL challenge, Zero-Trust security headers, and QorWeb/QorKV FPC proxy support.
pub fn render_nginx_vhost(site: &SiteConfig, edge_listen: &str) -> String {
    let mut names = vec![site.domain.clone()];
    names.extend(site.aliases.iter().cloned());
    let server_names = names.join(" ");
    let proxy_target = if site.qorkv_fpc {
        format!("http://{edge_listen}")
    } else {
        site.upstream.clone()
    };

    let quic_lines = if site.http3 {
        "    listen 443 quic;\n    listen [::]:443 quic;\n    add_header Alt-Svc 'h3=\":443\"; ma=86400' always;\n"
    } else {
        ""
    };

    let waf_lines = if site.waf_headers {
        "    add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;\n    add_header X-Content-Type-Options \"nosniff\" always;\n    add_header X-Frame-Options \"SAMEORIGIN\" always;\n    add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n    add_header X-Powered-By \"QorWeb\" always;\n    server_tokens off;\n"
    } else {
        ""
    };

    let ssl_block = if site.auto_ssl {
        format!(
            "    ssl_certificate /etc/letsencrypt/live/{d}/fullchain.pem;\n    ssl_certificate_key /etc/letsencrypt/live/{d}/privkey.pem;\n    ssl_protocols TLSv1.3 TLSv1.2;\n    ssl_prefer_server_ciphers off;\n    ssl_session_cache shared:QorWebSSL:10m;\n    ssl_session_timeout 1d;\n",
            d = site.domain
        )
    } else {
        String::new()
    };

    format!(
        r#"# Managed by QorWeb (https://qorkv.com) — DO NOT EDIT MANUALLY
server {{
    listen 80;
    listen [::]:80;
    server_name {server_names};

    location ^~ /.well-known/acme-challenge/ {{
        root /var/www/letsencrypt;
        default_type "text/plain";
        allow all;
    }}

    location / {{
        return 301 https://{domain}$request_uri;
    }}
}}

server {{
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
{quic_lines}    server_name {server_names};

{ssl_block}{waf_lines}
    location ^~ /.well-known/acme-challenge/ {{
        root /var/www/letsencrypt;
        allow all;
    }}

    location / {{
        proxy_pass {proxy_target};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-QorWeb-Origin "{upstream}";
        proxy_connect_timeout 5s;
        proxy_read_timeout 30s;
    }}
}}
"#,
        server_names = server_names,
        domain = site.domain,
        quic_lines = quic_lines,
        ssl_block = ssl_block,
        waf_lines = waf_lines,
        proxy_target = proxy_target,
        upstream = site.upstream,
    )
}

/// Generates a production-ready Apache2 VirtualHost with HTTP/2, TLS 1.3,
/// ACME SSL challenge, Zero-Trust security headers, and QorWeb/QorKV FPC proxy support.
pub fn render_apache2_vhost(site: &SiteConfig, edge_listen: &str) -> String {
    let aliases = if site.aliases.is_empty() {
        String::new()
    } else {
        format!("    ServerAlias {}\n", site.aliases.join(" "))
    };
    let doc_root = site.document_root.as_deref().unwrap_or("/var/www/html");
    let proxy_target = if site.qorkv_fpc {
        format!("http://{edge_listen}/")
    } else {
        format!("{}/", site.upstream.trim_end_matches('/'))
    };
    let waf_headers = if site.waf_headers {
        r#"    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "SAMEORIGIN"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
    Header always unset X-Powered-By
"#
    } else {
        ""
    };
    let h3_header = if site.http3 {
        "    Header always set Alt-Svc 'h3=\":443\"; ma=86400'\n"
    } else {
        ""
    };

    format!(
        r#"# Managed by QorWeb (https://qorkv.com) — DO NOT EDIT MANUALLY
<VirtualHost *:80>
    ServerName {domain}
{aliases}    Alias /.well-known/acme-challenge/ /var/www/letsencrypt/.well-known/acme-challenge/
    RewriteEngine On
    RewriteCond %{{REQUEST_URI}} !^/\.well-known/acme-challenge/
    RewriteRule ^ https://%{{HTTP_HOST}}%{{REQUEST_URI}} [L,R=301]
</VirtualHost>

<VirtualHost *:443>
    ServerName {domain}
{aliases}    DocumentRoot {doc_root}
    Protocols h2 http/1.1

    SSLEngine on
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCertificateFile /etc/letsencrypt/live/{domain}/fullchain.pem
    SSLCertificateKeyFile /etc/letsencrypt/live/{domain}/privkey.pem
{h3_header}{waf_headers}
    ProxyPreserveHost On
    RequestHeader set X-Forwarded-Proto "https"
    RequestHeader set X-QorWeb-Origin "{upstream}"
    ProxyPass /.well-known/acme-challenge/ !
    ProxyPass / {proxy_target}
    ProxyPassReverse / {proxy_target}
</VirtualHost>
"#,
        domain = site.domain,
        aliases = aliases,
        doc_root = doc_root,
        h3_header = h3_header,
        waf_headers = waf_headers,
        upstream = site.upstream,
        proxy_target = proxy_target,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BackendEngine;

    #[test]
    fn generates_http3_nginx_and_apache_vhosts() {
        let site = SiteConfig {
            domain: "shop.example.com".into(),
            aliases: vec!["www.shop.example.com".into()],
            backend_engine: BackendEngine::Nginx,
            upstream: "http://127.0.0.1:8080".into(),
            document_root: Some("/var/www/shop".into()),
            http3: true,
            auto_ssl: true,
            qorkv_fpc: true,
            waf_headers: true,
            tenant_prefix: Some("shop:".into()),
        };

        let nginx = render_nginx_vhost(&site, "127.0.0.1:8088");
        assert!(nginx.contains("listen 443 quic;"));
        assert!(nginx.contains("Alt-Svc 'h3=\":443\""));
        assert!(nginx.contains("proxy_pass http://127.0.0.1:8088;"));
        assert!(nginx.contains("ssl_protocols TLSv1.3 TLSv1.2;"));

        let apache = render_apache2_vhost(&site, "127.0.0.1:8088");
        assert!(apache.contains("Protocols h2 http/1.1"));
        assert!(apache.contains("SSLProtocol -all +TLSv1.2 +TLSv1.3"));
        assert!(apache.contains("ProxyPass / http://127.0.0.1:8088/"));
    }
}
