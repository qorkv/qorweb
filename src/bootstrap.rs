#![forbid(unsafe_code)]

//! Automated Linux Server Bootstrap & Kernel Tuning Engine for QorWeb.
//!
//! Supports selectable server profiles (`ecommerce-high-scale`, `docker-traefik-edge`,
//! `classic-nginx-php`, `classic-apache-php`, `minimal-api`) and provisions:
//! - Docker Engine + Docker Compose v2 (official apt repository)
//! - Nginx (HTTP/3 QUIC) | Apache2 (HTTP/2) | Traefik v3 (Docker-native HTTP/3 + Auto-SSL)
//! - ModSecurity v3 + OWASP CRS v4 | Comodo WAF | QorKV Edge WAF
//! - CSF | UFW | nftables + Fail2Ban + CrowdSec (collaborative IPS)
//! - Certbot / acme.sh SSL automation
//! - Academic Linux kernel network tuning (TCP BBR, TFO, HTTP/3 QUIC UDP buffers)

use crate::security_stack::{
    build_debian_stack_plan, FirewallProvider, SecurityStackSpec, StackStep, WafProvider,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum SslProvider {
    Certbot,
    AcmeSh,
    TraefikAuto,
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapSpec {
    pub profile: String,
    pub web_engine: String,
    pub php_version: String,
    pub waf: WafProvider,
    pub firewall: FirewallProvider,
    pub fail2ban: bool,
    pub crowdsec: bool,
    pub docker: bool,
    pub traefik: bool,
    pub ssl: SslProvider,
    pub kernel_bbr_quic_tuning: bool,
    pub domain: Option<String>,
    pub acme_email: Option<String>,
}

impl BootstrapSpec {
    pub fn from_profile(profile: &str, domain: Option<String>, acme_email: Option<String>) -> Self {
        match profile.to_lowercase().as_str() {
            "docker-traefik-edge" | "traefik" => Self {
                profile: "docker-traefik-edge".into(),
                web_engine: "traefik".into(),
                php_version: "none".into(),
                waf: WafProvider::QorkvEdgeWaf,
                firewall: FirewallProvider::Ufw,
                fail2ban: true,
                crowdsec: true,
                docker: true,
                traefik: true,
                ssl: SslProvider::TraefikAuto,
                kernel_bbr_quic_tuning: true,
                domain,
                acme_email,
            },
            "classic-apache-php" | "apache2" => Self {
                profile: "classic-apache-php".into(),
                web_engine: "apache2".into(),
                php_version: "8.3".into(),
                waf: WafProvider::ModsecurityComodo,
                firewall: FirewallProvider::Csf,
                fail2ban: true,
                crowdsec: false,
                docker: false,
                traefik: false,
                ssl: SslProvider::Certbot,
                kernel_bbr_quic_tuning: true,
                domain,
                acme_email,
            },
            _ => Self {
                profile: "ecommerce-high-scale".into(),
                web_engine: "nginx".into(),
                php_version: "8.3".into(),
                waf: WafProvider::ModsecurityOwasp,
                firewall: FirewallProvider::Csf,
                fail2ban: true,
                crowdsec: true,
                docker: true,
                traefik: false,
                ssl: SslProvider::Certbot,
                kernel_bbr_quic_tuning: true,
                domain,
                acme_email,
            },
        }
    }
}

/// Renders `/etc/php/{ver}/fpm/conf.d/99-qorweb-opcache.ini` with hardened OPcache JIT 1255.
pub fn render_php_opcache_ini(php_ver: &str) -> String {
    format!(
        r#"; Managed by QorWeb v0.5.0 — Hardened PHP {php_ver} OPcache JIT & Security Profile
expose_php = Off
memory_limit = 512M
max_execution_time = 60
upload_max_filesize = 64M
post_max_size = 64M
realpath_cache_size = 4096K
realpath_cache_ttl = 600
disable_functions = exec,passthru,shell_exec,system,proc_open,popen,show_source

[opcache]
opcache.enable = 1
opcache.enable_cli = 0
opcache.memory_consumption = 256
opcache.interned_strings_buffer = 32
opcache.max_accelerated_files = 20000
opcache.validate_timestamps = 1
opcache.revalidate_freq = 2
opcache.jit = 1255
opcache.jit_buffer_size = 128M
"#
    )
}

/// Renders `/etc/nginx/conf.d/99-qorweb-perf.conf` for HTTP/3 QUIC, worker epoll, open_file_cache & gzip.
pub fn render_nginx_perf_conf() -> &'static str {
    r#"# Managed by QorWeb v0.5.0 — High-Scale Nginx Performance & Hardening
server_tokens off;
keepalive_timeout 30;
keepalive_requests 10000;
sendfile on;
tcp_nopush on;
tcp_nodelay on;
open_file_cache max=10000 inactive=30s;
open_file_cache_valid 60s;
open_file_cache_min_uses 2;
gzip on;
gzip_comp_level 5;
gzip_min_length 512;
gzip_vary on;
gzip_types text/plain text/css application/json application/javascript text/xml application/xml image/svg+xml;
"#
}

/// Renders `/etc/sysctl.d/99-qorweb-net.conf` for high-throughput HTTP/3 (QUIC) + TCP BBR.
pub fn render_kernel_sysctl() -> &'static str {
    r#"# Managed by QorWeb — High-Scale HTTP/3 (QUIC) & TCP BBR Kernel Tuning
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_fastopen = 3
net.core.somaxconn = 65535
net.core.netdev_max_backlog = 16384
# QUIC / HTTP/3 UDP socket buffer headroom (7.5 MiB)
net.core.rmem_max = 7500000
net.core.wmem_max = 7500000
net.ipv4.tcp_tw_reuse = 1
net.ipv4.ip_local_port_range = 10240 65535
"#
}

/// Renders a production-ready Docker Compose stack for Traefik v3 (HTTP/3 + Auto ACME SSL)
/// paired with QorKV v2.1.0 on an isolated internal bridge network.
pub fn render_traefik_qorkv_compose(domain: &str, acme_email: &str) -> String {
    format!(
        r#"# Managed by QorWeb — Docker Traefik v3 (HTTP/3 + Auto-SSL) + QorKV v2.1.0
services:
  traefik:
    image: traefik:v3.3
    container_name: qorweb-traefik
    restart: unless-stopped
    command:
      - "--providers.docker=true"
      - "--providers.docker.exposedbydefault=false"
      - "--entrypoints.web.address=:80"
      - "--entrypoints.web.http.redirections.entrypoint.to=websecure"
      - "--entrypoints.web.http.redirections.entrypoint.scheme=https"
      - "--entrypoints.websecure.address=:443"
      - "--entrypoints.websecure.http3=true"
      - "--certificatesresolvers.le.acme.tlschallenge=true"
      - "--certificatesresolvers.le.acme.email={acme_email}"
      - "--certificatesresolvers.le.acme.storage=/letsencrypt/acme.json"
    ports:
      - "80:80"
      - "443:443/tcp"
      - "443:443/udp"
    volumes:
      - "/var/run/docker.sock:/var/run/docker.sock:ro"
      - "./letsencrypt:/letsencrypt"
    networks:
      - qorweb-edge

  qorkv:
    image: qorkv/qorkv:2.1.0
    container_name: qorweb-qorkv
    restart: unless-stopped
    ports:
      - "127.0.0.1:6381:6381"
      - "127.0.0.1:9121:9121"
    volumes:
      - "qorkv_data:/var/lib/qorkv"
    networks:
      - qorweb-edge

  app:
    image: nginx:alpine
    container_name: qorweb-origin
    restart: unless-stopped
    labels:
      - "traefik.enable=true"
      - "traefik.http.routers.site.rule=Host(`{domain}`)"
      - "traefik.http.routers.site.entrypoints=websecure"
      - "traefik.http.routers.site.tls.certresolver=le"
      - "traefik.http.middlewares.sec.headers.stsSeconds=31536000"
      - "traefik.http.middlewares.sec.headers.contentTypeNosniff=true"
      - "traefik.http.middlewares.sec.headers.frameDeny=false"
      - "traefik.http.routers.site.middlewares=sec@docker"
    networks:
      - qorweb-edge

volumes:
  qorkv_data:

networks:
  qorweb-edge:
    driver: bridge
"#
    )
}

/// Generates a full end-to-end automated Linux server bootstrap plan.
pub fn build_bootstrap_plan(spec: &BootstrapSpec) -> Vec<StackStep> {
    let mut steps = Vec::new();

    // 1. Kernel network tuning (BBR + HTTP/3 UDP buffers)
    if spec.kernel_bbr_quic_tuning {
        steps.push(StackStep {
            component: "kernel-sysctl".into(),
            description: "Enable TCP BBR, Fast Open, and 7.5 MiB HTTP/3 QUIC UDP buffers".into(),
            command: "sysctl -p /etc/sysctl.d/99-qorweb-net.conf".into(),
        });
    }

    // 2. Docker Engine + Compose v2
    if spec.docker {
        steps.push(StackStep {
            component: "docker-engine".into(),
            description: "Install Docker Engine & Compose v2 from official Docker repository"
                .into(),
            command: "curl -fsSL https://get.docker.com | sh && systemctl enable --now docker"
                .into(),
        });
    }

    // 2.5 PHP-FPM + OPcache JIT installation (Ondrej PPA on Ubuntu/Debian; supports 8.2 / 8.3 / 8.4 / 8.5 / 8.6 & multi)
    let php_v = spec.php_version.trim().to_ascii_lowercase();
    if !php_v.is_empty() && php_v != "none" {
        let versions: Vec<&str> = if php_v.contains('+') {
            php_v.split('+').filter(|s| !s.is_empty()).collect()
        } else if php_v == "multi" {
            vec!["8.3", "8.4", "8.5"]
        } else {
            vec![php_v.as_str()]
        };
        let mut pkgs = Vec::new();
        for v in &versions {
            pkgs.push(format!(
                "php{v}-fpm php{v}-cli php{v}-mysql php{v}-mbstring php{v}-xml php{v}-curl php{v}-zip php{v}-gd php{v}-bcmath php{v}-intl php{v}-opcache"
            ));
        }
        steps.push(StackStep {
            component: format!("php-{php_v}-fpm"),
            description: format!("Install PHP {php_v} FPM + production extensions & enable OPcache JIT 1255"),
            command: format!(
                "apt-get install -y software-properties-common && add-apt-repository -y ppa:ondrej/php && apt-get update && apt-get install -y {}",
                pkgs.join(" ")
            ),
        });
    }

    // 3. Base Web + WAF + Firewall + Fail2Ban (unless pure Traefik Docker mode)
    if spec.web_engine.eq_ignore_ascii_case("nginx+apache2") {
        let base_ng = SecurityStackSpec {
            web_engine: "nginx".into(),
            waf: spec.waf,
            firewall: spec.firewall,
            fail2ban: spec.fail2ban,
            http3_udp_443: true,
            auto_ssl_acme: matches!(spec.ssl, SslProvider::Certbot | SslProvider::AcmeSh),
        };
        steps.extend(build_debian_stack_plan(&base_ng));
        steps.push(StackStep {
            component: "apache2-backend".into(),
            description: "Install Apache2 MPM Event backend behind Nginx HTTP/3 reverse proxy (127.0.0.1:8080)".into(),
            command: "apt-get install -y apache2 && a2dismod mpm_prefork 2>/dev/null || true; a2enmod mpm_event headers rewrite proxy_fcgi setenvif".into(),
        });
    } else if !spec.traefik {
        let base = SecurityStackSpec {
            web_engine: spec.web_engine.clone(),
            waf: spec.waf,
            firewall: spec.firewall,
            fail2ban: spec.fail2ban,
            http3_udp_443: true,
            auto_ssl_acme: matches!(spec.ssl, SslProvider::Certbot | SslProvider::AcmeSh),
        };
        steps.extend(build_debian_stack_plan(&base));
    } else {
        steps.push(StackStep {
            component: "traefik-docker-stack".into(),
            description: "Deploy Traefik v3 (HTTP/3 + Automatic Let's Encrypt SSL) + QorKV v2.1.0 stack".into(),
            command: "mkdir -p /opt/qorweb/letsencrypt && touch /opt/qorweb/letsencrypt/acme.json && chmod 600 /opt/qorweb/letsencrypt/acme.json && docker compose -f /opt/qorweb/docker-compose.yml up -d".into(),
        });
        // Still apply firewall + fail2ban in Traefik mode
        let fw_only = SecurityStackSpec {
            web_engine: "nginx".into(),
            waf: WafProvider::None,
            firewall: spec.firewall,
            fail2ban: spec.fail2ban,
            http3_udp_443: true,
            auto_ssl_acme: false,
        };
        for s in build_debian_stack_plan(&fw_only) {
            if s.component != "nginx" {
                steps.push(s);
            }
        }
    }

    // 4. CrowdSec Collaborative IPS
    if spec.crowdsec {
        steps.push(StackStep {
            component: "crowdsec-ips".into(),
            description: "Install CrowdSec collaborative threat intelligence & firewall bouncer".into(),
            command: "curl -s https://install.crowdsec.net | sudo sh && apt-get install -y crowdsec crowdsec-firewall-bouncer-iptables".into(),
        });
    }

    // 5. Direct SSL Certificate Issuance (Certbot or acme.sh) when domain + email provided
    if let (Some(dom), Some(email)) = (spec.domain.as_deref(), spec.acme_email.as_deref()) {
        match spec.ssl {
            SslProvider::Certbot => {
                steps.push(StackStep {
                    component: "certbot-issue".into(),
                    description: format!("Issue Let's Encrypt TLS 1.3 certificate for {dom} with auto-renewal"),
                    command: format!(
                        "certbot certonly --webroot -w /var/www/letsencrypt -d {dom} --email {email} --agree-tos --non-interactive"
                    ),
                });
            }
            SslProvider::AcmeSh => {
                steps.push(StackStep {
                    component: "acmesh-issue".into(),
                    description: format!("Install acme.sh and issue ZeroSSL/LE certificate for {dom}"),
                    command: format!(
                        "curl https://get.acme.sh | sh -s email={email} && ~/.acme.sh/acme.sh --issue -d {dom} -w /var/www/letsencrypt"
                    ),
                });
            }
            SslProvider::TraefikAuto | SslProvider::None => {}
        }
    }

    steps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_docker_traefik_edge_bootstrap_plan() {
        let spec = BootstrapSpec::from_profile(
            "docker-traefik-edge",
            Some("shop.example.com".into()),
            Some("ops@example.com".into()),
        );
        let plan = build_bootstrap_plan(&spec);
        let names: Vec<&str> = plan.iter().map(|s| s.component.as_str()).collect();
        assert!(names.contains(&"kernel-sysctl"));
        assert!(names.contains(&"docker-engine"));
        assert!(names.contains(&"traefik-docker-stack"));
        assert!(names.contains(&"crowdsec-ips"));
        assert!(names.contains(&"fail2ban"));

        let compose = render_traefik_qorkv_compose("shop.example.com", "ops@example.com");
        assert!(compose.contains("entrypoints.websecure.http3=true"));
        assert!(compose.contains("qorkv/qorkv:2.1.0"));
        assert!(compose.contains("Host(`shop.example.com`)"));
    }

    #[test]
    fn builds_ecommerce_high_scale_plan_with_certbot_and_bbr() {
        let spec = BootstrapSpec::from_profile(
            "ecommerce-high-scale",
            Some("store.example.com".into()),
            Some("admin@example.com".into()),
        );
        let plan = build_bootstrap_plan(&spec);
        assert!(plan.iter().any(|s| s.component == "modsecurity-owasp-crs"));
        assert!(plan.iter().any(|s| s.component == "csf-firewall"));
        assert!(plan.iter().any(|s| s.component == "certbot-issue"));
        assert!(render_kernel_sysctl().contains("tcp_congestion_control = bbr"));
    }
}
