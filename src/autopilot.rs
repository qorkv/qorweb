#![forbid(unsafe_code)]

//! "Bana Bırak" (Auto-Pilot) Server Diagnostics & Intelligent Stack Recommender.
//!
//! Probes real Linux host resources (`/proc/meminfo`, `/proc/cpuinfo`, `/etc/os-release`,
//! installed binaries) and automatically selects the optimal Web Engine, PHP version,
//! WAF, Firewall, IPS, Database tuning, and Kernel BBR/QUIC profile without manual guesswork.

use crate::bootstrap::{BootstrapSpec, SslProvider};
use crate::database::DbEngine;
use crate::security_stack::{FirewallProvider, WafProvider};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct HostDiagnostics {
    pub os_name: String,
    pub cpu_cores: usize,
    pub ram_total_gb: u32,
    pub has_docker: bool,
    pub has_nginx: bool,
    pub has_apache2: bool,
    pub has_mariadb_or_mysql: bool,
    pub has_postgres: bool,
    pub has_fail2ban: bool,
    pub has_csf: bool,
    pub has_ufw: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AutopilotDecision {
    pub tier: String,
    pub rationale: Vec<String>,
    pub bootstrap: BootstrapSpec,
    pub recommended_db: DbEngine,
    pub recommended_db_ram_gb: u32,
    pub host: HostDiagnostics,
}

/// Inspects the current Linux host (or safe defaults on non-Linux dev hosts).
pub fn inspect_host() -> HostDiagnostics {
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);

    let ram_total_gb = read_linux_ram_gb().unwrap_or(4);
    let os_name = read_os_pretty_name().unwrap_or_else(|| std::env::consts::OS.to_string());

    HostDiagnostics {
        os_name,
        cpu_cores,
        ram_total_gb,
        has_docker: bin_exists("docker"),
        has_nginx: bin_exists("nginx"),
        has_apache2: bin_exists("apache2") || bin_exists("httpd"),
        has_mariadb_or_mysql: bin_exists("mariadb") || bin_exists("mysqld") || bin_exists("mysql"),
        has_postgres: bin_exists("psql") || bin_exists("postgres"),
        has_fail2ban: bin_exists("fail2ban-client"),
        has_csf: bin_exists("csf"),
        has_ufw: bin_exists("ufw"),
    }
}

/// Pure, deterministic decision engine turning host diagnostics + workload into an optimal stack.
pub fn decide_optimal_stack(
    host: HostDiagnostics,
    workload: &str,
    domain: Option<String>,
    email: Option<String>,
) -> AutopilotDecision {
    let wl = workload.trim().to_ascii_lowercase();
    let mut reasons = Vec::new();

    // 1. Classify server tier based on real RAM & CPU
    let tier = if host.ram_total_gb <= 2 {
        "micro-vps (<= 2 GiB RAM)"
    } else if host.ram_total_gb < 8 || host.cpu_cores < 4 {
        "standard-production (4–8 GiB RAM)"
    } else {
        "enterprise-high-scale (8+ GiB RAM, 4+ vCPU)"
    };
    reasons.push(format!(
        "Donanım teşhisi: {} vCPU, {} GiB RAM, {} → '{}' profili seçildi.",
        host.cpu_cores, host.ram_total_gb, host.os_name, tier
    ));

    // 2. Web Engine & Docker/Traefik selection
    let (web_engine, use_traefik, use_docker) = if wl == "docker"
        || (wl == "api" && host.has_docker && host.ram_total_gb >= 4)
    {
        reasons.push(
            "Konteyner/API iş yükü için Docker + Traefik v3 (HTTP/3 + Auto-SSL) seçildi.".into(),
        );
        ("traefik".to_string(), true, true)
    } else if host.has_apache2 && !host.has_nginx && host.ram_total_gb >= 4 {
        reasons.push(
            "Sunucuda Apache2 tespit edildi: Nginx (HTTP/3) + Apache2 Hibrit mimarisi seçildi."
                .into(),
        );
        ("nginx+apache2".to_string(), false, host.ram_total_gb >= 8)
    } else {
        reasons.push(
            "En düşük RAM ve en yüksek HTTP/3 QUIC performansı için Nginx + QorKV FPC seçildi."
                .into(),
        );
        ("nginx".to_string(), false, host.ram_total_gb >= 8)
    };

    // 3. PHP version selection
    let php_version = if wl == "api" || wl == "docker" {
        reasons.push(
            "API/Konteyner profilinde PHP-FPM devre dışı bırakıldı (sıfır gereksiz servis).".into(),
        );
        "none".to_string()
    } else if host.ram_total_gb >= 8 {
        reasons.push(
            "Yüksek bellekli e-ticaret/web sunucusu için PHP 8.5-FPM + OPcache JIT 1255 seçildi."
                .into(),
        );
        "8.5".to_string()
    } else {
        reasons.push("Stabil ve güvenli PHP 8.4-FPM + OPcache JIT 1255 seçildi.".into());
        "8.4".to_string()
    };

    // 4. WAF & IPS selection (RAM-aware Zero-Trust!)
    let (waf, crowdsec) = if host.ram_total_gb <= 2 {
        reasons.push("<= 2 GiB RAM'de bellek taşmasını önlemek için ağır ModSecurity yerine QorKV Native Edge WAF seçildi.".into());
        (WafProvider::QorkvEdgeWaf, false)
    } else if host.ram_total_gb >= 8 {
        reasons.push("8+ GiB RAM tespit edildi: ModSecurity v3 OWASP CRS v4 + CrowdSec işbirlikçi IPS aktif edildi.".into());
        (WafProvider::ModsecurityOwasp, true)
    } else {
        reasons.push(
            "4–8 GiB RAM dengesi için ModSecurity v3 OWASP CRS v4 + Fail2Ban seçildi.".into(),
        );
        (WafProvider::ModsecurityOwasp, false)
    };

    // 5. Firewall selection (respect existing CSF if installed, else UFW/CSF by tier)
    let firewall = if host.has_csf {
        reasons
            .push("Mevcut CSF güvenlik duvarı korundu (HTTP/3 UDP/443 kuralı eklenecek).".into());
        FirewallProvider::Csf
    } else if host.ram_total_gb >= 8 && !use_traefik {
        reasons.push("Kurumsal seviye için CSF + LFD güvenlik duvarı seçildi.".into());
        FirewallProvider::Csf
    } else {
        reasons
            .push("Hafif ve sıfır çakışmalı UFW (TCP 22/80/443 + UDP 443 HTTP/3) seçildi.".into());
        FirewallProvider::Ufw
    };

    let ssl = if use_traefik {
        SslProvider::TraefikAuto
    } else {
        SslProvider::Certbot
    };

    // 6. Database selection
    let recommended_db = if wl == "api" || host.has_postgres {
        reasons.push("Veritabanı: PostgreSQL 17 (SCRAM-SHA-256 + 127.0.0.1 izolasyonu).".into());
        DbEngine::Postgresql
    } else {
        reasons.push(
            "Veritabanı: MariaDB 11 (RAM'e göre InnoDB Buffer Pool + AES-256 S3/R2 yedekleme)."
                .into(),
        );
        DbEngine::Mariadb
    };

    let bootstrap = BootstrapSpec {
        profile: format!("autopilot-{tier}"),
        web_engine,
        php_version,
        waf,
        firewall,
        fail2ban: true,
        crowdsec,
        docker: use_docker,
        traefik: use_traefik,
        ssl,
        kernel_bbr_quic_tuning: true,
        domain,
        acme_email: email,
    };

    AutopilotDecision {
        tier: tier.to_string(),
        rationale: reasons,
        bootstrap,
        recommended_db,
        recommended_db_ram_gb: host.ram_total_gb.max(2),
        host,
    }
}

fn read_linux_ram_gb() -> Option<u32> {
    let content = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            let gb = ((kb as f64) / (1024.0 * 1024.0)).round() as u32;
            return Some(gb.max(1));
        }
    }
    None
}

fn read_os_pretty_name() -> Option<String> {
    let content = std::fs::read_to_string("/etc/os-release").ok()?;
    for line in content.lines() {
        if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
            return Some(val.trim_matches('"').to_string());
        }
    }
    None
}

fn bin_exists(name: &str) -> bool {
    if let Ok(path) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path) {
            if dir.join(name).is_file() {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn micro_vps_selects_lightweight_qorkv_edge_waf_and_ufw() {
        let host = HostDiagnostics {
            os_name: "Ubuntu 24.04 LTS".into(),
            cpu_cores: 1,
            ram_total_gb: 2,
            has_docker: false,
            has_nginx: false,
            has_apache2: false,
            has_mariadb_or_mysql: false,
            has_postgres: false,
            has_fail2ban: false,
            has_csf: false,
            has_ufw: true,
        };
        let dec = decide_optimal_stack(host, "ecommerce", Some("mini.shop".into()), None);
        assert_eq!(dec.bootstrap.waf, WafProvider::QorkvEdgeWaf);
        assert_eq!(dec.bootstrap.firewall, FirewallProvider::Ufw);
        assert!(!dec.bootstrap.crowdsec);
    }

    #[test]
    fn high_scale_server_enables_owasp_csf_crowdsec_and_php85() {
        let host = HostDiagnostics {
            os_name: "Ubuntu 24.04 LTS".into(),
            cpu_cores: 8,
            ram_total_gb: 16,
            has_docker: true,
            has_nginx: true,
            has_apache2: false,
            has_mariadb_or_mysql: true,
            has_postgres: false,
            has_fail2ban: true,
            has_csf: false,
            has_ufw: false,
        };
        let dec = decide_optimal_stack(host, "ecommerce", Some("big.shop".into()), None);
        assert_eq!(dec.bootstrap.php_version, "8.5");
        assert_eq!(dec.bootstrap.waf, WafProvider::ModsecurityOwasp);
        assert_eq!(dec.bootstrap.firewall, FirewallProvider::Csf);
        assert!(dec.bootstrap.crowdsec);
    }
}
