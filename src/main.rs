#![forbid(unsafe_code)]

mod audit;
mod autopilot;
mod bootstrap;
mod config;
mod database;
mod generator;
mod load_balancer;
mod metrics;
mod proxy;
mod qorkv_bridge;
mod security_stack;
mod studio;
mod waf_log;

use bootstrap::BootstrapSpec;
use clap::{Parser, Subcommand};
use config::{BackendEngine, QorWebConfig, SiteConfig};
use qorkv_bridge::QorKvBridge;
use security_stack::{FirewallProvider, SecurityStackSpec, WafProvider};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "qorweb",
    version,
    about = "QorWeb — QorKV-native HTTP/3 Edge FPC Proxy, WAF & 1-Command Nginx/Apache2 + SSL Controller"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a 100% hardened Nginx or Apache2 virtual host with HTTP/3, TLS 1.3, ACME SSL & QorKV FPC
    SiteAdd {
        /// Primary domain (e.g. shop.example.com)
        #[arg(long)]
        domain: String,
        /// Web server engine: nginx or apache2
        #[arg(long, default_value = "nginx")]
        engine: String,
        /// Upstream origin URL (e.g. http://127.0.0.1:8080)
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        upstream: String,
        /// QorWeb local edge proxy listen address
        #[arg(long, default_value = "127.0.0.1:8088")]
        edge_listen: String,
        /// Optional output file path (prints to stdout if omitted)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify connectivity to QorKV and inspect FPC/WAF bridge health
    Check {
        #[arg(long, default_value = "127.0.0.1:6381")]
        qorkv: String,
        #[arg(long)]
        auth: Option<String>,
    },
    /// Instantly purge a tenant's Full-Page Cache in O(1) via QOR.EPOCH.BUMP
    Purge {
        /// Tenant or cache tag name (e.g. demo1)
        tenant: String,
        #[arg(long, default_value = "127.0.0.1:6381")]
        qorkv: String,
        #[arg(long)]
        auth: Option<String>,
    },
    /// Print an example qorweb.toml configuration file
    InitConfig,
    /// Generate a 1-command security & web stack plan (Nginx/Apache2 + ModSecurity OWASP/Comodo + CSF/UFW + Fail2Ban + ACME SSL)
    StackPlan {
        /// Web engine: nginx or apache2
        #[arg(long, default_value = "nginx")]
        engine: String,
        /// WAF provider: modsecurity-owasp, modsecurity-comodo, qorkv-edge-waf, none
        #[arg(long, default_value = "modsecurity-owasp")]
        waf: String,
        /// Firewall: csf, ufw, nftables, none
        #[arg(long, default_value = "csf")]
        firewall: String,
        /// Include Fail2Ban hardened jails
        #[arg(long, default_value_t = true)]
        fail2ban: bool,
    },
    /// Run the QorKV-native Edge Reverse Proxy & Zero-PHP FPC server
    Serve {
        /// Path to qorweb.toml
        #[arg(long)]
        config: PathBuf,
    },
    /// Execute (or dry-run) a 1-command Security & Web Stack installation plan
    StackApply {
        /// Web engine: nginx or apache2
        #[arg(long, default_value = "nginx")]
        engine: String,
        /// WAF provider: modsecurity-owasp, modsecurity-comodo, qorkv-edge-waf, none
        #[arg(long, default_value = "modsecurity-owasp")]
        waf: String,
        /// Firewall: csf, ufw, nftables, none
        #[arg(long, default_value = "csf")]
        firewall: String,
        /// Include Fail2Ban hardened jails
        #[arg(long, default_value_t = true)]
        fail2ban: bool,
        /// Actually execute shell commands (defaults to safe dry-run)
        #[arg(long, default_value_t = false)]
        execute: bool,
    },
    /// Automated Linux server bootstrap (profiles: ecommerce-high-scale, docker-traefik-edge, classic-apache-php)
    Bootstrap {
        /// Server profile: ecommerce-high-scale, docker-traefik-edge, classic-apache-php
        #[arg(long, default_value = "ecommerce-high-scale")]
        profile: String,
        /// Primary domain for automatic SSL (Certbot / acme.sh / Traefik)
        #[arg(long)]
        domain: Option<String>,
        /// ACME email for Let's Encrypt / ZeroSSL
        #[arg(long)]
        email: Option<String>,
        /// Print generated Docker Compose (Traefik v3 + QorKV) and sysctl config
        #[arg(long, default_value_t = false)]
        emit_files: bool,
        /// Actually execute commands on Linux root (defaults to safe dry-run)
        #[arg(long, default_value_t = false)]
        execute: bool,
    },
    /// "Bana Bırak" (Auto-Pilot): inspect host CPU/RAM/services and build the optimal stack automatically
    Autopilot {
        /// Workload hint: ecommerce, api, docker
        #[arg(long, default_value = "ecommerce")]
        workload: String,
        /// Primary domain for automatic SSL
        #[arg(long)]
        domain: Option<String>,
        /// ACME email for Let's Encrypt
        #[arg(long)]
        email: Option<String>,
    },
    /// Validate a qorweb.toml file and run a QorKV FPC + RateLimit smoke check
    VerifyConfig {
        /// Path to qorweb.toml
        #[arg(long)]
        config: PathBuf,
    },
    /// Run a 4-pillar full-stack audit: Security/WAF, Stress Resilience, System Health & Service Freshness
    Audit {
        /// Path to qorweb.toml
        #[arg(long)]
        config: PathBuf,
        /// Concurrent connections for stress burst
        #[arg(long, default_value_t = 24)]
        concurrency: usize,
        /// Total requests for stress burst
        #[arg(long, default_value_t = 240)]
        requests: usize,
        /// Output machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::SiteAdd {
            domain,
            engine,
            upstream,
            edge_listen,
            out,
        } => {
            let eng = match engine.to_lowercase().as_str() {
                "apache" | "apache2" => BackendEngine::Apache2,
                _ => BackendEngine::Nginx,
            };
            let site = SiteConfig {
                domain: domain.clone(),
                aliases: vec![format!("www.{domain}")],
                backend_engine: eng,
                upstream,
                document_root: Some(format!("/var/www/{domain}/public")),
                http3: true,
                auto_ssl: true,
                qorkv_fpc: true,
                waf_headers: true,
                tenant_prefix: Some(format!("{domain}:")),
            };
            let rendered = match eng {
                BackendEngine::Apache2 => generator::render_apache2_vhost(&site, &edge_listen),
                _ => generator::render_nginx_vhost(&site, &edge_listen),
            };
            if let Some(path) = out {
                if let Err(e) = std::fs::write(&path, rendered) {
                    eprintln!("Error writing {}: {e}", path.display());
                    std::process::exit(1);
                }
                println!("Generated {} config at {}", engine, path.display());
            } else {
                println!("{rendered}");
            }
        }
        Commands::Check { qorkv, auth } => {
            let bridge = QorKvBridge::new(&qorkv, auth);
            match bridge.ping().await {
                Ok(true) => println!("QorKV bridge healthy at {qorkv} (PONG)"),
                Ok(false) => {
                    eprintln!("Unexpected response from QorKV at {qorkv}");
                    std::process::exit(1);
                }
                Err(e) => {
                    eprintln!("QorKV health check failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Purge {
            tenant,
            qorkv,
            auth,
        } => {
            let bridge = QorKvBridge::new(&qorkv, auth);
            match bridge.epoch_bump(&tenant).await {
                Ok(epoch) => println!(
                    "O(1) FPC purged for tenant '{tenant}' (new epoch: {})",
                    epoch.unwrap_or_else(|| "ok".into())
                ),
                Err(e) => {
                    eprintln!("Purge failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::InitConfig => {
            let sample = QorWebConfig {
                sites: vec![SiteConfig {
                    domain: "shop.example.com".into(),
                    aliases: vec!["www.shop.example.com".into()],
                    backend_engine: BackendEngine::Nginx,
                    upstream: "http://127.0.0.1:8080".into(),
                    document_root: Some("/var/www/shop/public".into()),
                    http3: true,
                    auto_ssl: true,
                    qorkv_fpc: true,
                    waf_headers: true,
                    tenant_prefix: Some("shop:".into()),
                }],
                ..Default::default()
            };
            println!(
                "{}",
                toml::to_string_pretty(&sample).unwrap_or_else(|e| e.to_string())
            );
        }
        Commands::StackPlan {
            engine,
            waf,
            firewall,
            fail2ban,
        } => {
            let waf_p = match waf.to_lowercase().as_str() {
                "modsecurity-comodo" | "comodo" | "cwaf" => WafProvider::ModsecurityComodo,
                "qorkv-edge-waf" | "qorkv" => WafProvider::QorkvEdgeWaf,
                "none" => WafProvider::None,
                _ => WafProvider::ModsecurityOwasp,
            };
            let fw_p = match firewall.to_lowercase().as_str() {
                "ufw" => FirewallProvider::Ufw,
                "nftables" => FirewallProvider::Nftables,
                "none" => FirewallProvider::None,
                _ => FirewallProvider::Csf,
            };
            let spec = SecurityStackSpec {
                web_engine: engine.clone(),
                waf: waf_p,
                firewall: fw_p,
                fail2ban,
                http3_udp_443: true,
                auto_ssl_acme: true,
            };
            let steps = security_stack::build_debian_stack_plan(&spec);
            println!(
                "# QorWeb Security Stack Plan ({} + {:?} + {:?})",
                engine, waf_p, fw_p
            );
            for (i, s) in steps.iter().enumerate() {
                println!("{}. [{}] {}", i + 1, s.component, s.description);
                println!("   $ {}", s.command);
            }
            if fail2ban {
                println!("\n# /etc/fail2ban/jail.d/qorweb.local");
                println!(
                    "{}",
                    security_stack::render_fail2ban_jail(&engine, 5, "30m")
                );
            }
        }
        Commands::Serve { config } => {
            let cfg = match QorWebConfig::load(&config) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            };
            if let Err(e) = proxy::run_edge_proxy(cfg).await {
                eprintln!("QorWeb proxy exited with error: {e}");
                std::process::exit(1);
            }
        }
        Commands::StackApply {
            engine,
            waf,
            firewall,
            fail2ban,
            execute,
        } => {
            let waf_p = match waf.to_lowercase().as_str() {
                "modsecurity-comodo" | "comodo" | "cwaf" => WafProvider::ModsecurityComodo,
                "qorkv-edge-waf" | "qorkv" => WafProvider::QorkvEdgeWaf,
                "none" => WafProvider::None,
                _ => WafProvider::ModsecurityOwasp,
            };
            let fw_p = match firewall.to_lowercase().as_str() {
                "ufw" => FirewallProvider::Ufw,
                "nftables" => FirewallProvider::Nftables,
                "none" => FirewallProvider::None,
                _ => FirewallProvider::Csf,
            };
            let spec = SecurityStackSpec {
                web_engine: engine.clone(),
                waf: waf_p,
                firewall: fw_p,
                fail2ban,
                http3_udp_443: true,
                auto_ssl_acme: true,
            };
            let steps = security_stack::build_debian_stack_plan(&spec);
            for (i, s) in steps.iter().enumerate() {
                println!(
                    "[{}/{}] {} — {}",
                    i + 1,
                    steps.len(),
                    s.component,
                    s.description
                );
                if !execute {
                    println!("  (dry-run) $ {}", s.command);
                    continue;
                }
                let status = std::process::Command::new("sh")
                    .arg("-c")
                    .arg(&s.command)
                    .status();
                match status {
                    Ok(st) if st.success() => println!("  OK"),
                    Ok(st) => {
                        eprintln!("  FAILED with exit code {:?}", st.code());
                        std::process::exit(1);
                    }
                    Err(e) => {
                        eprintln!("  EXEC ERROR: {e}");
                        std::process::exit(1);
                    }
                }
            }
            if !execute {
                println!("\nDry-run complete. Re-run with --execute on Linux root to apply.");
            }
        }
        Commands::Bootstrap {
            profile,
            domain,
            email,
            emit_files,
            execute,
        } => {
            let spec = BootstrapSpec::from_profile(&profile, domain.clone(), email.clone());
            let steps = bootstrap::build_bootstrap_plan(&spec);
            println!(
                "# QorWeb Automated Server Bootstrap (profile: {}, engine: {}, docker: {}, crowdsec: {})",
                spec.profile, spec.web_engine, spec.docker, spec.crowdsec
            );
            for (i, s) in steps.iter().enumerate() {
                println!(
                    "[{}/{}] {} — {}",
                    i + 1,
                    steps.len(),
                    s.component,
                    s.description
                );
                if !execute {
                    println!("  (dry-run) $ {}", s.command);
                    continue;
                }
                let status = std::process::Command::new("sh")
                    .arg("-c")
                    .arg(&s.command)
                    .status();
                match status {
                    Ok(st) if st.success() => println!("  OK"),
                    Ok(st) => {
                        eprintln!("  FAILED with exit code {:?}", st.code());
                        std::process::exit(1);
                    }
                    Err(e) => {
                        eprintln!("  EXEC ERROR: {e}");
                        std::process::exit(1);
                    }
                }
            }
            if emit_files {
                println!("\n# /etc/sysctl.d/99-qorweb-net.conf");
                println!("{}", bootstrap::render_kernel_sysctl());
                if spec.traefik {
                    let d = domain.as_deref().unwrap_or("shop.example.com");
                    let e = email.as_deref().unwrap_or("ops@example.com");
                    println!("\n# /opt/qorweb/docker-compose.yml (Traefik v3 HTTP/3 + Auto-SSL + QorKV v2.1.0)");
                    println!("{}", bootstrap::render_traefik_qorkv_compose(d, e));
                }
            }
        }
        Commands::Autopilot {
            workload,
            domain,
            email,
        } => {
            let host = autopilot::inspect_host();
            let dec = autopilot::decide_optimal_stack(host, &workload, domain, email);
            println!("=== QorWeb Bana Bırak (Auto-Pilot) Teşhis Raporu ===");
            println!(
                "Sunucu: {} | {} vCPU | {} GiB RAM | Seviye: {}",
                dec.host.os_name, dec.host.cpu_cores, dec.host.ram_total_gb, dec.tier
            );
            for r in &dec.rationale {
                println!("  • {r}");
            }
            println!("\n=== Otomatik Seçilen Kurulum Adımları ===");
            let steps = bootstrap::build_bootstrap_plan(&dec.bootstrap);
            for (i, s) in steps.iter().enumerate() {
                println!(
                    "[{}/{}] {} — {}",
                    i + 1,
                    steps.len(),
                    s.component,
                    s.description
                );
                println!("  $ {}", s.command);
            }
        }
        Commands::VerifyConfig { config } => match QorWebConfig::load(&config) {
            Ok(cfg) => {
                println!(
                    "Loaded {} ({} sites, QorKV={}, FPC TTL={}s, RL={}/min)",
                    config.display(),
                    cfg.sites.len(),
                    cfg.qorkv_addr,
                    cfg.fpc_ttl_seconds,
                    cfg.rate_limit_per_min
                );
                let bridge = QorKvBridge::new(&cfg.qorkv_addr, cfg.qorkv_auth.clone());
                let _ = bridge
                    .fpc_set("qorweb:probe", "ok", cfg.fpc_ttl_seconds)
                    .await;
                let _ = bridge.fpc_get("qorweb:probe").await;
                let _ = bridge
                    .allow_rate_limit("127.0.0.1", cfg.rate_limit_per_min)
                    .await;
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        },
        Commands::Audit {
            config,
            concurrency,
            requests,
            json,
        } => match QorWebConfig::load(&config) {
            Ok(cfg) => {
                let report = audit::run_full_audit(&cfg, concurrency, requests).await;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
                    );
                } else {
                    println!(
                        "=== QorWeb Full-Stack Audit Report (Score: {}/100 | PASS: {} | WARN: {} | FAIL: {}) ===",
                        report.score, report.passed, report.warnings, report.failed
                    );
                    for c in &report.checks {
                        println!(
                            "[{:4}] ({:9}) {} — {}",
                            c.status, c.category, c.name, c.detail
                        );
                    }
                }
                if report.failed > 0 {
                    std::process::exit(2);
                }
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        },
    }
}
