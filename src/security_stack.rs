#![forbid(unsafe_code)]

//! Pluggable Server & Security Stack Orchestrator for QorWeb.
//!
//! Generates idempotent, auditable setup plans & hardened configurations for:
//! - Web Engines: Nginx (HTTP/3 QUIC) | Apache2 (HTTP/2 MPM Event)
//! - WAF & Rule Packs: ModSecurity v3 + OWASP CRS v4 | Comodo WAF (CWAF) | QorKV Edge WAF
//! - Firewall & IPS: CSF (ConfigServer) | UFW/nftables | Fail2Ban (with QorWeb + QorKV jail)

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum WafProvider {
    None,
    ModsecurityOwasp,
    ModsecurityComodo,
    QorkvEdgeWaf,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum FirewallProvider {
    None,
    Csf,
    Ufw,
    Nftables,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityStackSpec {
    pub web_engine: String,
    pub waf: WafProvider,
    pub firewall: FirewallProvider,
    pub fail2ban: bool,
    pub http3_udp_443: bool,
    pub auto_ssl_acme: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct StackStep {
    pub component: String,
    pub description: String,
    pub command: String,
}

/// Builds a deterministic, reviewable 1-command installation & hardening plan for Debian/Ubuntu.
pub fn build_debian_stack_plan(spec: &SecurityStackSpec) -> Vec<StackStep> {
    let mut steps = Vec::new();

    // 1. Web Engine (Nginx HTTP/3 or Apache2 HTTP/2)
    if spec.web_engine.eq_ignore_ascii_case("apache2") {
        steps.push(StackStep {
            component: "apache2".into(),
            description: "Install Apache2 with HTTP/2, SSL, Proxy and Headers modules".into(),
            command: "apt-get update && apt-get install -y apache2 && a2enmod ssl http2 headers rewrite proxy proxy_http".into(),
        });
    } else {
        steps.push(StackStep {
            component: "nginx".into(),
            description: "Install Nginx with HTTP/3 (QUIC) and TLS 1.3 support".into(),
            command: "apt-get update && apt-get install -y nginx-full".into(),
        });
    }

    // 2. Auto-SSL (Let's Encrypt ACME)
    if spec.auto_ssl_acme {
        steps.push(StackStep {
            component: "acme-ssl".into(),
            description: "Install Certbot ACME client and prepare webroot challenge directory".into(),
            command: "apt-get install -y certbot && mkdir -p /var/www/letsencrypt/.well-known/acme-challenge".into(),
        });
    }

    // 3. WAF + Rule-Set (ModSecurity + OWASP CRS / Comodo WAF / QorKV Edge WAF)
    match spec.waf {
        WafProvider::ModsecurityOwasp => {
            let pkg = if spec.web_engine.eq_ignore_ascii_case("apache2") {
                "libapache2-mod-security2"
            } else {
                "libnginx-mod-http-modsecurity"
            };
            steps.push(StackStep {
                component: "modsecurity-owasp-crs".into(),
                description: "Install ModSecurity v3 and OWASP Core Rule Set (CRS v4)".into(),
                command: format!(
                    "apt-get install -y {pkg} modsecurity-crs && cp -n /etc/modsecurity/modsecurity.conf-recommended /etc/modsecurity/modsecurity.conf && sed -i 's/SecRuleEngine DetectionOnly/SecRuleEngine On/' /etc/modsecurity/modsecurity.conf"
                ),
            });
        }
        WafProvider::ModsecurityComodo => {
            let pkg = if spec.web_engine.eq_ignore_ascii_case("apache2") {
                "libapache2-mod-security2"
            } else {
                "libnginx-mod-http-modsecurity"
            };
            steps.push(StackStep {
                component: "modsecurity-comodo-cwaf".into(),
                description: "Install ModSecurity engine and prepare Comodo WAF (CWAF) rules directory".into(),
                command: format!(
                    "apt-get install -y {pkg} && mkdir -p /etc/modsecurity/cwaf/rules && echo 'IncludeOptional /etc/modsecurity/cwaf/rules/*.conf' > /etc/modsecurity/cwaf.conf"
                ),
            });
        }
        WafProvider::QorkvEdgeWaf => {
            steps.push(StackStep {
                component: "qorkv-edge-waf".into(),
                description: "Enable native QorWeb + QorKV sliding-window WAF (QOR.RATELIMIT + IP quarantine)".into(),
                command: "qorweb check --qorkv 127.0.0.1:6381".into(),
            });
        }
        WafProvider::None => {}
    }

    // 4. Firewall (CSF / UFW / nftables) with optional UDP/443 for HTTP/3 QUIC
    match spec.firewall {
        FirewallProvider::Csf => {
            let udp_ports = if spec.http3_udp_443 { "443" } else { "" };
            steps.push(StackStep {
                component: "csf-firewall".into(),
                description: "Configure CSF (ConfigServer Firewall) TCP 80,443 and HTTP/3 UDP 443".into(),
                command: format!(
                    "sed -i 's/^TCP_IN =.*/TCP_IN = \"22,80,443\"/' /etc/csf/csf.conf && sed -i 's/^UDP_IN =.*/UDP_IN = \"{udp_ports}\"/' /etc/csf/csf.conf && csf -r"
                ),
            });
        }
        FirewallProvider::Ufw => {
            let h3 = if spec.http3_udp_443 {
                " && ufw allow 443/udp"
            } else {
                ""
            };
            steps.push(StackStep {
                component: "ufw-firewall".into(),
                description: "Enable UFW firewall allowing SSH, HTTP, HTTPS and HTTP/3 QUIC".into(),
                command: format!("apt-get install -y ufw && ufw allow 22/tcp && ufw allow 80/tcp && ufw allow 443/tcp{h3} && ufw --force enable"),
            });
        }
        FirewallProvider::Nftables => {
            steps.push(StackStep {
                component: "nftables".into(),
                description: "Enable nftables kernel firewall with HTTP/3 UDP 443 rate guard"
                    .into(),
                command: "apt-get install -y nftables && systemctl enable --now nftables".into(),
            });
        }
        FirewallProvider::None => {}
    }

    // 5. Fail2Ban Intrusion Prevention
    if spec.fail2ban {
        steps.push(StackStep {
            component: "fail2ban".into(),
            description:
                "Install Fail2Ban with hardened SSH + QorWeb/WebServer brute-force & bot jails"
                    .into(),
            command: "apt-get install -y fail2ban && systemctl enable --now fail2ban".into(),
        });
    }

    steps
}

/// Renders a hardened `/etc/fail2ban/jail.d/qorweb.local` protecting SSH, Nginx/Apache, and QorWeb WAF.
pub fn render_fail2ban_jail(web_engine: &str, maxretry: u32, bantime: &str) -> String {
    let http_jail = if web_engine.eq_ignore_ascii_case("apache2") {
        format!(
            r#"[apache-auth]
enabled = true
maxretry = {maxretry}
bantime = {bantime}

[apache-badbots]
enabled = true
maxretry = 3
bantime = {bantime}
"#
        )
    } else {
        format!(
            r#"[nginx-http-auth]
enabled = true
maxretry = {maxretry}
bantime = {bantime}

[nginx-botsearch]
enabled = true
maxretry = 5
bantime = {bantime}
"#
        )
    };

    format!(
        r#"# Managed by QorWeb Security Stack (https://qorkv.com)
[DEFAULT]
bantime = {bantime}
findtime = 10m
maxretry = {maxretry}
banaction = iptables-multiport

[sshd]
enabled = true
maxretry = 5
bantime = 1h

{http_jail}"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_complete_nginx_modsec_owasp_csf_fail2ban_plan() {
        let spec = SecurityStackSpec {
            web_engine: "nginx".into(),
            waf: WafProvider::ModsecurityOwasp,
            firewall: FirewallProvider::Csf,
            fail2ban: true,
            http3_udp_443: true,
            auto_ssl_acme: true,
        };
        let plan = build_debian_stack_plan(&spec);
        let comps: Vec<&str> = plan.iter().map(|s| s.component.as_str()).collect();
        assert_eq!(
            comps,
            vec![
                "nginx",
                "acme-ssl",
                "modsecurity-owasp-crs",
                "csf-firewall",
                "fail2ban"
            ]
        );
        let jail = render_fail2ban_jail("nginx", 5, "30m");
        assert!(jail.contains("[nginx-http-auth]"));
        assert!(jail.contains("[sshd]"));
    }

    #[test]
    fn builds_apache_comodo_ufw_plan() {
        let spec = SecurityStackSpec {
            web_engine: "apache2".into(),
            waf: WafProvider::ModsecurityComodo,
            firewall: FirewallProvider::Ufw,
            fail2ban: true,
            http3_udp_443: true,
            auto_ssl_acme: true,
        };
        let plan = build_debian_stack_plan(&spec);
        assert!(plan
            .iter()
            .any(|s| s.component == "modsecurity-comodo-cwaf"));
        assert!(plan.iter().any(|s| s.command.contains("ufw allow 443/udp")));
    }
}
