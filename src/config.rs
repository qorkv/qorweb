#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QorWebConfig {
    #[serde(default = "default_listen")]
    pub listen_addr: String,
    #[serde(default = "default_qorkv_addr")]
    pub qorkv_addr: String,
    #[serde(default)]
    pub qorkv_auth: Option<String>,
    #[serde(default)]
    pub admin_token: Option<String>,
    #[serde(default = "default_fpc_ttl")]
    pub fpc_ttl_seconds: u64,
    #[serde(default = "default_stale_grace")]
    pub stale_grace_seconds: u64,
    #[serde(default = "default_true")]
    pub guest_fpc_mode: bool,
    #[serde(default = "default_bypass_cookies")]
    pub bypass_cookies: Vec<String>,
    #[serde(default = "default_auto_warm_interval")]
    pub auto_warm_interval_secs: u64,
    #[serde(default)]
    pub warm_urls: Vec<String>,
    #[serde(default = "default_rate_limit")]
    pub rate_limit_per_min: u64,
    #[serde(default)]
    pub sites: Vec<SiteConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteConfig {
    pub domain: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub backend_engine: BackendEngine,
    pub upstream: String,
    #[serde(default)]
    pub document_root: Option<String>,
    #[serde(default = "default_true")]
    pub http3: bool,
    #[serde(default = "default_true")]
    pub auto_ssl: bool,
    #[serde(default = "default_true")]
    pub qorkv_fpc: bool,
    #[serde(default = "default_true")]
    pub waf_headers: bool,
    #[serde(default)]
    pub tenant_prefix: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BackendEngine {
    Nginx,
    Apache2,
    EdgeProxy,
}

fn default_listen() -> String {
    "127.0.0.1:8088".into()
}
fn default_qorkv_addr() -> String {
    "127.0.0.1:6381".into()
}
fn default_fpc_ttl() -> u64 {
    300
}
fn default_stale_grace() -> u64 {
    3600
}
fn default_auto_warm_interval() -> u64 {
    30
}
fn default_bypass_cookies() -> Vec<String> {
    vec![
        "nlk_logged_in".into(),
        "nlk_cart".into(),
        "remember_web".into(),
        "wordpress_logged_in".into(),
        "woocommerce_items_in_cart".into(),
    ]
}
fn default_rate_limit() -> u64 {
    600
}
fn default_true() -> bool {
    true
}

impl Default for QorWebConfig {
    fn default() -> Self {
        Self {
            listen_addr: default_listen(),
            qorkv_addr: default_qorkv_addr(),
            qorkv_auth: None,
            admin_token: None,
            fpc_ttl_seconds: default_fpc_ttl(),
            stale_grace_seconds: default_stale_grace(),
            guest_fpc_mode: true,
            bypass_cookies: default_bypass_cookies(),
            auto_warm_interval_secs: default_auto_warm_interval(),
            warm_urls: Vec::new(),
            rate_limit_per_min: default_rate_limit(),
            sites: Vec::new(),
        }
    }
}

impl QorWebConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        toml::from_str(&raw).map_err(|e| format!("invalid TOML in {}: {e}", path.display()))
    }
}
