#![forbid(unsafe_code)]

//! Zero-Trust Database Provisioning, Performance Tuning & Encrypted S3/R2 Backup Generator.
//!
//! Supports MariaDB 11, MySQL 8.4, and PostgreSQL 17 with:
//! - Strict least-privilege per-site database & localhost-only user isolation (zero `%` root grants)
//! - RAM-aware InnoDB / PostgreSQL performance configuration
//! - AES-256-CBC / OpenSSL encrypted nightly S3 / Cloudflare R2 backup script

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DbEngine {
    Mariadb,
    Mysql,
    Postgresql,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbProvisionSpec {
    pub engine: DbEngine,
    pub db_name: String,
    pub db_user: String,
    pub ram_gb: u32,
    pub s3_bucket: Option<String>,
}

fn sanitize_ident(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(32)
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned.to_ascii_lowercase()
    }
}

/// Renders complete installation, Zero-Trust least-privilege SQL, RAM-tuned config,
/// and encrypted S3/R2 backup script for MariaDB, MySQL, or PostgreSQL.
pub fn render_db_provision_bundle(spec: &DbProvisionSpec) -> String {
    let db = sanitize_ident(&spec.db_name, "app_db");
    let user = sanitize_ident(&spec.db_user, "app_user");
    let ram = spec.ram_gb.clamp(2, 512);
    let buffer_mb = (ram * 1024) / 2; // 50% of dedicated/shared server RAM budget
    let bucket = spec
        .s3_bucket
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("s3://qorweb-backups/db");

    match spec.engine {
        DbEngine::Mariadb | DbEngine::Mysql => {
            let pkg = if spec.engine == DbEngine::Mariadb {
                "mariadb-server mariadb-client"
            } else {
                "mysql-server mysql-client"
            };
            let title = if spec.engine == DbEngine::Mariadb {
                "MariaDB 11"
            } else {
                "MySQL 8.4"
            };
            format!(
                r#"# === QorWeb v0.6.0 Zero-Trust {title} Provisioning & Performance Bundle ===

# 1. Install & Harden ({title})
$ apt-get update && apt-get install -y {pkg}
$ systemctl enable --now mariadb 2>/dev/null || systemctl enable --now mysql

# 2. Zero-Trust Least-Privilege Tenant Isolation SQL (localhost-only, NO wildcard '%')
CREATE DATABASE IF NOT EXISTS `{db}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '{user}'@'127.0.0.1' IDENTIFIED BY 'REPLACE_WITH_32_CHAR_SECRET';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, REFERENCES ON `{db}`.* TO '{user}'@'127.0.0.1';
FLUSH PRIVILEGES;

# 3. High-Performance Tuning (/etc/mysql/conf.d/99-qorweb-perf.cnf — {ram} GiB RAM profile)
[mysqld]
bind-address = 127.0.0.1
local_infile = 0
symbolic-links = 0
innodb_buffer_pool_size = {buffer_mb}M
innodb_log_file_size = 512M
innodb_flush_log_at_trx_commit = 2
innodb_flush_method = O_DIRECT
max_connections = 400
tmp_table_size = 64M
max_heap_table_size = 64M
slow_query_log = 1
long_query_time = 1

# 4. Nightly AES-256 Encrypted S3 / Cloudflare R2 Backup (/usr/local/bin/qorweb-db-backup.sh)
#!/usr/bin/env bash
set -euo pipefail
STAMP=$(date +%Y%m%d_%H%M%S)
mysqldump --single-transaction --routines --triggers `{db}` \
  | gzip -6 \
  | openssl enc -aes-256-cbc -pbkdf2 -salt -pass env:QORWEB_BACKUP_KEY \
  > "/tmp/{db}_${{STAMP}}.sql.gz.enc"
aws s3 cp "/tmp/{db}_${{STAMP}}.sql.gz.enc" "{bucket}/{db}_${{STAMP}}.sql.gz.enc"
rm -f "/tmp/{db}_${{STAMP}}.sql.gz.enc"
"#
            )
        }
        DbEngine::Postgresql => {
            let shared_mb = (ram * 1024) / 4; // 25% RAM for shared_buffers
            let cache_mb = (ram * 1024) * 3 / 4; // 75% RAM for effective_cache_size
            format!(
                r#"# === QorWeb v0.6.0 Zero-Trust PostgreSQL 17 Provisioning & Performance Bundle ===

# 1. Install PostgreSQL 17
$ apt-get update && apt-get install -y postgresql postgresql-contrib
$ systemctl enable --now postgresql

# 2. Zero-Trust Least-Privilege Tenant Isolation SQL
CREATE ROLE {user} WITH LOGIN PASSWORD 'REPLACE_WITH_32_CHAR_SECRET' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE DATABASE {db} OWNER {user} ENCODING 'UTF8';
REVOKE ALL ON DATABASE {db} FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE {db} TO {user};

# 3. High-Performance Tuning (/etc/postgresql/17/main/conf.d/99-qorweb-perf.conf — {ram} GiB RAM profile)
listen_addresses = '127.0.0.1'
password_encryption = 'scram-sha-256'
shared_buffers = '{shared_mb}MB'
effective_cache_size = '{cache_mb}MB'
work_mem = '16MB'
maintenance_work_mem = '256MB'
wal_compression = on
random_page_cost = 1.1
max_connections = 300

# 4. Nightly AES-256 Encrypted S3 / Cloudflare R2 Backup (/usr/local/bin/qorweb-pg-backup.sh)
#!/usr/bin/env bash
set -euo pipefail
STAMP=$(date +%Y%m%d_%H%M%S)
pg_dump -Fc {db} \
  | openssl enc -aes-256-cbc -pbkdf2 -salt -pass env:QORWEB_BACKUP_KEY \
  > "/tmp/{db}_${{STAMP}}.dump.enc"
aws s3 cp "/tmp/{db}_${{STAMP}}.dump.enc" "{bucket}/{db}_${{STAMP}}.dump.enc"
rm -f "/tmp/{db}_${{STAMP}}.dump.enc"
"#
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_zero_trust_mariadb_and_postgres_bundles() {
        let m = render_db_provision_bundle(&DbProvisionSpec {
            engine: DbEngine::Mariadb,
            db_name: "shop_prod; DROP TABLE users".into(),
            db_user: "shop_u".into(),
            ram_gb: 16,
            s3_bucket: Some("s3://my-r2/prod".into()),
        });
        assert!(m.contains("bind-address = 127.0.0.1"));
        assert!(m.contains("innodb_buffer_pool_size = 8192M"));
        assert!(!m.contains(';'.to_string().as_str()) || !m.contains("DROP TABLE"));

        let pg = render_db_provision_bundle(&DbProvisionSpec {
            engine: DbEngine::Postgresql,
            db_name: "analytics".into(),
            db_user: "an_user".into(),
            ram_gb: 8,
            s3_bucket: None,
        });
        assert!(pg.contains("password_encryption = 'scram-sha-256'"));
        assert!(pg.contains("shared_buffers = '2048MB'"));
    }
}
