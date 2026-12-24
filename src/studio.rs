#![forbid(unsafe_code)]

//! Zero-Trust Admin Authentication & Interactive QorWeb Studio v0.4.0 UI
//!
//! Security guarantees:
//! - Constant-time token verification (`ct_eq`)
//! - Fail-closed: if `admin_token` is unset/empty, Studio & metrics are denied
//! - Zero data leaked before authentication (login screen only)
//! - HttpOnly + SameSite=Strict cookie + Bearer / X-QorWeb-Admin-Token support

use crate::config::SiteConfig;

/// Constant-time byte comparison to prevent timing side-channel attacks.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() || ab.is_empty() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn is_authorized(
    expected_token: Option<&str>,
    auth_header: &str,
    token_header: &str,
    cookie_header: &str,
) -> bool {
    let Some(expected) = expected_token.map(str::trim).filter(|s| s.len() >= 8) else {
        return false;
    };
    if !token_header.is_empty() && ct_eq(token_header.trim(), expected) {
        return true;
    }
    if let Some(bearer) = auth_header
        .strip_prefix("Bearer ")
        .or_else(|| auth_header.strip_prefix("bearer "))
    {
        if ct_eq(bearer.trim(), expected) {
            return true;
        }
    }
    for part in cookie_header.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == "qorweb_admin" && ct_eq(v.trim(), expected) {
                return true;
            }
        }
    }
    false
}

pub fn render_login_html() -> &'static str {
    r#"<!DOCTYPE html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>QorWeb Studio — Güvenli Giriş</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0b1120;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif}
.box{width:100%;max-width:410px;background:#111827;border:1px solid #1f2937;border-radius:16px;padding:32px;box-shadow:0 20px 50px rgba(0,0,0,.5)}
.badge{display:inline-block;padding:4px 10px;border-radius:99px;background:rgba(56,189,248,.12);color:#38bdf8;font-size:12px;font-weight:600;margin-bottom:12px}
h1{margin:0 0 6px;font-size:22px;color:#f8fafc}p{margin:0 0 22px;font-size:13.5px;color:#94a3b8;line-height:1.5}
label{display:block;font-size:12px;font-weight:600;color:#cbd5e1;margin-bottom:6px}
input{width:100%;padding:11px 14px;border-radius:10px;border:1px solid #334155;background:#0f172a;color:#f8fafc;font-size:14px;margin-bottom:14px}
button{width:100%;padding:12px;border:0;border-radius:10px;background:linear-gradient(135deg,#2563eb,#0ea5e9);color:#fff;font-size:14px;font-weight:700;cursor:pointer}
button:hover{opacity:.94}.err{color:#f87171;font-size:13px;margin-top:10px;min-height:18px}
</style></head><body>
<div class="box">
  <span class="badge">ZERO-TRUST ADMIN GATE</span>
  <h1>QorWeb Studio v0.4.0</h1>
  <p>Yönetim paneli, site ekleme, WAF ve Prometheus metrikleri yönetici anahtarı ile korunmaktadır.</p>
  <form id="f">
    <label for="tok">Yönetici Anahtarı (admin_token)</label>
    <input id="tok" type="password" placeholder="qorweb-admin-..." autocomplete="current-password" required>
    <button type="submit">Güvenli Giriş Yap</button>
    <div id="err" class="err"></div>
  </form>
</div>
<script>
document.getElementById('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  const err = document.getElementById('err');
  err.textContent = '';
  const r = await fetch('/_qorweb/api/login', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({token: document.getElementById('tok').value})
  });
  if (r.ok) { location.reload(); } else { err.textContent = 'Geçersiz yönetici anahtarı (401 Unauthorized).'; }
});
</script></body></html>"#
}

pub fn render_dashboard_html(qorkv_addr: &str, sites: &[SiteConfig]) -> String {
    let mut site_rows = String::new();
    for s in sites {
        site_rows.push_str(&format!(
            "<tr><td><strong>{}</strong></td><td><span class='pill'>{:?}</span></td><td><code>{}</code></td><td>{}</td><td>{}</td><td><button class='btn-sm' onclick=\"purgeTenant('{}')\">O(1) Purge</button></td></tr>",
            escape_html(&s.domain),
            s.backend_engine,
            escape_html(&s.upstream),
            if s.http3 { "HTTP/3" } else { "HTTP/2" },
            if s.qorkv_fpc { "FPC Aktif" } else { "Pasif" },
            escape_html(&s.domain),
        ));
    }
    if site_rows.is_empty() {
        site_rows.push_str(
            "<tr><td colspan='6' style='color:#94a3b8'>Henüz tanımlı site yok.</td></tr>",
        );
    }

    const TEMPLATE: &str = r#"<!DOCTYPE html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>QorWeb Studio v0.7.0 — Kontrol Merkezi</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#0b1120;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif}
header{background:#111827;border-bottom:1px solid #1f2937;padding:16px 28px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px}
.brand{display:flex;align-items:center;gap:10px;font-weight:800;font-size:18px;color:#f8fafc}
.ver{background:rgba(16,185,129,.15);color:#34d399;padding:3px 8px;border-radius:99px;font-size:12px;font-weight:700}
.wrap{max-width:1180px;margin:24px auto;padding:0 20px}
.tabs{display:flex;gap:8px;margin-bottom:20px;flex-wrap:wrap}
.tab{padding:9px 16px;border-radius:10px;border:1px solid #1f2937;background:#111827;color:#94a3b8;font-weight:600;cursor:pointer}
.tab.active{background:#1d4ed8;color:#fff;border-color:#2563eb}
.panel{display:none}.panel.active{display:block}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin-bottom:22px}
.card{background:#111827;border:1px solid #1f2937;border-radius:12px;padding:16px}
.lbl{font-size:11px;text-transform:uppercase;color:#94a3b8;letter-spacing:.05em}
.val{font-size:26px;font-weight:800;margin-top:6px;color:#f8fafc}.ok{color:#34d399}.warn{color:#fbbf24}.err{color:#f87171}
table{width:100%;border-collapse:collapse;background:#111827;border:1px solid #1f2937;border-radius:12px;overflow:hidden}
th,td{padding:12px 14px;text-align:left;border-bottom:1px solid #1f2937;font-size:13.5px}th{color:#94a3b8;font-size:12px;text-transform:uppercase}
.pill{background:#1e293b;color:#38bdf8;padding:3px 8px;border-radius:6px;font-size:12px;font-weight:600}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin-bottom:14px}
label{display:block;font-size:12px;font-weight:600;color:#cbd5e1;margin-bottom:5px}
input,select{width:100%;padding:10px 12px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#f8fafc;font-size:13.5px}
.checks{display:flex;gap:16px;flex-wrap:wrap;margin:12px 0 16px;font-size:13px}
.checks label{display:flex;align-items:center;gap:6px;margin:0;cursor:pointer}.checks input{width:auto}
.btn{padding:10px 18px;border:0;border-radius:9px;background:linear-gradient(135deg,#2563eb,#0ea5e9);color:#fff;font-weight:700;cursor:pointer;font-size:13.5px}
.btn-sm{padding:6px 10px;border:1px solid #334155;border-radius:7px;background:#1e293b;color:#e2e8f0;font-size:12px;cursor:pointer}
.btn-danger{background:#991b1b;border-color:#b91c1c;color:#fff}
pre{background:#020617;border:1px solid #1e293b;border-radius:10px;padding:16px;overflow:auto;font-size:12.5px;line-height:1.5;color:#e2e8f0;max-height:420px}
.msg{margin-top:10px;font-size:13px;color:#34d399;min-height:18px}
</style></head><body>
<header>
  <div class="brand">QorWeb Studio <span class="ver">v0.7.0 · Zero-Trust</span></div>
  <div style="display:flex;gap:10px;align-items:center;font-size:13px;color:#94a3b8">
    <span>QorKV: <code style="color:#38bdf8">__QORKV_ADDR__</code></span>
    <a href="/_qorweb/metrics" style="color:#38bdf8;text-decoration:none">Prometheus /metrics</a>
    <button class="btn-sm btn-danger" onclick="logout()">Çıkış</button>
  </div>
</header>
<div class="wrap">
  <div class="tabs">
    <button class="tab active" onclick="showTab('dash',this)">Canlı Dashboard</button>
    <button class="tab" onclick="showTab('sites',this)">Web Sitesi Ekle &amp; Yönet</button>
    <button class="tab" onclick="showTab('boot',this)">Sunucu &amp; Güvenlik Kurulum Sihirbazı</button>
    <button class="tab" onclick="showTab('waf',this)">Canlı WAF &amp; IP Karantina</button>
    <button class="tab" onclick="showTab('db',this)">Veritabanı &amp; S3/R2 Yedekleme</button>
  </div>

  <section id="tab-dash" class="panel active">
    <div class="grid">
      <div class="card"><div class="lbl">Toplam İstek</div><div class="val" id="m-reqs">-</div></div>
      <div class="card"><div class="lbl">FPC Hit Oranı</div><div class="val ok" id="m-ratio">-</div></div>
      <div class="card"><div class="lbl">QorKV FPC HIT</div><div class="val ok" id="m-hits">-</div></div>
      <div class="card"><div class="lbl">Origin MISS</div><div class="val" id="m-miss">-</div></div>
      <div class="card"><div class="lbl">WAF Engel (403)</div><div class="val err" id="m-waf">-</div></div>
      <div class="card"><div class="lbl">Rate-Limit (429)</div><div class="val warn" id="m-rl">-</div></div>
      <div class="card"><div class="lbl">Karantina IP</div><div class="val err" id="m-ban">-</div></div>
    </div>
    <div class="card" style="margin-bottom:18px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <strong>Aktif Web Siteleri</strong>
        <div id="purge-msg" class="msg" style="margin:0"></div>
      </div>
      <table><thead><tr><th>Domain</th><th>Motor</th><th>Upstream</th><th>Protokol</th><th>FPC</th><th>İşlem</th></tr></thead>
      <tbody id="sites-tbody">__SITE_ROWS__</tbody></table>
    </div>
  </section>

  <section id="tab-sites" class="panel">
    <div class="card" style="margin-bottom:16px">
      <h3 style="margin:0 0 14px">Yeni Web Sitesi Ekle (Nginx HTTP/3 · Apache2 · Traefik Docker)</h3>
      <form id="site-form">
        <div class="form-grid">
          <div><label>Domain</label><input id="s-domain" placeholder="magaza.ornek.com" required></div>
          <div><label>Web Motoru</label><select id="s-engine"><option value="nginx">Nginx (HTTP/3 QUIC + TLS 1.3)</option><option value="apache2">Apache2 (HTTP/2 + TLS 1.3)</option><option value="traefik">Docker Traefik v3 (HTTP/3 + Auto-SSL)</option></select></div>
          <div><label>Upstream Origin</label><input id="s-upstream" value="http://127.0.0.1:8080" required></div>
          <div><label>ACME E-Posta (SSL)</label><input id="s-email" value="ops@example.com"></div>
        </div>
        <div class="checks">
          <label><input type="checkbox" id="s-h3" checked> HTTP/3 (QUIC)</label>
          <label><input type="checkbox" id="s-ssl" checked> Otomatik SSL (ACME / Certbot)</label>
          <label><input type="checkbox" id="s-fpc" checked> QorKV Zero-PHP FPC</label>
          <label><input type="checkbox" id="s-waf" checked> Zero-Trust WAF Başlıkları</label>
        </div>
        <button type="submit" class="btn">Siteyi Ekle ve Konfigürasyonu Üret</button>
        <div id="site-msg" class="msg"></div>
      </form>
    </div>
    <pre id="site-out"># Eklenen sitenin %100 hazır Nginx / Apache2 / Traefik yapılandırması burada görünür...</pre>
  </section>

  <section id="tab-boot" class="panel">
    <div class="card" style="margin-bottom:16px;border-color:#0ea5e9;background:linear-gradient(135deg,#0f172a,#111827)">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px">
        <div>
          <h3 style="margin:0 0 6px;color:#38bdf8">✨ Bana Bırak Modu (Akıllı Sunucu Teşhisi &amp; Otomatik Kurulum)</h3>
          <div style="font-size:13px;color:#94a3b8">Sunucunuzun CPU, RAM, OS ve mevcut servislerini anlık tarayıp en ideal Web, PHP, WAF, Firewall, DB ve BBR/QUIC yapısını otomatik seçer.</div>
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
          <select id="ap-workload" style="width:auto"><option value="ecommerce">İş Yükü: E-Ticaret / Web</option><option value="api">İş Yükü: Yüksek Hızlı API</option><option value="docker">İş Yükü: Docker + Traefik</option></select>
          <button type="button" class="btn" style="background:linear-gradient(135deg,#10b981,#0ea5e9)" onclick="runAutopilot()">✨ Sunucuyu Teşhis Et ve Bana Bırak</button>
        </div>
      </div>
      <div id="ap-summary" class="msg" style="margin-top:10px;color:#38bdf8"></div>
    </div>
    <div class="card" style="margin-bottom:16px">
      <h3 style="margin:0 0 14px">Profesyonel Sunucu &amp; Güvenlik Yığını Kurulum Sihirbazı (Manuel İnce Ayar)</h3>
      <form id="boot-form">
        <div class="form-grid">
          <div><label>Web Sunucu Motoru</label><select id="b-engine"><option value="nginx">Nginx (HTTP/3 QUIC + TLS 1.3 + Brotli/Gzip)</option><option value="apache2">Apache2 (MPM Event + HTTP/2 + TLS 1.3)</option><option value="nginx+apache2">Nginx + Apache2 Hibrit (Nginx HTTP/3 → Apache2)</option><option value="traefik">Docker Traefik v3 (HTTP/3 + Otomatik SSL)</option></select></div>
          <div><label>PHP Sürümü &amp; OPcache JIT</label><select id="b-php"><option value="8.5">PHP 8.5-FPM (Önerilen · OPcache JIT 1255)</option><option value="8.6">PHP 8.6-FPM (Yeni Nesil · OPcache JIT)</option><option value="8.4">PHP 8.4-FPM (Stabil · OPcache JIT)</option><option value="8.3">PHP 8.3-FPM (LTS · OPcache JIT)</option><option value="8.2">PHP 8.2-FPM</option><option value="8.3+8.4+8.5">Çoklu PHP (8.3 + 8.4 + 8.5 Birlikte)</option><option value="none">PHP Yok (Go / Node.js / Rust / Python)</option></select></div>
          <div><label>WAF / ModSecurity</label><select id="b-waf"><option value="modsecurity-owasp">ModSecurity v3 + OWASP CRS v4</option><option value="modsecurity-comodo">ModSecurity v3 + Comodo WAF (CWAF)</option><option value="qorkv-edge-waf">QorKV Native Edge WAF (QOR.RATELIMIT)</option><option value="none">WAF Yok</option></select></div>
          <div><label>Güvenlik Duvarı (Firewall)</label><select id="b-fw"><option value="csf">CSF (ConfigServer Firewall + LFD)</option><option value="ufw">UFW (Uncomplicated Firewall)</option><option value="nftables">nftables (Kernel Firewall)</option><option value="none">Firewall Yok</option></select></div>
          <div><label>SSL Sağlayıcı</label><select id="b-ssl"><option value="certbot">Certbot (Let's Encrypt Otomatik Yenileme)</option><option value="acme-sh">acme.sh (ZeroSSL / Let's Encrypt)</option><option value="traefik-auto">Traefik Native Auto-SSL</option><option value="none">SSL Yok</option></select></div>
          <div><label>Ana Domain</label><input id="b-domain" value="shop.example.com"></div>
          <div><label>ACME E-Posta</label><input id="b-email" value="ops@example.com"></div>
        </div>
        <div class="checks">
          <label><input type="checkbox" id="b-f2b" checked> Fail2Ban (SSH + Web Jail)</label>
          <label><input type="checkbox" id="b-cs" checked> CrowdSec (İşbirlikçi IPS)</label>
          <label><input type="checkbox" id="b-docker" checked> Docker Engine + Compose v2</label>
          <label><input type="checkbox" id="b-bbr" checked> Profesyonel Optimizasyon (Kernel BBR + HTTP/3 UDP + OPcache JIT + Nginx Perf)</label>
        </div>
        <div style="display:flex;gap:10px;flex-wrap:wrap">
          <button type="submit" class="btn">Kurulum Planı ve Optimize Konfigürasyonları Üret</button>
          <button type="button" class="btn-sm" onclick="copyBoot()">Çıktıyı Kopyala</button>
        </div>
      </form>
    </div>
    <pre id="boot-out"># Web motoru, PHP sürümü, ModSecurity, Firewall ve optimizasyon seçeneklerinizi seçip butona tıklayın...</pre>
  </section>

  <section id="tab-waf" class="panel">
    <div class="card" style="margin-bottom:16px">
      <h3 style="margin:0 0 12px">Küme Genelinde IP Karantina Yönetimi (QorKV Senkronlu)</h3>
      <div class="form-grid">
        <div><label>IP Adresi</label><input id="w-ip" placeholder="203.0.113.55"></div>
        <div><label>Karantina Süresi (sn)</label><input id="w-ttl" type="number" value="1800"></div>
      </div>
      <div style="display:flex;gap:10px;flex-wrap:wrap">
        <button class="btn" style="background:#b91c1c" onclick="banIp()">IP Karantinaya Al (Ban)</button>
        <button class="btn" style="background:#059669" onclick="unbanIp()">Karantinayı Kaldır (Unban)</button>
        <button class="btn-sm" onclick="refreshWaf()">Olayları Yenile</button>
      </div>
      <div id="waf-msg" class="msg"></div>
    </div>
    <div class="card">
      <strong style="display:block;margin-bottom:10px">Son 50 WAF / Rate-Limit / Karantina Olayı</strong>
      <table><thead><tr><th>Zaman</th><th>IP</th><th>Aksiyon</th><th>Kural</th><th>Yol</th></tr></thead>
      <tbody id="waf-tbody"><tr><td colspan="5" style="color:#94a3b8">Yükleniyor...</td></tr></tbody></table>
    </div>
  </section>

  <section id="tab-db" class="panel">
    <div class="card" style="margin-bottom:16px">
      <h3 style="margin:0 0 14px">Zero-Trust Veritabanı (MariaDB / MySQL / PostgreSQL) &amp; Şifreli S3/R2 Yedekleme</h3>
      <form id="db-form">
        <div class="form-grid">
          <div><label>Veritabanı Motoru</label><select id="d-engine"><option value="mariadb">MariaDB 11 (E-Ticaret Önerilen)</option><option value="mysql">MySQL 8.4 LTS</option><option value="postgresql">PostgreSQL 17 (SCRAM-SHA-256)</option></select></div>
          <div><label>Veritabanı Adı</label><input id="d-name" value="shop_prod" required></div>
          <div><label>İzole Kullanıcı (127.0.0.1)</label><input id="d-user" value="shop_user" required></div>
          <div><label>Sunucu RAM (GiB)</label><input id="d-ram" type="number" value="16" min="2" max="512"></div>
          <div><label>S3 / Cloudflare R2 Bucket</label><input id="d-bucket" value="s3://qorweb-backups/db"></div>
        </div>
        <button type="submit" class="btn">Zero-Trust DB + Performans .cnf + AES-256 S3 Yedek Betiği Üret</button>
      </form>
    </div>
    <pre id="db-out"># İzole veritabanı SQL, RAM'e göre InnoDB/PostgreSQL optimizasyonu ve şifreli S3/R2 yedekleme betiği burada üretilir...</pre>
  </section>
</div>
<script>
function showTab(id, btn){
  document.querySelectorAll('.panel').forEach(p=>p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  document.getElementById('tab-'+id).classList.add('active');
  btn.classList.add('active');
}
async function refreshMetrics(){
  const r = await fetch('/_qorweb/api/status');
  if(!r.ok) return;
  const d = await r.json();
  document.getElementById('m-reqs').textContent = d.metrics.requests_total;
  document.getElementById('m-ratio').textContent = d.metrics.hit_ratio_pct.toFixed(1) + '%';
  document.getElementById('m-hits').textContent = d.metrics.fpc_hits;
  document.getElementById('m-miss').textContent = d.metrics.fpc_misses;
  document.getElementById('m-waf').textContent = d.metrics.waf_blocked;
  document.getElementById('m-rl').textContent = d.metrics.rate_limited;
  document.getElementById('m-ban').textContent = d.metrics.ip_quarantined;
}
async function purgeTenant(domain){
  const r = await fetch('/_qorweb/api/purge', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({tenant:domain})});
  const d = await r.json();
  document.getElementById('purge-msg').textContent = d.ok ? (domain + ' FPC temizlendi (epoch: ' + d.epoch + ')') : ('Hata: ' + d.error);
}
async function logout(){
  await fetch('/_qorweb/api/logout', {method:'POST'});
  location.reload();
}
document.getElementById('site-form').addEventListener('submit', async (e)=>{
  e.preventDefault();
  const payload = {
    domain: document.getElementById('s-domain').value,
    engine: document.getElementById('s-engine').value,
    upstream: document.getElementById('s-upstream').value,
    email: document.getElementById('s-email').value,
    http3: document.getElementById('s-h3').checked,
    auto_ssl: document.getElementById('s-ssl').checked,
    qorkv_fpc: document.getElementById('s-fpc').checked,
    waf_headers: document.getElementById('s-waf').checked
  };
  const r = await fetch('/_qorweb/api/sites', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
  const d = await r.json();
  document.getElementById('site-msg').textContent = d.ok ? ('Site eklendi: ' + payload.domain) : ('Hata: ' + d.error);
  if(d.config_preview) document.getElementById('site-out').textContent = d.config_preview;
  if(d.ok) setTimeout(()=>location.reload(), 1200);
});
function copyBoot(){
  navigator.clipboard.writeText(document.getElementById('boot-out').textContent);
}
async function runAutopilot(){
  const sum = document.getElementById('ap-summary');
  sum.textContent = 'Sunucu donanımı (CPU, RAM, OS, kurulu servisler) teşhis ediliyor...';
  const r = await fetch('/_qorweb/api/autopilot', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
    workload: document.getElementById('ap-workload').value,
    domain: document.getElementById('b-domain').value,
    email: document.getElementById('b-email').value
  })});
  const d = await r.json();
  if(!d.ok){ sum.textContent = 'Teşhis hatası'; return; }
  const dec = d.decision;
  sum.textContent = '✓ Teşhis: ' + dec.host.os_name + ' · ' + dec.host.cpu_cores + ' vCPU · ' + dec.host.ram_total_gb + ' GiB RAM → ' + dec.tier + ' | Otomatik seçimler form alanlarına uygulandı!';
  document.getElementById('b-engine').value = dec.bootstrap.web_engine;
  document.getElementById('b-php').value = dec.bootstrap.php_version;
  document.getElementById('b-waf').value = dec.bootstrap.waf;
  document.getElementById('b-fw').value = dec.bootstrap.firewall;
  document.getElementById('b-ssl').value = dec.bootstrap.ssl;
  document.getElementById('b-f2b').checked = !!dec.bootstrap.fail2ban;
  document.getElementById('b-cs').checked = !!dec.bootstrap.crowdsec;
  document.getElementById('b-docker').checked = !!dec.bootstrap.docker;
  document.getElementById('b-bbr').checked = !!dec.bootstrap.kernel_bbr_quic_tuning;
  document.getElementById('boot-out').textContent = d.rendered;
}
document.getElementById('boot-form').addEventListener('submit', async (e)=>{
  e.preventDefault();
  const r = await fetch('/_qorweb/api/bootstrap-plan', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
    web_engine: document.getElementById('b-engine').value,
    php_version: document.getElementById('b-php').value,
    waf: document.getElementById('b-waf').value,
    firewall: document.getElementById('b-fw').value,
    ssl: document.getElementById('b-ssl').value,
    fail2ban: document.getElementById('b-f2b').checked,
    crowdsec: document.getElementById('b-cs').checked,
    docker: document.getElementById('b-docker').checked,
    kernel_bbr_quic_tuning: document.getElementById('b-bbr').checked,
    domain: document.getElementById('b-domain').value,
    email: document.getElementById('b-email').value
  })});
  const d = await r.json();
  document.getElementById('boot-out').textContent = d.rendered || JSON.stringify(d, null, 2);
});
async function refreshWaf(){
  const r = await fetch('/_qorweb/api/waf');
  if(!r.ok) return;
  const d = await r.json();
  const tb = document.getElementById('waf-tbody');
  if(!d.events || !d.events.length){ tb.innerHTML = '<tr><td colspan="5" style="color:#94a3b8">Henüz WAF olayı yok.</td></tr>'; return; }
  tb.innerHTML = d.events.map(ev => '<tr><td>'+new Date(ev.ts_epoch*1000).toLocaleTimeString()+'</td><td><code>'+ev.ip+'</code></td><td><span class="pill">'+ev.action+'</span></td><td>'+ev.rule+'</td><td><code>'+ev.path+'</code></td></tr>').join('');
}
async function banIp(){
  const ip = document.getElementById('w-ip').value;
  const ttl = parseInt(document.getElementById('w-ttl').value || '1800', 10);
  const r = await fetch('/_qorweb/api/ban', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip, ttl_secs: ttl})});
  const d = await r.json();
  document.getElementById('waf-msg').textContent = d.ok ? ('Karantinaya alındı: ' + ip) : ('Hata: ' + d.error);
  refreshWaf();
}
async function unbanIp(){
  const ip = document.getElementById('w-ip').value;
  const r = await fetch('/_qorweb/api/unban', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip})});
  const d = await r.json();
  document.getElementById('waf-msg').textContent = d.ok ? ('Karantina kaldırıldı: ' + ip) : ('Hata: ' + d.error);
  refreshWaf();
}
document.getElementById('db-form').addEventListener('submit', async (e)=>{
  e.preventDefault();
  const r = await fetch('/_qorweb/api/db-plan', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
    engine: document.getElementById('d-engine').value,
    db_name: document.getElementById('d-name').value,
    db_user: document.getElementById('d-user').value,
    ram_gb: parseInt(document.getElementById('d-ram').value || '16', 10),
    s3_bucket: document.getElementById('d-bucket').value
  })});
  const d = await r.json();
  document.getElementById('db-out').textContent = d.rendered || JSON.stringify(d, null, 2);
});
refreshMetrics();
refreshWaf();
setInterval(()=>{refreshMetrics(); refreshWaf();}, 4000);
</script></body></html>"#;

    TEMPLATE
        .replace("__QORKV_ADDR__", &escape_html(qorkv_addr))
        .replace("__SITE_ROWS__", &site_rows)
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_zero_trust_constant_time_auth() {
        assert!(!is_authorized(None, "", "", ""));
        assert!(!is_authorized(Some("qorweb-secret-123"), "", "", ""));
        assert!(is_authorized(
            Some("qorweb-secret-123"),
            "Bearer qorweb-secret-123",
            "",
            ""
        ));
        assert!(is_authorized(
            Some("qorweb-secret-123"),
            "",
            "",
            "foo=1; qorweb_admin=qorweb-secret-123"
        ));
        assert!(!is_authorized(
            Some("qorweb-secret-123"),
            "Bearer wrong-token",
            "",
            ""
        ));
    }
}
