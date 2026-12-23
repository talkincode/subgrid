//! Frameless SSR HTML templates and embedded static assets (bilingual en / zh-CN,
//! dual light/dark theme via CSS light-dark(), zero frontend frameworks).

use crate::config::AppConfig;
use subgrid_store::auth::{AuditEvent, OperatorRecord, PasskeyRecord};
use subgrid_store::{DashboardSummary, OperatorCapability, OperatorLevel};

pub const CSS: &str = include_str!("../assets/console/console.css");
pub const JS: &str = include_str!("../assets/console/console.js");
pub const LOGO_SVG: &str = include_str!("../assets/console/logo.svg");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locale {
    En,
    ZhCn,
}

impl Locale {
    pub fn parse(raw: Option<&str>, default_locale: &str) -> Self {
        let pick = raw.unwrap_or(default_locale);
        if pick.eq_ignore_ascii_case("zh-cn") || pick.eq_ignore_ascii_case("zh") {
            Self::ZhCn
        } else {
            Self::En
        }
    }

    pub const fn html_lang(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::ZhCn => "zh-CN",
        }
    }

    pub const fn toggle_code(self) -> &'static str {
        match self {
            Self::En => "zh-CN",
            Self::ZhCn => "en",
        }
    }

    pub const fn toggle_label(self) -> &'static str {
        match self {
            Self::En => "中文",
            Self::ZhCn => "EN",
        }
    }
}

pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_shell(
    title: &str,
    locale: Locale,
    version: &str,
    active_nav: &str,
    operator: Option<&OperatorRecord>,
    csrf_token: Option<&str>,
    body: &str,
) -> String {
    let lang = locale.html_lang();
    let csrf_meta = csrf_token
        .map(|t| format!(r#"<meta name="subgrid-csrf" content="{}">"#, escape_html(t)))
        .unwrap_or_default();

    let (nav_overview, nav_ops, nav_audit, btn_theme, btn_logout) = match locale {
        Locale::En => (
            "Overview",
            "Operators & Passkeys",
            "Audit Trail",
            "Theme",
            "Sign out",
        ),
        Locale::ZhCn => ("总览", "操作员与通行密钥", "审计日志", "主题", "退出登录"),
    };

    let nav_html = if let Some(op) = operator {
        let audit_link = if op.access().allows(OperatorCapability::Audit) {
            format!(
                r#"<a href="/console/audit?lang={lang}" class="sg-nav-link{active}">{nav_audit}</a>"#,
                active = if active_nav == "audit" {
                    " is-active"
                } else {
                    ""
                },
            )
        } else {
            String::new()
        };
        format!(
            r#"<nav class="sg-nav">
              <a href="/console/?lang={lang}" class="sg-nav-link{ov_act}">{nav_overview}</a>
              <a href="/console/operators?lang={lang}" class="sg-nav-link{op_act}">{nav_ops}</a>
              {audit_link}
            </nav>"#,
            ov_act = if active_nav == "overview" {
                " is-active"
            } else {
                ""
            },
            op_act = if active_nav == "operators" {
                " is-active"
            } else {
                ""
            },
        )
    } else {
        String::new()
    };

    let user_actions = if let Some(op) = operator {
        format!(
            r#"<span class="sg-badge">{user} · {role}</span>
            <button type="button" class="sg-btn" data-logout-btn>{btn_logout}</button>"#,
            user = escape_html(&op.username),
            role = op.access_level.as_str(),
        )
    } else {
        String::new()
    };

    let toggle_code = locale.toggle_code();
    let toggle_label = locale.toggle_label();

    format!(
        r#"<!doctype html>
<html lang="{lang}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  {csrf_meta}
  <title>{title} — Subgrid</title>
  <link rel="stylesheet" href="/console/assets/console.css">
</head>
<body>
  <div class="sg-shell">
    <header class="sg-topbar">
      <div class="sg-brand">
        <img src="/console/assets/logo.svg" alt="Subgrid" width="24" height="24">
        <div class="sg-brand-title">
          <strong>Subgrid</strong>
          <small>Subnetra NOC Console · v{version}</small>
        </div>
      </div>
      {nav_html}
      <div class="sg-actions">
        {user_actions}
        <a class="sg-btn" href="?lang={toggle_code}">{toggle_label}</a>
        <button type="button" class="sg-btn" data-theme-toggle>{btn_theme}</button>
      </div>
    </header>
    {body}
  </div>
  <script src="/console/assets/console.js" defer></script>
</body>
</html>"#,
        title = escape_html(title),
        version = escape_html(version),
    )
}

pub fn render_login(
    locale: Locale,
    version: &str,
    tls_enabled: bool,
    has_operators: bool,
) -> String {
    let (heading, sub, user_lbl, pass_lbl, sign_in, passkey_btn, bootstrap_note, tls_badge) =
        match locale {
            Locale::En => (
                "Operator Sign In",
                "Authenticate with Argon2id password or WebAuthn Passkey.",
                "Username",
                "Password",
                "Sign in with Password",
                "Sign in with Passkey",
                "No operators exist yet. Run <code>subgrid-server --bootstrap-admin</code> to create the initial administrator.",
                if tls_enabled {
                    "TLS 1.3"
                } else {
                    "Loopback Dev HTTP"
                },
            ),
            Locale::ZhCn => (
                "操作员登录",
                "使用 Argon2id 密码或 WebAuthn 通行密钥（Passkey）登录控制台。",
                "用户名",
                "密码",
                "密码登录",
                "使用 Passkey 登录",
                "尚未创建操作员。请先运行 <code>subgrid-server --bootstrap-admin</code> 初始化管理员。",
                if tls_enabled {
                    "TLS 1.3"
                } else {
                    "本机开发 HTTP"
                },
            ),
        };

    let notice = if !has_operators {
        format!(r#"<p class="sg-alert">{bootstrap_note}</p>"#)
    } else {
        String::new()
    };

    let body = format!(
        r#"<main class="sg-main sg-auth-wrap">
      <section class="sg-panel sg-auth-card">
        <div class="sg-panel-head">
          <h2>{heading}</h2>
          <span class="sg-badge">{tls_badge}</span>
        </div>
        <p class="sg-muted">{sub}</p>
        {notice}
        <form class="sg-form" data-login-form>
          <label class="sg-field">
            <span>{user_lbl}</span>
            <input type="text" name="username" autocomplete="username webauthn" required>
          </label>
          <label class="sg-field">
            <span>{pass_lbl}</span>
            <input type="password" name="password" autocomplete="current-password" required>
          </label>
          <div class="sg-form-actions">
            <button type="submit" class="sg-btn sg-btn-primary">{sign_in}</button>
            <button type="button" class="sg-btn" data-passkey-login-btn>{passkey_btn}</button>
          </div>
          <p class="sg-status" data-auth-status aria-live="polite"></p>
        </form>
      </section>
    </main>"#
    );

    render_shell(heading, locale, version, "login", None, None, &body)
}

#[allow(clippy::too_many_arguments)]
pub fn render_overview(
    cfg: &AppConfig,
    summary: &DashboardSummary,
    schema_version: i64,
    version: &str,
    locale: Locale,
    operator: &OperatorRecord,
    csrf_token: &str,
    recent_audit: &[AuditEvent],
) -> String {
    let (title, kpi_hubs, kpi_nodes, kpi_ops, kpi_audit, sec_title, hub_title) = match locale {
        Locale::En => (
            "Overview",
            "Hubs",
            "Nodes (Online / Total)",
            "Active Operators / Passkeys",
            "Audit Events",
            "Recent Security & Audit Events",
            "Default Hub & Control Plane",
        ),
        Locale::ZhCn => (
            "总览",
            "Hub 节点",
            "节点（在线 / 总数）",
            "活跃操作员 / Passkey",
            "审计事件",
            "近期安全与审计事件",
            "默认 Hub 与控制面",
        ),
    };

    let audit_rows = if recent_audit.is_empty() {
        r#"<li><span class="sg-muted">No audit events recorded yet.</span></li>"#.to_owned()
    } else {
        recent_audit
            .iter()
            .take(8)
            .map(|ev| {
                let badge = if ev.outcome == "ok" {
                    "sg-good"
                } else {
                    "sg-warn"
                };
                format!(
                    r#"<li><div><span class="sg-code">{action}</span><small>{actor} → {tt}:{tid} · {detail}</small></div><span class="sg-badge {badge}">{outcome}</span></li>"#,
                    action = escape_html(&ev.action),
                    actor = escape_html(&ev.actor_id),
                    tt = escape_html(&ev.target_type),
                    tid = escape_html(&ev.target_id),
                    detail = escape_html(&ev.detail),
                    outcome = escape_html(&ev.outcome),
                )
            })
            .collect::<Vec<_>>()
            .join("
")
    };

    let body = format!(
        r#"<main class="sg-main">
      <section class="sg-kpi-grid">
        <article class="sg-kpi">
          <div class="sg-kpi-label">{kpi_hubs}</div>
          <div class="sg-kpi-value">{hubs}</div>
          <div class="sg-kpi-meta">{hub_id} · {subnet}</div>
        </article>
        <article class="sg-kpi">
          <div class="sg-kpi-label">{kpi_nodes}</div>
          <div class="sg-kpi-value">{online} / {nodes}</div>
          <div class="sg-kpi-meta">Pending Device Flow: {pending_df}</div>
        </article>
        <article class="sg-kpi">
          <div class="sg-kpi-label">{kpi_ops}</div>
          <div class="sg-kpi-value">{ops} / {pks}</div>
          <div class="sg-kpi-meta">Role: {role} (rev {rev})</div>
        </article>
        <article class="sg-kpi">
          <div class="sg-kpi-label">{kpi_audit}</div>
          <div class="sg-kpi-value">{audits}</div>
          <div class="sg-kpi-meta">SQLite STRICT · schema v{schema_version}</div>
        </article>
      </section>

      <div class="sg-split">
        <section class="sg-panel">
          <div class="sg-panel-head">
            <h2>{hub_title}</h2>
            <span class="sg-badge sg-good">{tls_mode}</span>
          </div>
          <ul class="sg-list">
            <li><div><strong>{hub_name}</strong><small>{endpoint}</small></div><span class="sg-code">id={local_id}</span></li>
            <li><div><strong>Authoritative Supernet</strong><small>RFC 1918 only (CGNAT rejected)</small></div><span class="sg-code">{supernet}</span></li>
            <li><div><strong>UDS Control Socket</strong><small>0600 local data-plane boundary</small></div><span class="sg-code">{uds}</span></li>
          </ul>
        </section>

        <section class="sg-panel">
          <div class="sg-panel-head">
            <h2>{sec_title}</h2>
            <span class="sg-muted">Latest 8</span>
          </div>
          <ul class="sg-list">
            {audit_rows}
          </ul>
        </section>
      </div>
    </main>"#,
        hubs = summary.hub_count,
        hub_id = escape_html(&cfg.default_hub.id),
        subnet = escape_html(&cfg.ipam.default_hub_subnet),
        online = summary.online_nodes,
        nodes = summary.node_count,
        pending_df = summary.pending_device_flows,
        ops = summary.operator_count,
        pks = summary.passkey_count,
        role = operator.access_level.as_str(),
        rev = operator.revision,
        audits = summary.audit_event_count,
        tls_mode = if cfg.server.tls_enabled() {
            "TLS 1.3"
        } else {
            "Loopback HTTP"
        },
        hub_name = escape_html(&cfg.default_hub.display_name),
        endpoint = escape_html(&cfg.default_hub.endpoint),
        local_id = cfg.default_hub.local_id,
        supernet = escape_html(&cfg.ipam.supernet),
        uds = escape_html(&cfg.default_hub.uds_socket),
    );

    render_shell(
        title,
        locale,
        version,
        "overview",
        Some(operator),
        Some(csrf_token),
        &body,
    )
}

pub fn render_operators(
    version: &str,
    locale: Locale,
    current: &OperatorRecord,
    csrf_token: &str,
    my_passkeys: &[PasskeyRecord],
    all_operators: Option<&[OperatorRecord]>,
) -> String {
    let (title, my_pk_title, add_pk_btn, ops_title) = match locale {
        Locale::En => (
            "Operators & Passkeys",
            "My Passkeys (WebAuthn ES256)",
            "Register Passkey",
            "All Operators (Admin)",
        ),
        Locale::ZhCn => (
            "操作员与通行密钥",
            "我的通行密钥（WebAuthn ES256）",
            "注册 Passkey",
            "全部操作员（管理员）",
        ),
    };

    let pk_rows = if my_passkeys.is_empty() {
        r#"<li><span class="sg-muted">No passkeys registered yet.</span></li>"#.to_owned()
    } else {
        my_passkeys
            .iter()
            .map(|pk| {
                let id_b64 = crate::webauthn::encode_b64url(&pk.credential_id);
                format!(
                    r#"<li><div><strong>{label}</strong><small class="sg-code">{id_short}…</small></div><button type="button" class="sg-btn" data-delete-passkey="{id_b64}">Remove</button></li>"#,
                    label = escape_html(&pk.label),
                    id_short = escape_html(&id_b64.chars().take(16).collect::<String>()),
                    id_b64 = escape_html(&id_b64),
                )
            })
            .collect::<Vec<_>>()
            .join("
")
    };

    let admin_panel = if current.access_level == OperatorLevel::Admin {
        let rows = all_operators
            .unwrap_or(&[])
            .iter()
            .map(|op| {
                let status = if op.enabled { "enabled" } else { "disabled" };
                let badge = if op.enabled { "sg-good" } else { "sg-warn" };
                format!(
                    r#"<li><div><strong>{user}</strong> <span class="sg-muted">({name})</span><small>role={role} · caps={caps} · rev={rev} · passkey_required={pkr}</small></div><span class="sg-badge {badge}">{status}</span></li>"#,
                    user = escape_html(&op.username),
                    name = escape_html(&op.display_name),
                    role = op.access_level.as_str(),
                    caps = op.capabilities,
                    rev = op.revision,
                    pkr = op.passkey_required,
                )
            })
            .collect::<Vec<_>>()
            .join("
");

        format!(
            r#"<section class="sg-panel">
          <div class="sg-panel-head">
            <h2>{ops_title}</h2>
            <span class="sg-muted">Two-step review required for mutations</span>
          </div>
          <ul class="sg-list">{rows}</ul>
        </section>"#
        )
    } else {
        String::new()
    };

    let body = format!(
        r#"<main class="sg-main">
      <div class="sg-split">
        <section class="sg-panel">
          <div class="sg-panel-head">
            <h2>{my_pk_title}</h2>
            <button type="button" class="sg-btn sg-btn-primary" data-register-passkey-btn>{add_pk_btn}</button>
          </div>
          <ul class="sg-list">{pk_rows}</ul>
          <p class="sg-status" data-passkey-status aria-live="polite"></p>
        </section>
        {admin_panel}
      </div>
    </main>"#
    );

    render_shell(
        title,
        locale,
        version,
        "operators",
        Some(current),
        Some(csrf_token),
        &body,
    )
}

pub fn render_audit(
    version: &str,
    locale: Locale,
    current: &OperatorRecord,
    csrf_token: &str,
    events: &[AuditEvent],
) -> String {
    let title = match locale {
        Locale::En => "Audit Trail",
        Locale::ZhCn => "审计日志",
    };
    let rows = if events.is_empty() {
        r#"<li><span class="sg-muted">No audit events found.</span></li>"#.to_owned()
    } else {
        events
            .iter()
            .map(|ev| {
                let badge = if ev.outcome == "ok" {
                    "sg-good"
                } else {
                    "sg-warn"
                };
                format!(
                    r#"<li><div><span class="sg-code">#{id} {action}</span><small>{actor} → {tt}:{tid} · {detail}</small></div><span class="sg-badge {badge}">{outcome}</span></li>"#,
                    id = ev.id,
                    action = escape_html(&ev.action),
                    actor = escape_html(&ev.actor_id),
                    tt = escape_html(&ev.target_type),
                    tid = escape_html(&ev.target_id),
                    detail = escape_html(&ev.detail),
                    outcome = escape_html(&ev.outcome),
                )
            })
            .collect::<Vec<_>>()
            .join("
")
    };

    let body = format!(
        r#"<main class="sg-main">
      <section class="sg-panel">
        <div class="sg-panel-head">
          <h2>{title}</h2>
          <span class="sg-muted">Showing {count} events</span>
        </div>
        <ul class="sg-list">{rows}</ul>
      </section>
    </main>"#,
        count = events.len(),
    );

    render_shell(
        title,
        locale,
        version,
        "audit",
        Some(current),
        Some(csrf_token),
        &body,
    )
}

pub fn render_forbidden(version: &str, locale: Locale, current: &OperatorRecord) -> String {
    let (title, msg) = match locale {
        Locale::En => (
            "Access Denied",
            "Your operator role or capability mask does not permit access to this view.",
        ),
        Locale::ZhCn => (
            "拒绝访问",
            "您当前的操作员角色或能力权限不足，无法访问此页面。",
        ),
    };
    let body = format!(
        r#"<main class="sg-main">
      <section class="sg-panel">
        <div class="sg-panel-head"><h2>{title}</h2><span class="sg-badge sg-warn">403</span></div>
        <p class="sg-muted">{msg}</p>
      </section>
    </main>"#
    );
    render_shell(title, locale, version, "", Some(current), None, &body)
}
