//! Frameless SSR HTML templates and embedded static assets (bilingual en / zh-CN,
//! dual light/dark theme via CSS light-dark(), zero frontend frameworks).

use crate::config::AppConfig;
use crate::diagnostics::DiagnosticsCounts;
use crate::http_m4::NodeDiagnosticSummary;
use crate::reload::CompiledHubConfig;
use subgrid_store::auth::{AuditEvent, OperatorRecord, PasskeyRecord};
use subgrid_store::diagnostics::ProbeRunRecord;
use subgrid_store::nodes::{
    HubRecord, LanGroupRecord, NodeRecord, OfflineBundleRecord, ReloadSnapshotRecord,
};
use subgrid_store::onboarding::{DeviceFlowRequestRecord, EnrollmentTokenRecord};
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

pub(crate) fn render_shell(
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

    let (
        nav_overview,
        nav_nodes,
        nav_hub,
        nav_onboard,
        nav_diag,
        nav_ops,
        nav_audit,
        btn_theme,
        btn_logout,
    ) = match locale {
        Locale::En => (
            "Overview",
            "Nodes & LANs",
            "Hub & Reload",
            "Onboarding",
            "Diagnostics",
            "Operators & Passkeys",
            "Audit Trail",
            "Theme",
            "Sign out",
        ),
        Locale::ZhCn => (
            "总览",
            "节点与局域网组",
            "Hub 与热重载",
            "接入管理",
            "链路诊断",
            "操作员与通行密钥",
            "审计日志",
            "主题",
            "退出登录",
        ),
    };

    let nav_html = if let Some(op) = operator {
        let diag_link = if op.access().allows(OperatorCapability::Diagnostics) {
            format!(
                r#"<a href="/console/diagnostics?lang={lang}" class="sg-nav-link{active}">{nav_diag}</a>"#,
                active = if active_nav == "diagnostics" {
                    " is-active"
                } else {
                    ""
                },
            )
        } else {
            String::new()
        };
        let nav_cluster = match locale {
            Locale::En => "Cluster & Backup",
            Locale::ZhCn => "集群与备份",
        };
        let cluster_link = if matches!(op.access().level(), subgrid_store::OperatorLevel::Admin) {
            format!(
                r#"<a href="/console/cluster?lang={lang}" class="sg-nav-link{active}">{nav_cluster}</a>"#,
                active = if active_nav == "cluster" {
                    " is-active"
                } else {
                    ""
                },
            )
        } else {
            String::new()
        };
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
              <a href="/console/nodes?lang={lang}" class="sg-nav-link{nd_act}">{nav_nodes}</a>
              <a href="/console/hub?lang={lang}" class="sg-nav-link{hb_act}">{nav_hub}</a>
              <a href="/console/onboarding?lang={lang}" class="sg-nav-link{ob_act}">{nav_onboard}</a>
              {diag_link}
              {cluster_link}
              <a href="/console/operators?lang={lang}" class="sg-nav-link{op_act}">{nav_ops}</a>
              {audit_link}
            </nav>"#,
            ov_act = if active_nav == "overview" {
                " is-active"
            } else {
                ""
            },
            nd_act = if active_nav == "nodes" {
                " is-active"
            } else {
                ""
            },
            hb_act = if active_nav == "hub" {
                " is-active"
            } else {
                ""
            },
            ob_act = if active_nav == "onboarding" {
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

#[allow(dead_code)]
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

pub fn render_nodes(
    cfg: &AppConfig,
    version: &str,
    locale: Locale,
    current: &OperatorRecord,
    csrf_token: &str,
    nodes: &[NodeRecord],
    groups: &[LanGroupRecord],
) -> String {
    let (title, nodes_title, add_node_title, groups_title, add_group_title, btn_add, btn_group) =
        match locale {
            Locale::En => (
                "Nodes & LAN Groups",
                "Managed Nodes",
                "Provision Node",
                "LAN Groups",
                "Create LAN Group",
                "Create Node",
                "Create Group",
            ),
            Locale::ZhCn => (
                "节点与局域网组",
                "受管节点",
                "新增节点",
                "局域网互通组",
                "新建互通组",
                "创建节点",
                "创建互通组",
            ),
        };

    let can_onboard = current.access().allows(OperatorCapability::Onboarding);
    let can_profile = current.access().allows(OperatorCapability::NodeProfile);
    let can_route = current.access().allows(OperatorCapability::Routing);

    let node_rows = if nodes.is_empty() {
        r#"<li><span class="sg-muted">No nodes provisioned yet.</span></li>"#.to_owned()
    } else {
        nodes
            .iter()
            .map(|n| {
                let exports_text = if n.exports.is_empty() {
                    "—".to_owned()
                } else {
                    n.exports.join(", ")
                };
                let badge = if n.status == "suspended" {
                    "sg-warn"
                } else {
                    "sg-good"
                };
                let actions = format!(
                    "{bundle_btns}{toggle_btn}{del_btn}",
                    bundle_btns = if can_onboard && n.status != "suspended" {
                        format!(
                            r#"<button type="button" class="sg-btn" data-issue-bundle="{id}" data-bundle-format="routeros_rsc">.rsc</button>
                               <button type="button" class="sg-btn" data-issue-bundle="{id}" data-bundle-format="json">.json</button>
                               <button type="button" class="sg-btn" data-issue-bundle="{id}" data-bundle-format="openwrt">OpenWrt</button>
                               <button type="button" class="sg-btn" data-issue-bundle="{id}" data-bundle-format="linux-systemd">systemd</button>"#,
                            id = escape_html(&n.id)
                        )
                    } else {
                        String::new()
                    },
                    toggle_btn = if can_profile {
                        let next_enabled = if n.status == "suspended" { "true" } else { "false" };
                        let label = if n.status == "suspended" { "Enable" } else { "Suspend" };
                        format!(
                            r#"<button type="button" class="sg-btn" data-toggle-node="{id}" data-next-enabled="{next_enabled}">{label}</button>"#,
                            id = escape_html(&n.id)
                        )
                    } else {
                        String::new()
                    },
                    del_btn = if can_profile {
                        format!(
                            r#"<button type="button" class="sg-btn" data-delete-node="{id}">Delete</button>"#,
                            id = escape_html(&n.id)
                        )
                    } else {
                        String::new()
                    },
                );
                format!(
                    r#"<li>
                      <div>
                        <span class="sg-code">#{pid} {name}</span>
                        <span class="sg-badge {badge}">{status}</span>
                        <small>{dname} · {ntype} · {ip} · MTU {mtu} · exports: {exports}</small>
                      </div>
                      <div class="sg-actions">{actions}</div>
                    </li>"#,
                    pid = n.peer_id,
                    name = escape_html(&n.name),
                    status = escape_html(&n.status),
                    dname = escape_html(&n.display_name),
                    ntype = n.node_type.as_str(),
                    ip = escape_html(&n.overlay_ip),
                    mtu = n.mtu,
                    exports = escape_html(&exports_text),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let create_node_panel = if can_onboard {
        format!(
            r#"<section class="sg-panel">
          <div class="sg-panel-head">
            <h2>{add_node_title}</h2>
            <span class="sg-muted">{subnet}</span>
          </div>
          <form class="sg-form" data-create-node-form>
            <input name="name" placeholder="node-name (e.g. bj-office-gw)" required>
            <input name="display_name" placeholder="Display Name" required>
            <select name="node_type">
              <option value="general_host">general_host</option>
              <option value="network_device">network_device</option>
              <option value="edge_node">edge_node</option>
            </select>
            <input name="exports" placeholder="Exported RFC1918 CIDRs (comma-separated, optional)">
            <button type="submit" class="sg-btn sg-btn-primary">{btn_add}</button>
          </form>
          <p class="sg-status" data-node-status aria-live="polite"></p>
        </section>"#,
            subnet = escape_html(&cfg.ipam.default_hub_subnet),
        )
    } else {
        String::new()
    };

    let group_rows = if groups.is_empty() {
        r#"<li><span class="sg-muted">No LAN groups configured.</span></li>"#.to_owned()
    } else {
        groups
            .iter()
            .map(|g| {
                let del_btn = if can_route {
                    format!(
                        r#"<button type="button" class="sg-btn" data-delete-group="{id}">Delete</button>"#,
                        id = escape_html(&g.id)
                    )
                } else {
                    String::new()
                };
                format!(
                    r#"<li><div><span class="sg-code">{name}</span><small>members: {members}</small></div><div>{del_btn}</div></li>"#,
                    name = escape_html(&g.name),
                    members = escape_html(&g.member_names.join(", ")),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let create_group_panel = if can_route {
        format!(
            r#"<section class="sg-panel">
          <div class="sg-panel-head">
            <h2>{add_group_title}</h2>
            <span class="sg-muted">Symmetric routed_hub ACL</span>
          </div>
          <form class="sg-form" data-create-group-form>
            <input name="name" placeholder="group-name (e.g. office-mesh)" required>
            <input name="member_node_ids" placeholder="Node IDs (comma-separated, >= 2)" required>
            <button type="submit" class="sg-btn sg-btn-primary">{btn_group}</button>
          </form>
          <p class="sg-status" data-group-status aria-live="polite"></p>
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
            <h2>{nodes_title}</h2>
            <span class="sg-muted">{node_count} nodes · Rename/retype preserves IP &amp; PSK</span>
          </div>
          <ul class="sg-list">{node_rows}</ul>
          <p class="sg-status" data-bundle-status aria-live="polite"></p>
        </section>
        {create_node_panel}
      </div>
      <div class="sg-split">
        <section class="sg-panel">
          <div class="sg-panel-head">
            <h2>{groups_title}</h2>
            <span class="sg-muted">{group_count} groups</span>
          </div>
          <ul class="sg-list">{group_rows}</ul>
        </section>
        {create_group_panel}
      </div>
    </main>"#,
        node_count = nodes.len(),
        group_count = groups.len(),
    );

    render_shell(
        title,
        locale,
        version,
        "nodes",
        Some(current),
        Some(csrf_token),
        &body,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn render_hub(
    cfg: &AppConfig,
    version: &str,
    locale: Locale,
    current: &OperatorRecord,
    csrf_token: &str,
    hub: Option<&HubRecord>,
    compiled: Option<&CompiledHubConfig>,
    snapshots: &[ReloadSnapshotRecord],
    bundles: &[OfflineBundleRecord],
    now: i64,
) -> String {
    let (title, hub_title, reload_btn, snap_title, bundle_title) = match locale {
        Locale::En => (
            "Hub Reload & Offline Bundles",
            "Default Hub Live Reload",
            "Compile, --check & Atomic Reload",
            "Reload & Rollback Snapshots",
            "One-Time Offline Bundles",
        ),
        Locale::ZhCn => (
            "Hub 热重载与离线包",
            "默认 Hub 原子热重载",
            "编译、--check 校验并原子重载",
            "重载与回滚快照",
            "一次性离线配置包",
        ),
    };

    let can_route = current.access().allows(OperatorCapability::Routing);
    let rev = hub.map(|h| h.config_revision).unwrap_or(1);
    let role = compiled.map(|c| c.hub_role.as_str()).unwrap_or("hub");
    let peers = compiled.map(|c| c.peer_count).unwrap_or(0);
    let sha_short = compiled
        .map(|c| &c.config_sha256[..16])
        .unwrap_or("unavailable");

    let reload_action = if can_route {
        format!(
            r#"<button type="button" class="sg-btn sg-btn-primary" data-hub-reload-btn>{reload_btn}</button>"#
        )
    } else {
        String::new()
    };

    let snap_rows = if snapshots.is_empty() {
        r#"<li><span class="sg-muted">No reload snapshots recorded yet.</span></li>"#.to_owned()
    } else {
        snapshots
            .iter()
            .map(|s| {
                let badge = if s.status == "applied" {
                    "sg-good"
                } else {
                    "sg-warn"
                };
                format!(
                    r#"<li><div><span class="sg-code">rev {rev} · {role}</span><small>{peers} peers · sha256:{sha} · by {actor} {err}</small></div><span class="sg-badge {badge}">{status}</span></li>"#,
                    rev = s.revision,
                    role = escape_html(&s.hub_role),
                    peers = s.peer_count,
                    sha = escape_html(&s.config_sha256[..12.min(s.config_sha256.len())]),
                    actor = escape_html(&s.triggered_by),
                    err = if s.error_detail.is_empty() {
                        String::new()
                    } else {
                        format!("· {}", escape_html(&s.error_detail))
                    },
                    status = escape_html(&s.status),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let bundle_rows = if bundles.is_empty() {
        r#"<li><span class="sg-muted">No offline bundles issued yet.</span></li>"#.to_owned()
    } else {
        bundles
            .iter()
            .map(|b| {
                let (state_label, badge) = if b.consumed_at.is_some() {
                    ("consumed", "sg-muted")
                } else if now >= b.expires_at {
                    ("expired", "sg-warn")
                } else {
                    ("active", "sg-good")
                };
                format!(
                    r#"<li><div><span class="sg-code">{node} · {fmt}</span><small>id={id} · by {actor} · exp={exp}</small></div><span class="sg-badge {badge}">{state_label}</span></li>"#,
                    node = escape_html(&b.node_name),
                    fmt = b.format.as_str(),
                    id = escape_html(&b.id),
                    actor = escape_html(&b.created_by),
                    exp = b.expires_at,
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let body = format!(
        r#"<main class="sg-main">
      <section class="sg-panel">
        <div class="sg-panel-head">
          <h2>{hub_title}</h2>
          {reload_action}
        </div>
        <ul class="sg-list">
          <li><div><span class="sg-code">{hub_id}</span><small>config={cfg_path} · uds={uds}</small></div><span class="sg-badge sg-good">rev {rev} · {role}</span></li>
          <li><div><span class="sg-code">Candidate Preview</span><small>{peers} active peers · sha256:{sha_short}…</small></div><span class="sg-badge">zero plaintext PSK in SQLite</span></li>
        </ul>
        <p class="sg-status" data-hub-reload-status aria-live="polite"></p>
      </section>
      <div class="sg-split">
        <section class="sg-panel">
          <div class="sg-panel-head">
            <h2>{snap_title}</h2>
            <span class="sg-muted">{snap_count} records</span>
          </div>
          <ul class="sg-list">{snap_rows}</ul>
        </section>
        <section class="sg-panel">
          <div class="sg-panel-head">
            <h2>{bundle_title}</h2>
            <span class="sg-muted">{bundle_count} issued</span>
          </div>
          <ul class="sg-list">{bundle_rows}</ul>
        </section>
      </div>
    </main>"#,
        hub_id = escape_html(&cfg.default_hub.id),
        cfg_path = escape_html(&cfg.default_hub.config_path),
        uds = escape_html(&cfg.default_hub.uds_socket),
        snap_count = snapshots.len(),
        bundle_count = bundles.len(),
    );

    render_shell(
        title,
        locale,
        version,
        "hub",
        Some(current),
        Some(csrf_token),
        &body,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn render_onboarding(
    locale: Locale,
    operator: &OperatorRecord,
    csrf_token: &str,
    requests: &[DeviceFlowRequestRecord],
    tokens: &[EnrollmentTokenRecord],
    lan_groups: &[LanGroupRecord],
    signing_key_id: &str,
    signing_public_key: &str,
    version: &str,
) -> String {
    let can_onboard = operator.access().allows(OperatorCapability::Onboarding);
    let (
        title,
        df_heading,
        df_empty,
        tok_heading,
        tok_empty,
        key_heading,
        approve_lbl,
        deny_lbl,
        revoke_lbl,
        create_tok_lbl,
        ro_notice,
    ) = match locale {
        Locale::En => (
            "Onboarding & Signed Sync",
            "Device Flow Requests (RFC 8628)",
            "No Device Flow requests yet.",
            "Scoped Pre-Auth Enrollment Tokens",
            "No enrollment tokens issued yet.",
            "Hub Ed25519 Config Signing Key",
            "Approve",
            "Deny",
            "Revoke",
            "Issue Pre-Auth Token",
            "Read-only view (Onboarding capability required to approve requests or manage tokens).",
        ),
        Locale::ZhCn => (
            "节点接入与签名同步",
            "Device Flow 零粘贴接入请求（RFC 8628）",
            "暂无 Device Flow 接入请求。",
            "作用域预授权令牌（Pre-Auth Tokens）",
            "尚未签发预授权令牌。",
            "Hub Ed25519 配置签名公钥",
            "批准",
            "拒绝",
            "吊销",
            "签发预授权令牌",
            "只读视图（需要 Onboarding 权限才能审批请求或管理令牌）。",
        ),
    };

    let df_rows = if requests.is_empty() {
        format!(r#"<tr><td colspan="7" class="sg-muted">{df_empty}</td></tr>"#)
    } else {
        requests
            .iter()
            .map(|r| {
                let actions = if can_onboard && r.state == "pending" {
                    format!(
                        r#"<button type="button" class="sg-btn sg-btn-sm" data-df-approve="{code}">{approve_lbl}</button>
                           <button type="button" class="sg-btn sg-btn-sm" data-df-deny="{code}">{deny_lbl}</button>"#,
                        code = escape_html(&r.user_code)
                    )
                } else {
                    "—".to_owned()
                };
                format!(
                    r#"<tr>
                        <td><code>{}</code></td>
                        <td>{}</td>
                        <td>{}</td>
                        <td><code>{}</code></td>
                        <td><code>{}</code></td>
                        <td>{}</td>
                        <td>{actions}</td>
                    </tr>"#,
                    escape_html(&r.user_code),
                    escape_html(&r.requested_name),
                    escape_html(r.node_type.as_str()),
                    escape_html(r.reserved_overlay_ip.as_deref().unwrap_or("-")),
                    escape_html(&r.underlay_subnets.join(", ")),
                    escape_html(&r.state),
                )
            })
            .collect::<Vec<_>>()
            .join("
")
    };

    let group_options = lan_groups
        .iter()
        .map(|g| {
            format!(
                r#"<option value="{}">{}</option>"#,
                escape_html(&g.id),
                escape_html(&g.name)
            )
        })
        .collect::<Vec<_>>()
        .join(
            "
",
        );

    let create_tok_form = if can_onboard {
        format!(
            r#"<form class="sg-form-inline" data-create-enrtok-form>
                <select name="node_type" class="sg-input">
                    <option value="general_host">general_host</option>
                    <option value="network_device">network_device</option>
                    <option value="edge_node">edge_node</option>
                </select>
                <input name="max_uses" type="number" min="1" max="10000" value="1" class="sg-input" placeholder="max_uses" required>
                <input name="ttl_secs" type="number" min="60" max="2592000" value="86400" class="sg-input" placeholder="TTL (s)" required>
                <select name="lan_group_id" class="sg-input">
                    <option value="">(no LAN group scope)</option>
                    {group_options}
                </select>
                <input name="description" type="text" maxlength="256" class="sg-input" placeholder="Description">
                <button type="submit" class="sg-btn">{create_tok_lbl}</button>
            </form>
            <p class="sg-muted" data-enrtok-status></p>"#
        )
    } else {
        format!(r#"<p class="sg-muted">{ro_notice}</p>"#)
    };

    let tok_rows = if tokens.is_empty() {
        format!(r#"<tr><td colspan="7" class="sg-muted">{tok_empty}</td></tr>"#)
    } else {
        tokens
            .iter()
            .map(|t| {
                let status = if t.revoked_at.is_some() {
                    "revoked"
                } else if t.used_count >= t.max_uses {
                    "exhausted"
                } else {
                    "active"
                };
                let revoke_btn = if can_onboard && t.revoked_at.is_none() {
                    format!(
                        r#"<button type="button" class="sg-btn sg-btn-sm" data-revoke-enrtok="{}">{revoke_lbl}</button>"#,
                        escape_html(&t.id)
                    )
                } else {
                    "—".to_owned()
                };
                format!(
                    r#"<tr>
                        <td><code>{}</code></td>
                        <td>{}</td>
                        <td><code>{}</code></td>
                        <td>{}/{}</td>
                        <td>{}</td>
                        <td>{}</td>
                        <td>{revoke_btn}</td>
                    </tr>"#,
                    escape_html(&t.id),
                    escape_html(t.node_type.as_str()),
                    escape_html(t.lan_group_id.as_deref().unwrap_or("-")),
                    t.used_count,
                    t.max_uses,
                    escape_html(&t.description),
                    escape_html(status),
                )
            })
            .collect::<Vec<_>>()
            .join("
")
    };

    let body = format!(
        r#"<section class="sg-card">
            <h2>{df_heading}</h2>
            <p class="sg-muted" data-df-status></p>
            <table class="sg-table">
                <thead>
                    <tr>
                        <th>Code</th>
                        <th>Node</th>
                        <th>Type</th>
                        <th>Reserved IP</th>
                        <th>Underlay</th>
                        <th>State</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>{df_rows}</tbody>
            </table>
        </section>
        <section class="sg-card">
            <h2>{tok_heading}</h2>
            {create_tok_form}
            <table class="sg-table">
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>Scope</th>
                        <th>LAN Group</th>
                        <th>Uses</th>
                        <th>Description</th>
                        <th>Status</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>{tok_rows}</tbody>
            </table>
        </section>
        <section class="sg-card">
            <h2>{key_heading}</h2>
            <p>Key ID: <code>{}</code></p>
            <p>Public Key (Ed25519): <code>{}</code></p>
        </section>"#,
        escape_html(signing_key_id),
        escape_html(signing_public_key),
    );

    render_shell(
        title,
        locale,
        version,
        "onboarding",
        Some(operator),
        Some(csrf_token),
        &body,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn render_diagnostics_page(
    locale: Locale,
    operator: &OperatorRecord,
    csrf_token: &str,
    hub_id: &str,
    counts: &DiagnosticsCounts,
    items: &[NodeDiagnosticSummary],
    recent_probes: &[ProbeRunRecord],
    version: &str,
    topology_svg: &str,
    alerts_panel: &str,
) -> String {
    let (
        title,
        summary_heading,
        poll_btn,
        peers_heading,
        probes_heading,
        lbl_online,
        lbl_degraded,
        lbl_offline,
        lbl_unknown,
        empty_peers,
        empty_probes,
        run_probe_lbl,
    ) = match locale {
        Locale::En => (
            "Diagnostics",
            "Passive Liveness & Drop-Counter Diagnostics",
            "Poll Hub UDS Now",
            "Peer Liveness & Root-Cause Classification",
            "Recent Isolated Active Probe Runs (subgrid-probe)",
            "Online",
            "Degraded",
            "Offline",
            "Unknown",
            "No managed nodes registered on this hub yet.",
            "No active probe runs recorded yet.",
            "Run Probe",
        ),
        Locale::ZhCn => (
            "链路诊断",
            "被动探活与丢包根因诊断",
            "立即轮询 Hub UDS",
            "对等体状态与丢包增量根因分类",
            "近期隔离主动探测记录 (subgrid-probe)",
            "在线",
            "降级",
            "离线",
            "未知",
            "当前 Hub 尚未注册受管节点。",
            "暂无主动探测记录。",
            "执行探测",
        ),
    };

    let peer_rows = if items.is_empty() {
        format!(r#"<tr><td colspan="7" class="sg-muted">{empty_peers}</td></tr>"#)
    } else {
        items
            .iter()
            .map(|item| {
                let (age_str, traffic_str, drops_str, explanation) =
                    if let Some(snap) = &item.latest_snapshot {
                        let age = snap
                            .last_handshake_secs
                            .map(|s| format!("{s}s"))
                            .unwrap_or_else(|| "—".to_owned());
                        let traffic = format!(
                            "+{} rx / +{} tx",
                            snap.drop_deltas.rx_packets_delta, snap.drop_deltas.tx_packets_delta
                        );
                        let drops = format!(
                            "total +{} (auth {}, mtu {}, route {}, nat {})",
                            snap.drop_deltas.total_drops_delta(),
                            snap.drop_deltas.auth_drops_delta + snap.drop_deltas.replay_drops_delta,
                            snap.drop_deltas.mtu_drops_delta,
                            snap.drop_deltas.route_drops_delta,
                            snap.drop_deltas.nat_keepalive_drops_delta,
                        );
                        (age, traffic, drops, snap.explanation.clone())
                    } else {
                        (
                            "—".to_owned(),
                            "—".to_owned(),
                            "—".to_owned(),
                            "Awaiting first passive UDS poll.".to_owned(),
                        )
                    };

                format!(
                    r#"<tr>
                        <td><strong>{}</strong><br><code>{}</code></td>
                        <td><span class="sg-badge">{}</span></td>
                        <td><code>{}</code></td>
                        <td>{}</td>
                        <td><code>{}</code><br><span class="sg-muted">{}</span></td>
                        <td>{}</td>
                        <td>
                            <form class="sg-form-inline" data-probe-form="{}">
                                <select name="mode" class="sg-input">
                                    <option value="tcp">TCP</option>
                                    <option value="pmtu">PMTU</option>
                                    <option value="icmp">ICMP</option>
                                </select>
                                <input name="port" type="number" min="1" max="65535" value="443" class="sg-input sg-input-sm" placeholder="Port">
                                <button type="submit" class="sg-btn sg-btn-sm">{run_probe_lbl}</button>
                            </form>
                        </td>
                    </tr>"#,
                    escape_html(&item.node.name),
                    escape_html(&item.node.overlay_ip),
                    escape_html(item.liveness_state.as_str()),
                    escape_html(item.root_cause.as_str()),
                    escape_html(&age_str),
                    escape_html(&traffic_str),
                    escape_html(&drops_str),
                    escape_html(&explanation),
                    escape_html(&item.node.id),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let probe_rows = if recent_probes.is_empty() {
        format!(r#"<tr><td colspan="7" class="sg-muted">{empty_probes}</td></tr>"#)
    } else {
        recent_probes
            .iter()
            .map(|p| {
                let metric = match (p.rtt_ms, p.pmtu_bytes) {
                    (Some(r), Some(m)) => format!("{r}ms / {m}B"),
                    (Some(r), None) => format!("{r}ms"),
                    (None, Some(m)) => format!("{m}B"),
                    (None, None) => "—".to_owned(),
                };
                format!(
                    r#"<tr>
                        <td><code>{}</code></td>
                        <td><code>{}</code></td>
                        <td>{}</td>
                        <td><span class="sg-badge">{}</span></td>
                        <td><code>{}</code></td>
                        <td><code>{}</code></td>
                        <td>{}</td>
                    </tr>"#,
                    escape_html(&p.node_id),
                    escape_html(&p.target_ip),
                    escape_html(p.probe_kind.as_str()),
                    escape_html(p.status.as_str()),
                    escape_html(&metric),
                    escape_html(p.root_cause_hint.as_str()),
                    escape_html(&p.detail),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let (topo_heading, topo_link) = match locale {
        Locale::En => ("Live Network Topology", "Open topology page"),
        Locale::ZhCn => ("实时网络拓扑", "打开拓扑页面"),
    };
    let lang = locale.html_lang();
    let body = format!(
        r#"<section class="sg-card sg-topology-card">
            <h2>{topo_heading} <a class="sg-muted sg-topo-pagelink" href="/console/topology?lang={lang}">{topo_link}</a></h2>
            {topology_svg}
        </section>
        {alerts_panel}
        <section class="sg-card">
            <h2>{summary_heading} (<code>{}</code>)</h2>
            <div class="sg-grid">
                <div class="sg-stat"><span class="sg-stat-label">{lbl_online}</span><strong>{}</strong></div>
                <div class="sg-stat"><span class="sg-stat-label">{lbl_degraded}</span><strong>{}</strong></div>
                <div class="sg-stat"><span class="sg-stat-label">{lbl_offline}</span><strong>{}</strong></div>
                <div class="sg-stat"><span class="sg-stat-label">{lbl_unknown}</span><strong>{}</strong></div>
            </div>
            <div class="sg-mt-sm">
                <button type="button" class="sg-btn" data-diag-poll-btn>{poll_btn}</button>
                <span class="sg-muted" data-diag-status></span>
            </div>
        </section>
        <section class="sg-card">
            <h2>{peers_heading}</h2>
            <table class="sg-table">
                <thead>
                    <tr>
                        <th>Node / Overlay IP</th>
                        <th>Liveness</th>
                        <th>Root Cause</th>
                        <th>Last Seen</th>
                        <th>Traffic &amp; Drop Deltas</th>
                        <th>Explanation</th>
                        <th>Active Probe</th>
                    </tr>
                </thead>
                <tbody>{peer_rows}</tbody>
            </table>
        </section>
        <section class="sg-card">
            <h2>{probes_heading}</h2>
            <table class="sg-table">
                <thead>
                    <tr>
                        <th>Node ID</th>
                        <th>Target IP</th>
                        <th>Mode</th>
                        <th>Status</th>
                        <th>RTT / PMTU</th>
                        <th>Hint</th>
                        <th>Detail</th>
                    </tr>
                </thead>
                <tbody>{probe_rows}</tbody>
            </table>
        </section>"#,
        escape_html(hub_id),
        counts.online,
        counts.degraded,
        counts.offline,
        counts.unknown,
    );

    render_shell(
        title,
        locale,
        version,
        "diagnostics",
        Some(operator),
        Some(csrf_token),
        &body,
    )
}

/// v0.2 audit log browser: filter form, escaped table, pagination, and JSON/CSV export links.
#[allow(clippy::too_many_arguments)]
pub fn render_audit_browser(
    version: &str,
    locale: Locale,
    current: &OperatorRecord,
    csrf_token: &str,
    q: &crate::http_v02::AuditBrowserQuery,
    filter: &subgrid_store::hygiene::AuditQueryFilter,
    events: &[AuditEvent],
    total: i64,
    error: Option<&str>,
) -> String {
    use crate::http_v02::{audit_query_string, format_utc_iso};
    let zh = matches!(locale, Locale::ZhCn);
    let lang = locale.html_lang();
    let t = |en: &'static str, zhcn: &'static str| if zh { zhcn } else { en };
    let title = t("Audit Trail", "审计日志");
    let limit = filter.effective_limit();
    let offset = filter.effective_offset();

    let prefix_val = q
        .action_prefix
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or(q.action.as_deref())
        .unwrap_or("");
    let val = |v: &Option<String>| escape_html(v.as_deref().unwrap_or("").trim());

    let rows = if events.is_empty() {
        format!(
            r#"<tr><td colspan="7" class="sg-muted">{}</td></tr>"#,
            t(
                "No audit events match the current filters.",
                "没有符合当前筛选条件的审计事件。"
            )
        )
    } else {
        events
            .iter()
            .map(|ev| {
                let badge = if ev.outcome == "ok" { "sg-good" } else { "sg-warn" };
                format!(
                    r#"<tr><td class="sg-code">#{id}</td><td><time datetime="{iso}">{iso}</time></td><td class="sg-code">{actor}</td><td class="sg-code">{action}</td><td>{tt}:<span class="sg-code">{tid}</span></td><td><span class="sg-badge {badge}">{outcome}</span></td><td>{detail}</td></tr>"#,
                    id = ev.id,
                    iso = format_utc_iso(ev.created_at),
                    actor = escape_html(&ev.actor_id),
                    action = escape_html(&ev.action),
                    tt = escape_html(&ev.target_type),
                    tid = escape_html(&ev.target_id),
                    outcome = escape_html(&ev.outcome),
                    detail = escape_html(&ev.detail),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let error_html = error
        .map(|e| {
            format!(
                r#"<p class="sg-badge sg-warn" role="alert">{}: {}</p>"#,
                t("Invalid filter", "筛选条件无效"),
                escape_html(e)
            )
        })
        .unwrap_or_default();

    let shown_from = if events.is_empty() { 0 } else { offset + 1 };
    let shown_to = offset + events.len();
    let prev_link = if offset > 0 {
        format!(
            r#"<a class="sg-btn" rel="prev" href="/console/audit?{}">{}</a>"#,
            audit_query_string(q, lang, offset.saturating_sub(limit), limit, None),
            t("Previous", "上一页")
        )
    } else {
        String::new()
    };
    let next_link = if (shown_to as i64) < total && !events.is_empty() {
        format!(
            r#"<a class="sg-btn" rel="next" href="/console/audit?{}">{}</a>"#,
            audit_query_string(q, lang, offset + limit, limit, None),
            t("Next", "下一页")
        )
    } else {
        String::new()
    };
    let export_qs_json = audit_query_string(q, lang, offset, limit, Some("json"));
    let export_qs_csv = audit_query_string(q, lang, offset, limit, Some("csv"));

    let body = format!(
        r#"<main class="sg-main">
      <section class="sg-panel">
        <div class="sg-panel-head">
          <h2>{title}</h2>
          <span class="sg-muted">{showing} {shown_from}–{shown_to} / {total}</span>
        </div>
        {error_html}
        <form class="sg-form" method="get" action="/console/audit">
          <input type="hidden" name="lang" value="{lang}">
          <label>{lbl_action} <input type="text" name="action_prefix" maxlength="64" value="{v_prefix}" placeholder="node."></label>
          <label>{lbl_actor} <input type="text" name="actor" maxlength="64" value="{v_actor}"></label>
          <label>{lbl_target} <input type="text" name="target_type" maxlength="32" value="{v_target}" placeholder="node"></label>
          <label>{lbl_since} <input type="text" name="since" maxlength="32" value="{v_since}" placeholder="2026-12-01"></label>
          <label>{lbl_until} <input type="text" name="until" maxlength="32" value="{v_until}" placeholder="2026-12-31"></label>
          <label>{lbl_limit} <input type="number" name="limit" min="1" max="500" value="{limit}"></label>
          <div class="sg-form-actions">
            <button type="submit" class="sg-btn sg-btn-primary">{btn_filter}</button>
            <a class="sg-btn" href="/console/audit?lang={lang}">{btn_reset}</a>
            <a class="sg-btn" href="/api/v1/audit?{export_qs_json}">{btn_json}</a>
            <a class="sg-btn" href="/api/v1/audit?{export_qs_csv}">{btn_csv}</a>
          </div>
        </form>
        <div class="sg-table-wrap">
          <table class="sg-table">
            <thead><tr><th>#</th><th>{col_time}</th><th>{lbl_actor}</th><th>{col_action}</th><th>{col_target}</th><th>{col_outcome}</th><th>{col_detail}</th></tr></thead>
            <tbody>
            {rows}
            </tbody>
          </table>
        </div>
        <div class="sg-form-actions">{prev_link} {next_link}</div>
      </section>
    </main>"#,
        showing = t("Showing", "显示"),
        lbl_action = t("Action prefix", "动作前缀"),
        lbl_actor = t("Actor", "操作者"),
        lbl_target = t("Target type", "目标类型"),
        lbl_since = t("Since (UTC)", "起始时间（UTC）"),
        lbl_until = t("Until (UTC)", "结束时间（UTC）"),
        lbl_limit = t("Page size", "每页条数"),
        btn_filter = t("Filter", "筛选"),
        btn_reset = t("Reset", "重置"),
        btn_json = t("Export JSON", "导出 JSON"),
        btn_csv = t("Export CSV", "导出 CSV"),
        col_time = t("Time (UTC)", "时间（UTC）"),
        col_action = t("Action", "动作"),
        col_target = t("Target", "目标"),
        col_outcome = t("Outcome", "结果"),
        col_detail = t("Detail", "详情"),
        v_prefix = escape_html(prefix_val.trim()),
        v_actor = val(&q.actor),
        v_target = val(&q.target_type),
        v_since = val(&q.since),
        v_until = val(&q.until),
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

fn fmt_ts(ts: i64) -> String {
    crate::http_v02::format_utc_iso(ts)
}

/// v0.2 Wave 2 bilingual operator / session / Passkey management view.
#[allow(clippy::too_many_arguments)]
pub fn render_operators_admin(
    version: &str,
    locale: Locale,
    current: &OperatorRecord,
    csrf_token: &str,
    current_session_id: &str,
    my_passkeys: &[PasskeyRecord],
    operators: &[subgrid_store::operators::OperatorAdminView],
    sessions: &[subgrid_store::operators::SessionAdminView],
    passkeys: &[(String, subgrid_store::operators::PasskeyAdminView)],
    key_status: Option<&crate::http_v02::KeyStatus>,
) -> String {
    let zh = locale == Locale::ZhCn;
    let t = |en: &'static str, cn: &'static str| if zh { cn } else { en };
    let admin = current.access_level == OperatorLevel::Admin;
    let active_admins = operators
        .iter()
        .filter(|o| o.operator.enabled && o.operator.access_level == OperatorLevel::Admin)
        .count();

    // Existing self-service Passkey registration panel (register + remove own).
    let pk_rows = if my_passkeys.is_empty() {
        format!(
            r#"<li><span class="sg-muted">{}</span></li>"#,
            t("No passkeys registered yet.", "尚未注册通行密钥。")
        )
    } else {
        my_passkeys
            .iter()
            .map(|pk| {
                let id_b64 = crate::webauthn::encode_b64url(&pk.credential_id);
                format!(
                    r#"<li><div><strong>{label}</strong><small class="sg-code">{id_short}…</small></div><button type="button" class="sg-btn" data-delete-passkey="{id_b64}">{remove}</button></li>"#,
                    label = escape_html(&pk.label),
                    id_short = escape_html(&id_b64.chars().take(16).collect::<String>()),
                    id_b64 = escape_html(&id_b64),
                    remove = t("Remove", "移除"),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let operators_panel = if admin {
        let rows = operators
            .iter()
            .map(|view| {
                let op = &view.operator;
                let last_admin = op.enabled
                    && op.access_level == OperatorLevel::Admin
                    && active_admins <= 1;
                let status = if op.enabled {
                    t("enabled", "已启用")
                } else {
                    t("disabled", "已禁用")
                };
                let badge = if op.enabled { "sg-good" } else { "sg-warn" };
                let toggle = if last_admin {
                    format!(
                        r#"<span class="sg-badge sg-warn" title="{tip}">{label}</span>"#,
                        tip = t(
                            "The last enabled admin cannot be disabled or demoted.",
                            "最后一个启用的管理员不能被禁用或降级。"
                        ),
                        label = t("last admin protected", "最后管理员受保护"),
                    )
                } else {
                    format!(
                        r#"<button type="button" class="sg-btn" data-op-status="{id}" data-op-enabled="{next}">{label}</button>"#,
                        id = escape_html(&op.id),
                        next = if op.enabled { "false" } else { "true" },
                        label = if op.enabled {
                            t("Disable", "禁用")
                        } else {
                            t("Enable", "启用")
                        },
                    )
                };
                let opt = |level: &str| {
                    if op.access_level.as_str() == level {
                        " selected"
                    } else {
                        ""
                    }
                };
                let role_form = format!(
                    r#"<form class="sg-inline-form" data-op-role="{id}"><select name="access_level" aria-label="{role_lbl}"{disabled}><option value="viewer"{v}>viewer</option><option value="operator"{o}>operator</option><option value="admin"{a}>admin</option></select> <input type="number" name="capabilities" min="0" max="63" value="{caps}" aria-label="{caps_lbl}"{disabled}> <button type="submit" class="sg-btn"{disabled}>{apply}</button></form>"#,
                    id = escape_html(&op.id),
                    role_lbl = t("Role", "角色"),
                    caps_lbl = t("Capabilities", "能力位"),
                    disabled = if last_admin { " disabled" } else { "" },
                    v = opt("viewer"),
                    o = opt("operator"),
                    a = opt("admin"),
                    caps = op.capabilities,
                    apply = t("Apply role", "应用角色"),
                );
                format!(
                    "<tr><td><strong>{user}</strong><br><small class=\"sg-muted\">{name}</small></td><td>{role}</td><td>{caps}</td><td><span class=\"sg-badge {badge}\">{status}</span></td><td>{pkc}</td><td>{sc}</td><td><small>{created}</small><br><small class=\"sg-muted\">{updated}</small></td><td>{toggle} {role_form}</td></tr>",
                    user = escape_html(&op.username),
                    name = escape_html(&op.display_name),
                    role = op.access_level.as_str(),
                    caps = op.capabilities,
                    pkc = view.passkey_count,
                    sc = view.active_session_count,
                    created = escape_html(&fmt_ts(op.created_at)),
                    updated = escape_html(&fmt_ts(view.updated_at)),
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        format!(
            r#"<section class="sg-panel">
          <div class="sg-panel-head">
            <h2>{title}</h2>
            <span class="sg-muted">{review_note}</span>
          </div>
          <p class="sg-muted">{guard_note}</p>
          <div class="sg-table-wrap"><table class="sg-table">
            <thead><tr><th>{h_user}</th><th>{h_role}</th><th>{h_caps}</th><th>{h_status}</th><th>{h_pk}</th><th>{h_sess}</th><th>{h_created} / {h_updated}</th><th>{h_actions}</th></tr></thead>
            <tbody>{rows}</tbody>
          </table></div>
          <form class="sg-form" data-op-create>
            <h3>{create_title}</h3>
            <label>{h_user} <input name="username" required minlength="3" maxlength="64" autocomplete="off"></label>
            <label>{h_display} <input name="display_name" maxlength="128" autocomplete="off"></label>
            <label>{h_password} <input name="password" type="password" required minlength="10" autocomplete="new-password"></label>
            <label>{h_role} <select name="access_level"><option value="viewer">viewer</option><option value="operator" selected>operator</option><option value="admin">admin</option></select></label>
            <label>{h_caps} <input name="capabilities" type="number" min="0" max="63" value="0"></label>
            <button type="submit" class="sg-btn sg-btn-primary">{create_btn}</button>
          </form>
          <p class="sg-status" data-op-admin-status aria-live="polite"></p>
        </section>"#,
            title = t("Operators (Admin)", "操作员（管理员）"),
            review_note = t(
                "Mutations require two-step review confirmation",
                "变更需经两步复核确认"
            ),
            guard_note = t(
                "Protection: the last enabled admin cannot be disabled or demoted.",
                "保护机制：最后一个启用的管理员不能被禁用或降级。"
            ),
            h_user = t("Username", "用户名"),
            h_display = t("Display name", "显示名"),
            h_password = t("Initial password", "初始密码"),
            h_role = t("Role", "角色"),
            h_caps = t("Capabilities", "能力位"),
            h_status = t("Status", "状态"),
            h_pk = t("Passkeys", "通行密钥"),
            h_sess = t("Sessions", "会话"),
            h_created = t("Created", "创建时间"),
            h_updated = t("Updated", "更新时间"),
            h_actions = t("Actions", "操作"),
            create_title = t("Create operator", "新建操作员"),
            create_btn = t("Create", "创建"),
        )
    } else {
        format!(
            r#"<section class="sg-panel"><div class="sg-panel-head"><h2>{title}</h2></div><p class="sg-muted">{note}</p></section>"#,
            title = t("Self-service", "自助管理"),
            note = t(
                "You can manage your own sessions and passkeys below. Operator administration requires the admin role.",
                "您可以在下方管理自己的会话与通行密钥。操作员管理需要管理员角色。"
            ),
        )
    };

    let session_rows = if sessions.is_empty() {
        format!(
            r#"<tr><td colspan="7" class="sg-muted">{}</td></tr>"#,
            t("No active sessions.", "没有活动会话。")
        )
    } else {
        sessions
            .iter()
            .map(|s| {
                let is_current = s.session_id == current_session_id;
                format!(
                    "<tr><td>{user}</td><td><code>{prefix}…</code>{cur}</td><td>{method}</td><td><small>{created}</small></td><td><small>{expires}</small></td><td><button type=\"button\" class=\"sg-btn\" data-session-revoke=\"{id}\">{revoke}</button> <button type=\"button\" class=\"sg-btn\" data-session-revoke-all=\"{id}\">{revoke_all}</button></td></tr>",
                    user = escape_html(&s.username),
                    prefix = escape_html(&s.session_id_prefix),
                    cur = if is_current {
                        format!(r#" <span class="sg-badge">{}</span>"#, t("current", "当前"))
                    } else {
                        String::new()
                    },
                    method = escape_html(&s.auth_method),
                    created = escape_html(&fmt_ts(s.created_at)),
                    expires = escape_html(&fmt_ts(s.expires_at)),
                    id = escape_html(&s.session_id),
                    revoke = t("Revoke", "撤销"),
                    revoke_all = t("Revoke all for user", "撤销该用户全部会话"),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let passkey_rows = if passkeys.is_empty() {
        format!(
            r#"<tr><td colspan="4" class="sg-muted">{}</td></tr>"#,
            t("No passkeys.", "没有通行密钥。")
        )
    } else {
        passkeys
            .iter()
            .map(|(username, pk)| {
                format!(
                    r#"<tr><td>{user}</td><td>{label}<br><small class="sg-code">{id_short}…</small></td><td><small>{created}</small></td><td><form class="sg-inline-form" data-pk-rename="{cred}" data-pk-operator="{op}"><input name="label" maxlength="80" value="{label}" aria-label="{rename}" required> <button type="submit" class="sg-btn">{rename}</button></form> <button type="button" class="sg-btn" data-pk-remove="{cred}" data-pk-operator="{op}">{remove}</button></td></tr>"#,
                    user = escape_html(username),
                    label = escape_html(&pk.label),
                    id_short = escape_html(&pk.credential_id_b64url.chars().take(16).collect::<String>()),
                    created = escape_html(&fmt_ts(pk.created_at)),
                    cred = escape_html(&pk.credential_id_b64url),
                    op = escape_html(&pk.operator_id),
                    rename = t("Rename", "重命名"),
                    remove = t("Remove", "移除"),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let body = format!(
        r#"<main class="sg-main">
      <section class="sg-panel">
        <div class="sg-panel-head">
          <h2>{my_pk_title}</h2>
          <button type="button" class="sg-btn sg-btn-primary" data-register-passkey-btn>{add_pk_btn}</button>
        </div>
        <ul class="sg-list">{pk_rows}</ul>
        <p class="sg-status" data-passkey-status aria-live="polite"></p>
      </section>
      {operators_panel}
      <section class="sg-panel">
        <div class="sg-panel-head"><h2>{sessions_title}</h2></div>
        <div class="sg-table-wrap"><table class="sg-table">
          <thead><tr><th>{h_user}</th><th>{h_sid}</th><th>{h_method}</th><th>{h_created}</th><th>{h_expires}</th><th>{h_actions}</th></tr></thead>
          <tbody>{session_rows}</tbody>
        </table></div>
        <p class="sg-status" data-session-status aria-live="polite"></p>
      </section>
      <section class="sg-panel">
        <div class="sg-panel-head"><h2>{passkeys_title}</h2></div>
        <div class="sg-table-wrap"><table class="sg-table">
          <thead><tr><th>{h_user}</th><th>{h_label}</th><th>{h_created}</th><th>{h_actions}</th></tr></thead>
          <tbody>{passkey_rows}</tbody>
        </table></div>
        <p class="sg-status" data-pk-admin-status aria-live="polite"></p>
      </section>
      {key_status_panel}
    </main>"#,
        my_pk_title = t(
            "My Passkeys (WebAuthn ES256)",
            "我的通行密钥（WebAuthn ES256）"
        ),
        add_pk_btn = t("Register Passkey", "注册 Passkey"),
        sessions_title = if admin {
            t("Active sessions (all operators)", "活动会话（全部操作员）")
        } else {
            t("My active sessions", "我的活动会话")
        },
        passkeys_title = if admin {
            t("Passkeys (all operators)", "通行密钥（全部操作员）")
        } else {
            t(
                "My passkeys — rename or remove",
                "我的通行密钥 — 重命名或移除",
            )
        },
        h_user = t("Operator", "操作员"),
        h_sid = t("Session", "会话"),
        h_method = t("Method", "认证方式"),
        h_created = t("Created (UTC)", "创建时间（UTC）"),
        h_expires = t("Expires (UTC)", "过期时间（UTC）"),
        h_label = t("Label", "标签"),
        h_actions = t("Actions", "操作"),
        key_status_panel = match key_status.filter(|_| admin) {
            Some(ks) => render_key_status_panel(locale, ks),
            None => String::new(),
        },
    );

    render_shell(
        t("Operators & Passkeys", "操作员与通行密钥"),
        locale,
        version,
        "operators",
        Some(current),
        Some(csrf_token),
        &body,
    )
}

/// v0.2 Wave 3 bilingual, read-only Key Status panel (admins only) shown on
/// `/console/operators`. Uses only existing CSS classes (strict CSP, no inline styles).
pub fn render_key_status_panel(locale: Locale, ks: &crate::http_v02::KeyStatus) -> String {
    let zh = locale == Locale::ZhCn;
    let t = |en: &'static str, cn: &'static str| if zh { cn } else { en };
    let none = t("none", "无");
    let previous = ks
        .previous_signing_key_id
        .as_deref()
        .map(escape_html)
        .unwrap_or_else(|| none.to_owned());
    let overlap = if ks.overlap_active {
        format!(
            r#"<span class="sg-badge sg-warn">{}</span>"#,
            t("overlap active", "重叠期生效中")
        )
    } else {
        format!(
            r#"<span class="sg-badge sg-good">{}</span>"#,
            t("single active key", "仅当前密钥")
        )
    };
    let last_seen = ks
        .last_seen_signing_key_id
        .as_deref()
        .map(escape_html)
        .unwrap_or_else(|| none.to_owned());
    let version_rows = if ks.versions.is_empty() {
        format!(
            r#"<tr><td colspan="2"><span class="sg-muted">{}</span></td></tr>"#,
            t("No nodes yet.", "暂无节点。")
        )
    } else {
        ks.versions
            .iter()
            .map(|v| format!("<tr><td>{}</td><td>{}</td></tr>", v.version, v.count))
            .collect::<Vec<_>>()
            .join(
                "
",
            )
    };
    let range = match (ks.min_psk_version, ks.max_psk_version) {
        (Some(lo), Some(hi)) => format!("{lo} – {hi}"),
        _ => none.to_owned(),
    };
    format!(
        r#"<section class="sg-panel" id="key-status" data-key-status>
        <div class="sg-panel-head"><h2>{title}</h2><span class="sg-muted">{api_hint} <a href="/api/v1/keys/status" class="sg-code">GET /api/v1/keys/status</a></span></div>
        <div class="sg-table-wrap"><table class="sg-table">
          <tbody>
            <tr><th scope="row">{l_active}</th><td><span class="sg-code" data-active-key-id>{active}</span></td></tr>
            <tr><th scope="row">{l_previous}</th><td><span class="sg-code">{previous}</span> {overlap}</td></tr>
            <tr><th scope="row">{l_last_seen}</th><td><span class="sg-code">{last_seen}</span></td></tr>
            <tr><th scope="row">{l_total}</th><td>{total}</td></tr>
            <tr><th scope="row">{l_range}</th><td>{range}</td></tr>
          </tbody>
        </table></div>
        <div class="sg-table-wrap"><table class="sg-table">
          <thead><tr><th>{h_version}</th><th>{h_count}</th></tr></thead>
          <tbody>{version_rows}</tbody>
        </table></div>
        <p class="sg-muted">{note}</p>
      </section>"#,
        title = t("Key Status", "密钥状态"),
        api_hint = t("JSON:", "JSON 接口："),
        l_active = t("Active signing key_id", "当前签名密钥 key_id"),
        active = escape_html(&ks.active_signing_key_id),
        l_previous = t("Previous signing key_id", "上一签名密钥 key_id"),
        previous = previous,
        overlap = overlap,
        l_last_seen = t(
            "Last recorded signing key_id (startup)",
            "启动时最近记录的签名密钥 key_id"
        ),
        last_seen = last_seen,
        l_total = t("Nodes", "节点数"),
        total = ks.total_nodes,
        l_range = t("PSK envelope version range", "PSK 信封版本范围"),
        range = range,
        h_version = t("psk_version", "psk_version"),
        h_count = t("Nodes", "节点数"),
        version_rows = version_rows,
        note = t(
            "Read-only. Master-key rotation is offline (subgrid-server --rotate-master-key, server stopped); signing-key rollovers are audited as key.signing.rollover_detected.",
            "只读。主密钥轮换需离线执行（先停止服务，再运行 subgrid-server --rotate-master-key）；签名密钥更替会记录为 key.signing.rollover_detected 审计事件。"
        ),
    )
}

/// v0.2 Wave 4: webhook alerting status panel with a progressive-enhancement test button.
pub fn render_alerts_panel(
    locale: Locale,
    csrf_token: &str,
    configured: bool,
    signed: bool,
    target: Option<&str>,
    cooldown_secs: u64,
    flash: Option<&str>,
) -> String {
    let (
        heading,
        configured_lbl,
        not_configured_lbl,
        signed_lbl,
        unsigned_lbl,
        cooldown_lbl,
        test_lbl,
        hint,
    ) = match locale {
        Locale::En => (
            "Webhook Alerting",
            "Configured",
            "Not configured",
            "HMAC-SHA256 signed",
            "unsigned",
            "Cooldown",
            "Send Test Alert",
            "Set server.alert_webhook_url in subgrid.toml to enable webhook alerts.",
        ),
        Locale::ZhCn => (
            "Webhook 告警",
            "已配置",
            "未配置",
            "HMAC-SHA256 签名",
            "未签名",
            "冷却时间",
            "发送测试告警",
            "在 subgrid.toml 中设置 server.alert_webhook_url 以启用 Webhook 告警。",
        ),
    };
    let lang = locale.html_lang();
    let flash_html = match flash {
        Some("sent") => {
            let m = match locale {
                Locale::En => "Test alert delivered successfully.",
                Locale::ZhCn => "测试告警已成功送达。",
            };
            format!(r#"<p class="sg-alert-flash sg-good-text" data-alert-flash="sent">{m}</p>"#)
        }
        Some("failed") => {
            let m = match locale {
                Locale::En => "Test alert delivery failed; see the audit trail for details.",
                Locale::ZhCn => "测试告警发送失败；详情请查看审计日志。",
            };
            format!(r#"<p class="sg-alert-flash sg-bad-text" data-alert-flash="failed">{m}</p>"#)
        }
        Some("not_configured") => {
            format!(
                r#"<p class="sg-alert-flash sg-muted" data-alert-flash="not_configured">{not_configured_lbl}</p>"#
            )
        }
        _ => String::new(),
    };
    let status_html = if configured {
        format!(
            r#"<span class="sg-badge sg-good" data-alert-status="configured">{configured_lbl}</span> <code>{}</code> · <span class="sg-muted">{}</span> · <span class="sg-muted">{cooldown_lbl}: {cooldown_secs}s</span>"#,
            escape_html(target.unwrap_or("")),
            if signed { signed_lbl } else { unsigned_lbl },
        )
    } else {
        format!(
            r#"<span class="sg-badge" data-alert-status="not_configured">{not_configured_lbl}</span> <span class="sg-muted">{hint}</span>"#
        )
    };
    let button = if configured {
        format!(
            r#"<form class="sg-form-inline sg-mt-sm" method="post" action="/console/diagnostics/alerts/test?lang={lang}" data-alert-test-form>
                <input type="hidden" name="csrf_token" value="{}">
                <button type="submit" class="sg-btn">{test_lbl}</button>
                <span class="sg-muted" data-alert-test-status></span>
            </form>"#,
            escape_html(csrf_token),
        )
    } else {
        String::new()
    };
    format!(
        r#"<section class="sg-card sg-alerts-card">
            <h2>{heading}</h2>
            <p>{status_html}</p>
            {flash_html}
            {button}
        </section>"#
    )
}

/// v0.2 Wave 4: dedicated topology page.
pub fn render_topology_page(
    locale: Locale,
    operator: &OperatorRecord,
    csrf_token: &str,
    topology_svg: &str,
    version: &str,
) -> String {
    let (title, back) = match locale {
        Locale::En => ("Network Topology", "Back to diagnostics"),
        Locale::ZhCn => ("网络拓扑", "返回链路诊断"),
    };
    let lang = locale.html_lang();
    let body = format!(
        r#"<section class="sg-card sg-topology-card">
            <h2>{title}</h2>
            {topology_svg}
            <p class="sg-mt-sm"><a href="/console/diagnostics?lang={lang}">{back}</a> · <a href="/api/v1/topology"><code>GET /api/v1/topology</code></a></p>
        </section>"#
    );
    render_shell(
        title,
        locale,
        version,
        "diagnostics",
        Some(operator),
        Some(csrf_token),
        &body,
    )
}
