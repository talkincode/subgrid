//! Frameless SSR HTML templates and embedded static assets (bilingual en / zh-CN,
//! dual light/dark theme via CSS light-dark(), zero frontend frameworks).

use crate::config::AppConfig;
use crate::diagnostics::DiagnosticsCounts;
use crate::http_m4::NodeDiagnosticSummary;
use crate::reload::CompiledHubConfig;
use subgrid_core::NodeType;
use subgrid_store::auth::{AuditEvent, OperatorRecord, PasskeyRecord};
use subgrid_store::diagnostics::ProbeRunRecord;
use subgrid_store::nodes::{
    HubRecord, LanGroupRecord, NodeRecord, OfflineBundleRecord, ReloadSnapshotRecord,
};
use subgrid_store::onboarding::{DeviceFlowRequestRecord, EnrollmentTokenRecord};
use subgrid_store::{DashboardSummary, OperatorCapability, OperatorLevel};

fn type_caption(kind: NodeType, locale: Locale) -> &'static str {
    match (locale, kind.as_str()) {
        (Locale::ZhCn, "general_host") => "普通主机",
        (Locale::ZhCn, "network_device") => "网络设备",
        (Locale::ZhCn, "edge_node") => "边缘节点",
        (Locale::ZhCn, "application") => "应用节点",
        _ => kind.as_str(),
    }
}
fn node_type_options(locale: Locale) -> String {
    NodeType::ALL
        .map(|kind| {
            let value = kind.as_str();
            format!(
                r#"<option value="{value}">{}</option>"#,
                type_caption(kind, locale)
            )
        })
        .join("")
}

pub const CSS: &str = include_str!("../assets/console/console.css");
pub const JS: &str = include_str!("../assets/console/console.js");
pub const LOGO_SVG: &str = include_str!("../assets/console/logo.svg");
pub const FAVICON_SVG: &str = include_str!("../assets/console/favicon.svg");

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
}

/// Map a free-form state string to a semantic badge modifier.
pub(crate) fn state_badge_class(state: &str) -> &'static str {
    match state.trim().to_ascii_lowercase().as_str() {
        "online" | "active" | "ok" | "applied" | "enabled" | "approved" | "healthy" | "success"
        | "succeeded" | "synced" | "verified" | "provisioned" => "sg-good",
        "degraded" | "pending" | "suspended" | "stale" | "expired" | "exhausted" | "warn"
        | "warning" | "rolled_back" | "syncing" => "sg-warn",
        "offline" | "failed" | "error" | "denied" | "revoked" | "rejected" | "unreachable" => {
            "sg-bad"
        }
        _ => "",
    }
}

fn state_badge(state: &str) -> String {
    format!(
        r#"<span class="sg-badge {}">{}</span>"#,
        state_badge_class(state),
        escape_html(state)
    )
}

fn enrollment_badge(state: &str, locale: Locale) -> String {
    let caption = match (locale, state) {
        (Locale::ZhCn, "approved") => "已批准",
        (Locale::ZhCn, "denied") => "已拒绝",
        (Locale::ZhCn, "pending") => "待审批",
        (Locale::ZhCn, "expired") => "已过期",
        (Locale::ZhCn, "consumed") => "已使用",
        (Locale::ZhCn, "active") => "有效",
        (Locale::ZhCn, "revoked") => "已吊销",
        (Locale::ZhCn, "exhausted") => "次数已用完",
        _ => return state_badge(state),
    };
    format!(
        r#"<span class="sg-badge {}">{caption}</span>"#,
        state_badge_class(state)
    )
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
    let zh = locale == Locale::ZhCn;
    let t = |en: &'static str, cn: &'static str| if zh { cn } else { en };
    let csrf_meta = csrf_token
        .map(|tok| {
            format!(
                r#"<meta name="subgrid-csrf" content="{}">"#,
                escape_html(tok)
            )
        })
        .unwrap_or_default();
    let version = escape_html(version);
    let title_esc = escape_html(title);

    let head = format!(
        r#"<!doctype html>
<html lang="{lang}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  {csrf_meta}
  <title>{title_esc} — Subgrid</title>
  <link rel="icon" href="/console/assets/favicon.svg" type="image/svg+xml">
  <link rel="stylesheet" href="/console/assets/console.css?v={version}">
</head>"#
    );

    // Login / unauthenticated pages: centered entry card, no shell.
    let Some(op) = operator else {
        return format!(
            r#"{head}
<body class="sg-standalone-body">
  <main class="sg-standalone">
    {body}
  </main>
  <script src="/console/assets/console.js?v={version}" defer></script>
</body>
</html>"#
        );
    };

    let add = if op.access().allows(OperatorCapability::Onboarding) {
        let label = if locale == Locale::ZhCn {
            "添加"
        } else {
            "Add"
        };
        format!(
            r#"<a class="sg-add" href="/console/onboarding?lang={lang}#access">＋ <span>{label}</span></a>"#
        )
    } else {
        String::new()
    };
    let nav = sidebar_nav(locale, active_nav, op);
    let find = if locale == Locale::ZhCn {
        "搜索节点、地址或 ID"
    } else {
        "Find node, IP or ID"
    };
    let prefs = preferences_popover(locale, false);
    let section = section_label(locale, active_nav);
    let initial = op
        .username
        .chars()
        .next()
        .map(|c| escape_html(&c.to_uppercase().to_string()))
        .unwrap_or_default();
    let content = normalize_body(body);

    format!(
        r##"{head}
<body>
  <a href="#sg-main" class="sg-skip">{skip}</a>
  <div class="sg-shell">
    <aside class="sg-sidebar" aria-label="{navigation}">
      <div class="sg-sidebar-head">
        <a class="sg-brand" href="/console/?lang={lang}">{mark}<strong>Subgrid</strong><span class="sg-brand-tag">v{version}</span></a>
      </div>
      {nav}
      <p class="sg-sidefoot"><span>{footer}</span><code>v{version}</code></p>
    </aside>
    <header class="sg-top">
      <div class="sg-top-start">
        <details class="sg-mobile-nav"><summary aria-label="{menu}">{icon_menu}</summary>{nav}</details>
        <nav class="sg-location" aria-label="{breadcrumb}">
          <span class="sg-mobile-brand">{mobile_mark}<span>Subgrid</span></span>
          <span class="sg-desktop-location">{section}</span><span class="sg-sep" aria-hidden="true">{chevron}</span><strong>{title_esc}</strong>
        </nav>
      </div>
      <form class="sg-quick-find" action="/console/nodes" role="search">
        <input type="hidden" name="lang" value="{lang}">
        <input type="search" name="q" aria-label="{find}" placeholder="{find}" required maxlength="128">
      </form>
      <div class="sg-session">{add}
        <span class="sg-account-chip" title="{user}"><span class="sg-avatar" aria-hidden="true">{initial}</span><span class="sg-account-name">{user}</span><span class="sg-role">{role}</span></span>
        <span class="sg-top-divider" aria-hidden="true"></span>
        {prefs}
        <button type="button" class="sg-logout" data-logout-btn title="{logout}">{icon_logout}<span>{logout}</span></button>
      </div>
    </header>
    <main class="sg-main" id="sg-main">
      {content}
    </main>
  </div>
  <script src="/console/assets/console.js?v={version}" defer></script>
</body>
</html>"##,
        skip = t("Skip to content", "跳到主要内容"),
        navigation = t("Console navigation", "控制台导航"),
        footer = t("Subnetra NOC console", "Subnetra 运维控制台"),
        menu = t("Menu", "菜单"),
        breadcrumb = t("Breadcrumb", "面包屑导航"),
        logout = t("Sign out", "退出登录"),
        mark = BRAND_MARK,
        mobile_mark = BRAND_MARK_MOBILE,
        icon_menu = ICON_MENU,
        chevron = ICON_CHEVRON_RIGHT,
        icon_logout = ICON_LOGOUT,
        user = escape_html(&op.username),
        role = op.access_level.as_str(),
    )
}

/// Hub-and-spoke brand mark, inline so it stays crisp on the dark header.
const BRAND_MARK: &str = r##"<svg class="sg-mark" viewBox="0 0 32 32" fill="none" aria-hidden="true"><rect x="0.75" y="0.75" width="30.5" height="30.5" rx="8" fill="#ffffff" fill-opacity="0.1" stroke="#ffffff" stroke-opacity="0.28" stroke-width="1.5"/><path d="M16 16 8.5 8.5M16 16l7.5-7.5M16 16l-7.5 7.5M16 16l7.5 7.5" stroke="#ffffff" stroke-opacity="0.7" stroke-width="1.8" stroke-linecap="round"/><rect x="5" y="5" width="7" height="7" rx="2" fill="#ffffff"/><rect x="20" y="5" width="7" height="7" rx="2" fill="#ffffff" fill-opacity="0.8"/><rect x="5" y="20" width="7" height="7" rx="2" fill="#ffffff" fill-opacity="0.8"/><rect x="20" y="20" width="7" height="7" rx="2" fill="#ffffff"/><circle cx="16" cy="16" r="4.2" fill="#0e2c3a"/><circle cx="16" cy="16" r="2.5" fill="#ffffff"/></svg>"##;
const BRAND_MARK_MOBILE: &str = r##"<svg class="sg-mobile-mark" viewBox="0 0 32 32" fill="none" aria-hidden="true"><path d="M16 16 8.5 8.5M16 16l7.5-7.5M16 16l-7.5 7.5M16 16l7.5 7.5" stroke="#ffffff" stroke-opacity="0.7" stroke-width="1.8" stroke-linecap="round"/><rect x="5" y="5" width="7" height="7" rx="2" fill="#ffffff"/><rect x="20" y="5" width="7" height="7" rx="2" fill="#ffffff" fill-opacity="0.8"/><rect x="5" y="20" width="7" height="7" rx="2" fill="#ffffff" fill-opacity="0.8"/><rect x="20" y="20" width="7" height="7" rx="2" fill="#ffffff"/><circle cx="16" cy="16" r="4.2" fill="#0e2c3a"/><circle cx="16" cy="16" r="2.5" fill="#ffffff"/></svg>"##;
/// Coloured tile mark for the light entry card.
pub(crate) const BRAND_MARK_TILE: &str = r##"<svg class="sg-mark" viewBox="0 0 32 32" fill="none" aria-hidden="true"><rect width="32" height="32" rx="8" fill="#0e7490"/><path d="M16 16 8.5 8.5M16 16l7.5-7.5M16 16l-7.5 7.5M16 16l7.5 7.5" stroke="#ffffff" stroke-opacity="0.72" stroke-width="1.8" stroke-linecap="round"/><rect x="5" y="5" width="7" height="7" rx="2" fill="#ffffff"/><rect x="20" y="5" width="7" height="7" rx="2" fill="#ffffff" fill-opacity="0.82"/><rect x="5" y="20" width="7" height="7" rx="2" fill="#ffffff" fill-opacity="0.82"/><rect x="20" y="20" width="7" height="7" rx="2" fill="#ffffff"/><circle cx="16" cy="16" r="4.2" fill="#0e7490"/><circle cx="16" cy="16" r="2.6" fill="#ffffff"/></svg>"##;

const ICON_MENU: &str = r#"<svg class="sg-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg>"#;
const ICON_CHEVRON_RIGHT: &str = r#"<svg class="sg-icon sg-icon-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9.5 6.5L15 12l-5.5 5.5"/></svg>"#;
const ICON_CHEVRON_DOWN: &str = r#"<svg class="sg-icon sg-icon-xs" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6.5 9.5L12 15l5.5-5.5"/></svg>"#;
const ICON_PREFERENCES: &str = r#"<svg class="sg-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5a13 13 0 0 1 0 17M12 3.5a13 13 0 0 0 0 17"/></svg>"#;
const ICON_LOGOUT: &str = r#"<svg class="sg-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 4.5H6A1.5 1.5 0 0 0 4.5 6v12A1.5 1.5 0 0 0 6 19.5h4M15.5 16l4-4-4-4M19.5 12H9.5"/></svg>"#;

fn nav_icon(key: &str) -> &'static str {
    match key {
        "overview" => concat!(
            r#"<svg class="sg-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/>"#,
            "</svg>"
        ),
        "topology" => concat!(
            r#"<svg class="sg-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="18.5" r="2.5"/><circle cx="19" cy="18.5" r="2.5"/><path d="M10.8 7.2 6.2 16.3M13.2 7.2l4.6 9.1M7.5 18.5h9"/>"#,
            "</svg>"
        ),
        "nodes" => concat!(
            r#"<svg class="sg-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<rect x="3" y="4.5" width="18" height="12" rx="2"/><path d="M2 19.5h20"/>"#,
            "</svg>"
        ),
        "hub" => concat!(
            r#"<svg class="sg-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<rect x="3.5" y="4" width="17" height="6" rx="1.5"/><rect x="3.5" y="14" width="17" height="6" rx="1.5"/><path d="M7.5 7h.01M7.5 17h.01M12 10v4"/>"#,
            "</svg>"
        ),
        "onboarding" | "applications" => concat!(
            r#"<svg class="sg-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<circle cx="8.5" cy="15.5" r="4.5"/><path d="M12 12l8-8m-3 3l2.5 2.5M15.5 8.5L18 11"/>"#,
            "</svg>"
        ),
        "sublink" => concat!(
            r#"<svg class="sg-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<rect x="6" y="2.5" width="12" height="19" rx="2.5"/><path d="M10.5 18h3"/>"#,
            "</svg>"
        ),
        "diagnostics" => concat!(
            r#"<svg class="sg-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<path d="M3 12h4l2.5-6 4.5 12 2.5-6H21"/>"#,
            "</svg>"
        ),
        "cluster" => concat!(
            r#"<svg class="sg-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<ellipse cx="12" cy="5.5" rx="7.5" ry="2.5"/><path d="M4.5 5.5v13c0 1.4 3.4 2.5 7.5 2.5s7.5-1.1 7.5-2.5v-13M4.5 12c0 1.4 3.4 2.5 7.5 2.5s7.5-1.1 7.5-2.5"/>"#,
            "</svg>"
        ),
        "security" => {
            r#"<svg class="sg-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"><path d="M12 3 4 6v6c0 4 4 7 8 9 4-2 8-5 8-9V6z"/><path d="m8 12 3 3 5-6"/></svg>"#
        }
        "audit" => concat!(
            r#"<svg class="sg-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<path d="M6 3.5h9l3.5 3.5V20a1.5 1.5 0 0 1-1.5 1.5H6A1.5 1.5 0 0 1 4.5 20V5A1.5 1.5 0 0 1 6 3.5Z"/><path d="M8.5 11h7M8.5 15h5"/>"#,
            "</svg>"
        ),
        _ => concat!(
            r#"<svg class="sg-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">"#,
            r#"<circle cx="9.5" cy="8.5" r="3.25"/><path d="M3.5 19.5a6 6 0 0 1 12 0"/><path d="M16.5 6.5a2.75 2.75 0 0 1 0 5.2M18 19.5a4.5 4.5 0 0 0-2.5-4"/>"#,
            "</svg>"
        ),
    }
}

fn section_label(locale: Locale, active: &str) -> &'static str {
    let zh = locale == Locale::ZhCn;
    match active {
        "overview" | "topology" => {
            if zh {
                "总览"
            } else {
                "Overview"
            }
        }
        "onboarding" | "applications" | "sublink" => {
            if zh {
                "接入与应用"
            } else {
                "Access &amp; apps"
            }
        }
        "nodes" | "hub" => {
            if zh {
                "网络"
            } else {
                "Network"
            }
        }
        "diagnostics" | "security" => {
            if zh {
                "运维"
            } else {
                "Operations"
            }
        }
        "cluster" | "audit" | "operators" => {
            if zh {
                "系统"
            } else {
                "System"
            }
        }
        _ => "Subgrid",
    }
}

fn nav_link(lang: &str, href: &str, key: &str, label: &str, active: &str) -> String {
    let current = if key == active {
        r#" aria-current="page""#
    } else {
        ""
    };
    format!(
        r#"<a href="{href}?lang={lang}"{current}><span class="sg-glyph" aria-hidden="true">{icon}</span><span>{label}</span></a>"#,
        icon = nav_icon(key),
    )
}

fn sidebar_nav(locale: Locale, active: &str, op: &OperatorRecord) -> String {
    let zh = locale == Locale::ZhCn;
    let t = |en: &'static str, cn: &'static str| if zh { cn } else { en };
    let lang = locale.html_lang();
    let mut out = String::from(r#"<nav class="sg-nav">"#);
    let group = |label: &str, links: String| {
        if links.is_empty() {
            String::new()
        } else {
            format!(
                r#"<div class="sg-navgroup"><span class="sg-nav-label">{label}</span>{links}</div>"#
            )
        }
    };
    let can_diag = op.access().allows(OperatorCapability::Diagnostics);
    let mut overview = nav_link(
        lang,
        "/console/",
        "overview",
        t("Workspace", "运维工作台"),
        active,
    );
    if can_diag {
        overview.push_str(&nav_link(
            lang,
            "/console/topology",
            "topology",
            t("Topology", "网络拓扑"),
            active,
        ));
    }
    out.push_str(&group(t("Overview", "总览"), overview));

    let mut network = nav_link(
        lang,
        "/console/nodes",
        "nodes",
        t("Nodes &amp; LANs", "节点与局域网组"),
        active,
    );
    network.push_str(&nav_link(
        lang,
        "/console/hub",
        "hub",
        t("Hub management", "Hub 管理"),
        active,
    ));
    out.push_str(&group(t("Network", "网络"), network));
    let mut access_links = String::new();
    access_links.push_str(&nav_link(
        lang,
        "/console/onboarding",
        "onboarding",
        t("Access center", "接入中心"),
        active,
    ));
    if op.access().allows(OperatorCapability::Onboarding) {
        access_links.push_str(&nav_link(
            lang,
            "/console/applications",
            "applications",
            t("Applications", "应用管理"),
            active,
        ));
    }
    access_links.push_str(&nav_link(
        lang,
        "/console/sublink",
        "sublink",
        t("SubLink Mobile", "移动管理端"),
        active,
    ));
    out.push_str(&group(t("Access &amp; apps", "接入与应用"), access_links));

    let mut ops = String::new();
    let mut system = String::new();
    if can_diag {
        ops.push_str(&nav_link(
            lang,
            "/console/diagnostics",
            "diagnostics",
            t("Diagnostics", "链路诊断"),
            active,
        ));
    }
    if matches!(op.access().level(), OperatorLevel::Admin) {
        system.push_str(&nav_link(
            lang,
            "/console/cluster",
            "cluster",
            t("Cluster &amp; Backup", "集群与备份"),
            active,
        ));
    }
    if crate::posture::can_read(op) {
        ops.push_str(&nav_link(
            lang,
            "/console/security",
            "security",
            t("Security", "安全态势"),
            active,
        ));
    }
    if op.access().allows(OperatorCapability::Audit) {
        system.push_str(&nav_link(
            lang,
            "/console/audit",
            "audit",
            t("Audit Log", "审计日志"),
            active,
        ));
    }
    out.push_str(&group(t("Operations", "运维"), ops));
    system.push_str(&nav_link(
        lang,
        "/console/operators",
        "operators",
        t("Operators &amp; Keys", "操作员与密钥"),
        active,
    ));
    out.push_str(&group(t("System", "系统"), system));
    out.push_str("</nav>");
    out
}

/// Zero-JS preferences popover: theme (System / Light / Dark) and language.
fn preferences_popover(locale: Locale, entry: bool) -> String {
    let zh = locale == Locale::ZhCn;
    let t = |en: &'static str, cn: &'static str| if zh { cn } else { en };
    let label = if entry {
        String::new()
    } else {
        format!(
            r#"<span class="sg-top-action-label">{}</span>"#,
            t("Preferences", "偏好设置")
        )
    };
    let cls = if entry { "" } else { " sg-top-action" };
    let cur = |is: bool| if is { r#" aria-current="true""# } else { "" };
    format!(
        r#"<details class="sg-preferences">
    <summary class="sg-preferences-trigger{cls}" aria-label="{prefs}">{icon}{label}{chevron}</summary>
    <div class="sg-preferences-panel">
      <div class="sg-pref-group"><span class="sg-pref-label" id="sg-pref-theme">{theme}</span>
        <div class="sg-segmented" role="group" aria-labelledby="sg-pref-theme">
          <button type="button" data-theme-choice="system" aria-pressed="true">{system}</button>
          <button type="button" data-theme-choice="light" aria-pressed="false">{light}</button>
          <button type="button" data-theme-choice="dark" aria-pressed="false">{dark}</button>
        </div>
      </div>
      <div class="sg-pref-group"><span class="sg-pref-label" id="sg-pref-lang">{language}</span>
        <div class="sg-segmented" role="group" aria-labelledby="sg-pref-lang">
          <a href="?lang=en" hreflang="en" lang="en" data-lang-choice="en"{en_cur}>English</a>
          <a href="?lang=zh-CN" hreflang="zh-CN" lang="zh-CN" data-lang-choice="zh-CN"{zh_cur}>简体中文</a>
        </div>
      </div>
    </div>
  </details>"#,
        prefs = t("Preferences", "偏好设置"),
        icon = ICON_PREFERENCES,
        chevron = ICON_CHEVRON_DOWN,
        theme = t("Theme", "主题"),
        system = t("System", "跟随系统"),
        light = t("Light", "浅色"),
        dark = t("Dark", "深色"),
        language = t("Language", "语言"),
        en_cur = cur(!zh),
        zh_cur = cur(zh),
    )
}

/// Page bodies historically either wrap themselves in an outer main element or emit
/// bare sections. The shell now owns the main element, so unwrap an outer main.
fn normalize_body(body: &str) -> String {
    let trimmed = body.trim();
    if let Some(rest) = trimmed.strip_prefix(r#"<main class="sg-main"#)
        && let Some(open_end) = rest.find('>')
    {
        let inner = rest[open_end + 1..].trim_end();
        let inner = inner.strip_suffix("</main>").unwrap_or(inner);
        return inner.trim().to_owned();
    }
    trimmed.to_owned()
}

/// One entry of a horizontal page tab bar (pure SSR links, zero JS).
pub(crate) struct TabItem<'a> {
    pub key: &'a str,
    pub label: &'a str,
    pub count: Option<usize>,
}

/// Resolve the requested tab against the allowed list, falling back to the first
/// (default) tab for unknown, empty or unauthorized values.
pub(crate) fn resolve_tab<'a>(requested: Option<&str>, allowed: &[&'a str]) -> &'a str {
    let req = requested.map(str::trim).unwrap_or("");
    allowed
        .iter()
        .copied()
        .find(|k| *k == req)
        .unwrap_or_else(|| allowed.first().copied().unwrap_or(""))
}

/// Radix-style horizontal tab bar rendered as plain links (?tab=...), zero JS.
pub(crate) fn render_tabs(
    base: &str,
    locale: Locale,
    active: &str,
    items: &[TabItem<'_>],
    aria: &str,
) -> String {
    let lang = locale.html_lang();
    let mut out = format!(
        r#"<nav class="sg-tabs" aria-label="{}">"#,
        escape_html(aria)
    );
    for item in items {
        let current = if item.key == active {
            r#" aria-current="page""#
        } else {
            ""
        };
        let count = item
            .count
            .map(|c| format!(r#"<span class="sg-tab-count">{c}</span>"#))
            .unwrap_or_default();
        out.push_str(&format!(
            r#"<a class="sg-tab" href="{base}?lang={lang}&amp;tab={key}"{current}>{label}{count}</a>"#,
            key = escape_html(item.key),
            label = escape_html(item.label),
        ));
    }
    out.push_str("</nav>");
    out
}

/// Make the no-JS language switcher keep extra query parameters (e.g. the active tab
/// or audit filters). With JS enabled, console.js rebuilds the links from the URL.
pub(crate) fn keep_query_in_lang_links(html: String, extra: &[(&str, &str)]) -> String {
    let suffix: String = extra
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("&amp;{}={}", escape_html(k), escape_html(v)))
        .collect();
    if suffix.is_empty() {
        return html;
    }
    html.replace(r#"href="?lang=en""#, &format!(r#"href="?lang=en{suffix}""#))
        .replace(
            r#"href="?lang=zh-CN""#,
            &format!(r#"href="?lang=zh-CN{suffix}""#),
        )
}

/// Standard page header row: title, one-line muted subtitle, optional actions.
pub(crate) fn page_head(title: &str, subtitle: &str, actions: &str) -> String {
    let sub = if subtitle.is_empty() {
        String::new()
    } else {
        format!("<p>{subtitle}</p>")
    };
    let acts = if actions.is_empty() {
        String::new()
    } else {
        format!(r#"<div class="sg-actions">{actions}</div>"#)
    };
    format!(r#"<header class="sg-pagehead"><div><h1>{title}</h1>{sub}</div>{acts}</header>"#)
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

    let (or_lbl, product) = match locale {
        Locale::En => ("or", "Subnetra NOC console"),
        Locale::ZhCn => ("或", "Subnetra 运维控制台"),
    };
    let body = format!(
        r#"<section class="sg-panel sg-entry" aria-labelledby="sg-entry-title">
        <div class="sg-entry-top"><a class="sg-brand" href="/console/login?lang={lang}">{mark}<strong>Subgrid</strong></a>{prefs}</div>
        <h1 id="sg-entry-title">{heading}</h1>
        <p class="sg-lead">{sub}</p>
        {notice}
        <form class="sg-form" data-login-form>
          <label class="sg-field">
            <span>{user_lbl}</span>
            <input type="text" name="username" autocomplete="username webauthn" required autofocus>
          </label>
          <label class="sg-field">
            <span>{pass_lbl}</span>
            <input type="password" name="password" autocomplete="current-password" required>
          </label>
          <div class="sg-form-actions">
            <button type="submit" class="sg-btn sg-btn-primary">{sign_in}</button>
            <div class="sg-divider"><span>{or_lbl}</span></div>
            <button type="button" class="sg-btn" data-passkey-login-btn>{passkey_btn}</button>
          </div>
          <p class="sg-status" data-auth-status role="alert" aria-live="polite"></p>
        </form>
        <div class="sg-entry-foot"><span>{product}</span><span class="sg-badge">{tls_badge}</span></div>
      </section>"#,
        lang = locale.html_lang(),
        mark = BRAND_MARK_TILE,
        prefs = preferences_popover(locale, true),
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
    diagnostics: Option<&[crate::http_m4::NodeDiagnosticSummary]>,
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
                    r#"<li><div class="sg-audit-item"><div class="sg-audit-line"><span class="sg-code sg-audit-action">{action}</span><span class="sg-badge {badge}">{outcome}</span></div><small><span class="sg-code">{actor}</span> → {tt}:<span class="sg-code">{tid}</span></small><small class="sg-audit-detail">{detail}</small></div></li>"#,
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

    let lang = locale.html_lang();
    let zh = locale == Locale::ZhCn;
    let tt = |en: &'static str, cn: &'static str| if zh { cn } else { en };
    let can_read = operator.access().allows(OperatorCapability::Diagnostics);
    let can_join = operator.access().allows(OperatorCapability::Onboarding);
    let mut workbench = String::new();
    if can_read {
        let rows = diagnostics.map(|items| {
            items
                .iter()
                .map(|item| {
                    let state = if item.node.status == "suspended" {
                        "suspended"
                    } else {
                        item.liveness_state.as_str()
                    };
                    serde_json::json!({
                        "id": item.node.id,
                        "name": item.node.name,
                        "state": state,
                        "at": item.latest_snapshot.as_ref().map(|sample| sample.captured_at)
                    })
                })
                .collect::<Vec<_>>()
        });
        let data = escape_html(
            &serde_json::json!({
                "nodes": rows,
                "interval": cfg.server.diagnostics_poll_interval_secs,
                "pending": if can_join { summary.pending_device_flows } else { 0 }
            })
            .to_string(),
        );
        workbench = format!(r#"<section class="sg-panel" data-workbench="{data}"></section>"#);
    }
    let mut shortcuts = String::new();
    for (allowed, route, label) in [
        (can_read, "topology", tt("Network topology", "网络拓扑")),
        (can_read, "diagnostics", tt("Link diagnostics", "链路诊断")),
        (can_join, "onboarding", tt("Device approvals", "设备审批")),
        (can_join, "applications", tt("Applications", "应用管理")),
        (
            crate::posture::can_read(operator),
            "security",
            tt("Security", "安全态势"),
        ),
        (
            operator.access_level == OperatorLevel::Admin,
            "cluster",
            tt("Cluster &amp; backups", "集群与备份"),
        ),
        (
            operator.access().allows(OperatorCapability::Audit),
            "audit",
            tt("Audit log", "审计日志"),
        ),
    ] {
        if allowed {
            shortcuts.push_str(&format!(
                r#"<a href="/console/{route}?lang={lang}">{label}</a>"#
            ));
        }
    }
    let body = format!(
        r#"{pagehead}
      {workbench}
      <nav class="sg-shortcuts">{shortcuts}</nav>
      <section class="sg-kpi-grid" aria-label="{kpi_aria}">
        <article class="sg-kpi">
          <div class="sg-kpi-label">{kpi_hubs}</div>
          <div class="sg-kpi-value">{hubs}</div>
          <div class="sg-kpi-meta"><span class="sg-code">{hub_id}</span> · <span class="sg-code">{subnet}</span></div>
        </article>
        <article class="sg-kpi">
          <div class="sg-kpi-label">{kpi_nodes}</div>
          <div class="sg-kpi-value">{online} / {nodes}</div>
          <div class="sg-kpi-meta">{pending_lbl}: {pending_df}</div>
        </article>
        <article class="sg-kpi">
          <div class="sg-kpi-label">{kpi_ops}</div>
          <div class="sg-kpi-value">{ops} / {pks}</div>
          <div class="sg-kpi-meta">{role_lbl}: {role} (rev {rev})</div>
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
            <span class="sg-badge {tls_cls}">{tls_mode}</span>
          </div>
          <dl class="sg-facts">
            <dt>{hub_lbl}</dt><dd><strong>{hub_name}</strong><br><span class="sg-code sg-muted">{endpoint}</span> · <span class="sg-code">id={local_id}</span></dd>
            <dt>{supernet_lbl}</dt><dd><span class="sg-code">{supernet}</span><br><small class="sg-muted">{supernet_note}</small></dd>
            <dt>{uds_lbl}</dt><dd><span class="sg-code">{uds}</span><br><small class="sg-muted">{uds_note}</small></dd>
          </dl>
        </section>

        <section class="sg-panel">
          <div class="sg-panel-head">
            <h2>{sec_title}</h2>
            <span class="sg-muted">{latest}</span>
          </div>
          <ul class="sg-list sg-audit-list">
            {audit_rows}
          </ul>
        </section>
      </div>"#,
        pagehead = page_head(
            title,
            tt(
                "Control-plane health, managed nodes and recent security activity at a glance.",
                "一览控制面健康状况、受管节点与近期安全活动。"
            ),
            &format!(
                r#"<a class="sg-btn" href="/console/nodes?lang={lang}">{n}</a><a class="sg-btn sg-btn-primary" href="/console/hub?lang={lang}">{h}</a>"#,
                n = tt("Manage nodes", "管理节点"),
                h = tt("Hub management", "Hub 管理"),
            ),
        ),
        kpi_aria = tt("Summary", "摘要"),
        pending_lbl = tt("Pending Device Flow", "待审批设备"),
        role_lbl = tt("Role", "角色"),
        hub_lbl = tt("Hub", "Hub"),
        supernet_lbl = tt("Authoritative supernet", "权威超网"),
        supernet_note = tt(
            "RFC 1918 only (CGNAT rejected)",
            "仅限 RFC 1918（拒绝 CGNAT）"
        ),
        uds_lbl = tt("UDS control socket", "本地控制接口"),
        uds_note = tt("0600 local data-plane boundary", "0600 本机数据面边界"),
        latest = tt("Latest 8", "最近 8 条"),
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
        tls_cls = if cfg.server.tls_enabled() {
            "sg-good"
        } else {
            "sg-info"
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

#[allow(clippy::too_many_arguments)]
pub fn render_nodes(
    cfg: &AppConfig,
    version: &str,
    locale: Locale,
    current: &OperatorRecord,
    csrf_token: &str,
    nodes: &[NodeRecord],
    groups: &[LanGroupRecord],
    tab: Option<&str>,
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

    let zh = locale == Locale::ZhCn;
    let tt = |en: &'static str, cn: &'static str| if zh { cn } else { en };
    let node_rows = if nodes.is_empty() {
        format!(
            r#"<tr><td colspan="8" class="sg-empty">{}</td></tr>"#,
            tt("No nodes provisioned yet.", "尚未创建任何节点。")
        )
    } else {
        nodes
            .iter()
            .map(|n| {
                let badge = if n.status == "suspended" {
                    "sg-warn"
                } else {
                    "sg-good"
                };
                let bundle_btns = if can_onboard && n.status != "suspended" {
                    format!(
                        r#"<span class="sg-bundle-group" role="group" aria-label="{lbl}"><span class="sg-bundle-label">{lbl}</span><button type="button" class="sg-btn" data-issue-bundle="{id}" data-bundle-format="routeros_rsc">.rsc</button><button type="button" class="sg-btn" data-issue-bundle="{id}" data-bundle-format="json">.json</button><button type="button" class="sg-btn" data-issue-bundle="{id}" data-bundle-format="openwrt">OpenWrt</button><button type="button" class="sg-btn" data-issue-bundle="{id}" data-bundle-format="linux-systemd">systemd</button></span>"#,
                        id = escape_html(&n.id),
                        lbl = tt("Bundle", "离线包"),
                    )
                } else {
                    String::new()
                };
                let toggle_btn = if can_profile {
                    let next_enabled = if n.status == "suspended" { "true" } else { "false" };
                    let label = if n.status == "suspended" {
                        tt("Enable", "启用")
                    } else {
                        tt("Suspend", "暂停")
                    };
                    format!(
                        r#"<button type="button" class="sg-btn" data-toggle-node="{id}" data-next-enabled="{next_enabled}">{label}</button>"#,
                        id = escape_html(&n.id)
                    )
                } else {
                    String::new()
                };
                let del_btn = if can_profile {
                    format!(
                        r#"<button type="button" class="sg-btn sg-btn-danger" data-delete-node="{id}">{label}</button>"#,
                        id = escape_html(&n.id),
                        label = tt("Delete", "删除"),
                    )
                } else {
                    String::new()
                };
                let exports_html = if n.exports.is_empty() {
                    r#"<span class="sg-muted">—</span>"#.to_owned()
                } else {
                    n.exports
                        .iter()
                        .map(|c| format!(r#"<span class="sg-pill-code">{}</span>"#, escape_html(c)))
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                format!(
                    r#"<tr data-node-id="{id}" data-kind="{kind}" data-state="{state}" data-config="{version}" data-key="{key}">
                      <td class="sg-num sg-code sg-muted">{pid}</td>
                      <td><strong>{name}</strong><small class="sg-cell-sub">{dname}</small></td>
                      <td><span class="sg-type">{ntype}</span></td>
                      <td><span class="sg-pill-code">{ip}</span></td>
                      <td class="sg-num">{mtu}</td>
                      <td><div class="sg-pill-row">{exports_html}</div></td>
                      <td><span class="sg-badge {badge}">{status}</span></td>
                      <td class="sg-cell-actions"><div class="sg-actions sg-actions-end">{bundle_btns}{toggle_btn}{del_btn}</div></td>
                    </tr>"#,
                    pid = n.peer_id,
                    name = escape_html(&n.name),
                    id = escape_html(&n.id),
                    kind = n.node_type.as_str(),
                    state = escape_html(&n.status),
                    version = n.config_version, key = n.psk_version,
                    status = escape_html(match n.status.as_str(){
                        "provisioned"=>tt("Provisioned","已创建"),
                        "active"=>tt("Active","已启用"),
                        "suspended"=>tt("Suspended","已暂停"),
                        other=>other}),
                    dname = escape_html(&n.display_name),
                    ntype = type_caption(n.node_type,locale),
                    ip = escape_html(&n.overlay_ip),
                    mtu = n.mtu,
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let security_panel = if current.access_level == OperatorLevel::Admin && !nodes.is_empty() {
        let choices = nodes.iter().map(|n| format!(
            r#"<option value="{}" data-ip="{}" data-key-version="{}">{} · {} · PSK v{}</option>"#,
            escape_html(&n.id), escape_html(&n.overlay_ip),n.psk_version,escape_html(&n.name),escape_html(&n.overlay_ip),n.psk_version
        )).collect::<String>();
        format!(
            r#"<details class="sg-disclosure" data-link-security>
          <summary>{heading}</summary>
          <div class="sg-form">
            <label>{target}<select data-link-target>{choices}</select></label>
            <p class="sg-muted">{hint}</p>
            <label>{grants}<textarea rows="4" data-link-grants placeholder="10.70.0.3 tcp 443"></textarea></label>
            <div class="sg-form-actions">
              <button class="sg-btn sg-btn-primary" type="button" data-security-action="management">{publish}</button>
              <button class="sg-btn" type="button" data-security-action="download">{download}</button>
              <button class="sg-btn" type="button" data-security-action="link_rotate">{rotate}</button>
              <button class="sg-btn sg-btn-danger" type="button" data-security-action="link_retire">{retire}</button>
            </div>
            <p class="sg-status" data-security-status role="status"></p>
          </div></details>"#,
            heading = tt("Management access & link keys", "管理访问与链路密钥"),
            target = tt("Destination spoke", "目标分支"),
            grants = tt("Allowed sources and services", "允许的来源和服务"),
            hint = tt(
                "One source management IP and service per line, e.g. 10.70.0.3 tcp 443 or 10.70.0.3 icmp. Blank denies all incoming management requests. Install the signed file on the Linux spoke to activate it.",
                "每行填写来源管理 IP 和服务，例如 10.70.0.3 tcp 443 或 10.70.0.3 icmp。留空拒绝全部管理入站请求。签发后须在 Linux 分支安装文件才会生效。"
            ),
            publish = tt("Review & sign", "审批并签发"),
            download = tt("Download policy", "下载策略"),
            rotate = tt("Rotate link key", "轮换链路密钥"),
            retire = tt("Retire node", "退役节点")
        )
    } else {
        String::new()
    };
    let create_node_panel = if can_onboard {
        format!(
            r#"<details class="sg-disclosure" id="provision-node">
          <summary>{add_node_title}<span class="sg-muted">{subnet}</span></summary>
          <div class="sg-disclosure-body">
          <form class="sg-form" data-create-node-form>
            <div class="sg-form-grid">
              <label>{l_name}<input name="name" placeholder="office-gw" required></label>
              <label>{l_display}<input name="display_name" placeholder="{l_display}" required></label>
              <label>{l_type}<select name="node_type">
                {type_options}
              </select></label>
              <label>{l_exports}<input name="exports" placeholder="192.168.10.0/24, 192.168.11.0/24"></label>
            </div>
            <div class="sg-form-actions sg-actions-end"><button type="submit" class="sg-btn sg-btn-primary">{btn_add}</button></div>
          </form>
          <p class="sg-status" data-node-status aria-live="polite"></p>
          </div>
        </details>"#,
            subnet = escape_html(&cfg.ipam.default_hub_subnet),
            l_name = tt("Node name", "节点名称"),
            l_display = tt("Display name", "显示名"),
            type_options = node_type_options(locale),
            l_type = tt("Node type", "节点类型"),
            l_exports = tt(
                "Exported RFC 1918 CIDRs (comma-separated, optional)",
                "共享的局域网网段（逗号分隔，可选）"
            ),
        )
    } else {
        String::new()
    };

    let group_rows = if groups.is_empty() {
        format!(
            r#"<tr><td colspan="3" class="sg-empty">{}</td></tr>"#,
            tt("No LAN groups configured.", "尚未配置局域网互通组。")
        )
    } else {
        groups
            .iter()
            .map(|g| {
                let del_btn = if can_route {
                    format!(
                        r#"<button type="button" class="sg-btn sg-btn-danger" data-delete-group="{id}">{label}</button>"#,
                        id = escape_html(&g.id),
                        label = tt("Delete", "删除"),
                    )
                } else {
                    String::new()
                };
                format!(
                    r#"<tr><td><strong class="sg-code">{name}</strong></td><td><div class="sg-pill-row">{members}</div></td><td class="sg-cell-actions"><div class="sg-actions sg-actions-end">{del_btn}</div></td></tr>"#,
                    name = escape_html(&g.name),
                    members = g
                        .member_names
                        .iter()
                        .map(|m| format!(r#"<span class="sg-pill-code">{}</span>"#, escape_html(m)))
                        .collect::<Vec<_>>()
                        .join(" "),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let create_group_panel = if can_route {
        format!(
            r#"<details class="sg-disclosure" id="create-group">
          <summary>{add_group_title}<span class="sg-muted">{mutual}</span></summary>
          <div class="sg-disclosure-body">
          <form class="sg-form" data-create-group-form>
            <div class="sg-form-grid">
              <label>{l_gname}<input name="name" placeholder="group-name (e.g. office-mesh)" required></label>
              <label>{l_members}<input name="member_node_ids" placeholder="Node IDs (comma-separated, >= 2)" required></label>
            </div>
            <div class="sg-form-actions sg-actions-end"><button type="submit" class="sg-btn sg-btn-primary">{btn_group}</button></div>
          </form>
          <p class="sg-status" data-group-status aria-live="polite"></p>
          </div>
        </details>"#,
            mutual = tt("Two-way access within groups", "组内双向互通"),
            l_gname = tt("Group name", "互通组名称"),
            l_members = tt(
                "Member node IDs (comma-separated, >= 2)",
                "成员节点 ID（逗号分隔，至少 2 个）"
            ),
        )
    } else {
        String::new()
    };
    let suspended = nodes.iter().filter(|n| n.status == "suspended").count();
    let exported: usize = nodes.iter().map(|n| n.exports.len()).sum();

    let tab = resolve_tab(tab, &["nodes", "lan-groups"]);
    let tabs = render_tabs(
        "/console/nodes",
        locale,
        tab,
        &[
            TabItem {
                key: "nodes",
                label: tt("Nodes", "节点"),
                count: Some(nodes.len()),
            },
            TabItem {
                key: "lan-groups",
                label: tt("LAN Groups", "局域网互通组"),
                count: Some(groups.len()),
            },
        ],
        tt("Nodes sections", "节点页面分区"),
    );
    let panel = if tab == "lan-groups" {
        format!(
            r#"<section class="sg-kpi-grid sg-kpi-3">
        <article class="sg-kpi"><div class="sg-kpi-label">{groups_title}</div><div class="sg-kpi-value">{group_count}</div><div class="sg-kpi-meta">{mutual}</div></article>
        <article class="sg-kpi"><div class="sg-kpi-label">{k_nodes}</div><div class="sg-kpi-value">{node_count}</div><div class="sg-kpi-meta">{k_suspended}: {suspended}</div></article>
      </section>
      {create_group_panel}
      <section class="sg-panel">
          <div class="sg-panel-head">
            <h2>{groups_title}</h2>
            <span class="sg-muted">{group_count}</span>
          </div>
          <div class="sg-table-wrap"><table class="sg-table">
            <thead><tr><th>{h_group}</th><th>{h_members}</th><th class="sg-th-actions">{h_actions}</th></tr></thead>
            <tbody>{group_rows}</tbody>
          </table></div>
      </section>"#,
            k_nodes = tt("Managed nodes", "受管节点"),
            mutual = tt("Two-way access within groups", "组内双向互通"),
            k_suspended = tt("Suspended", "已暂停"),
            h_actions = tt("Actions", "操作"),
            h_group = tt("Group", "互通组"),
            h_members = tt("Members", "成员"),
            node_count = nodes.len(),
            group_count = groups.len()
        )
    } else {
        format!(
            r#"      <section class="sg-kpi-grid sg-kpi-3">
        <article class="sg-kpi"><div class="sg-kpi-label">{k_nodes}</div><div class="sg-kpi-value">{node_count}</div><div class="sg-kpi-meta">{k_suspended}: {suspended}</div></article>
        <article class="sg-kpi"><div class="sg-kpi-label">{groups_title}</div><div class="sg-kpi-value">{group_count}</div><div class="sg-kpi-meta">{mutual}</div></article>
        <article class="sg-kpi"><div class="sg-kpi-label">{k_exports}</div><div class="sg-kpi-value">{exported}</div><div class="sg-kpi-meta">{subnet}</div></article>
      </section>
      {create_node_panel}
      {security_panel}
      <section class="sg-panel">
          <div class="sg-panel-head">
            <h2>{nodes_title}</h2>
            <span class="sg-muted" data-count>{node_count}</span>
          </div>
          <div class="sg-table-wrap"><table class="sg-table sg-nodes-table" data-diagnostics="{diagnostics}">
            <thead><tr><th class="sg-num">#</th><th>{h_node}</th><th>{h_type}</th><th>{h_ip}</th><th class="sg-num">MTU</th><th>{h_exports}</th><th>{h_status}</th><th class="sg-th-actions">{h_actions}</th></tr></thead>
            <tbody>{node_rows}</tbody>
          </table></div>
          <p class="sg-status" data-bundle-status aria-live="polite"></p>
      </section>"#,
            k_nodes = tt("Managed nodes", "受管节点"),
            mutual = tt("Two-way access within groups", "组内双向互通"),
            k_suspended = tt("Suspended", "已暂停"),
            diagnostics = current.access().allows(OperatorCapability::Diagnostics),
            k_exports = tt("Exported LAN CIDRs", "导出局域网网段"),
            subnet = escape_html(&cfg.ipam.default_hub_subnet),
            h_node = tt("Node", "节点"),
            h_type = tt("Type", "类型"),
            h_ip = tt("Overlay IP", "虚拟地址"),
            h_exports = tt("Exported LANs", "导出局域网"),
            h_status = tt("Status", "状态"),
            h_actions = tt("Actions", "操作"),
            node_count = nodes.len(),
            group_count = groups.len()
        )
    };

    let body = format!(
        r#"{pagehead}
{tabs}
      {panel}"#,
        tabs = tabs,
        panel = panel,
        pagehead = page_head(
            title,
            tt(
                "Provision spoke nodes, issue one-time offline bundles and group LANs for symmetric routing.",
                "创建分支节点、签发一次性离线配置包，并将局域网编组实现对称互通。"
            ),
            "",
        )
    );

    keep_query_in_lang_links(
        render_shell(
            title,
            locale,
            version,
            "nodes",
            Some(current),
            Some(csrf_token),
            &body,
        ),
        &[("tab", tab)],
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
            "Hub Configuration & Offline Bundles",
            "Default Hub Restart",
            "Review changes",
            "Reload & Rollback Snapshots",
            "One-Time Offline Bundles",
        ),
        Locale::ZhCn => (
            "Hub 配置与离线包",
            "默认 Hub 受控重启",
            "审查配置变更",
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

    let zh = locale == Locale::ZhCn;
    let tt = |en: &'static str, cn: &'static str| if zh { cn } else { en };
    let snap_rows = if snapshots.is_empty() {
        format!(
            r#"<li><span class="sg-muted">{}</span></li>"#,
            tt("No reload snapshots recorded yet.", "尚无重载快照记录。")
        )
    } else {
        snapshots
            .iter()
            .map(|s| {
                let badge = if s.status == "applied" {
                    "sg-good"
                } else if s.status == "rolled_back" {
                    "sg-warn"
                } else {
                    "sg-bad"
                };
                format!(
                    r#"<li data-result="{result}"><div><span class="sg-code">rev {rev} · {role}</span><small><time data-unix="{time}">{time}</time> · {peers} {unit} · {actor}</small><small>sha256:{sha} {err}</small></div><span class="sg-badge {badge}">{status}</span></li>"#,
                    result = escape_html(&s.status),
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
                    time = s.created_at,
                    unit = tt("peers","个对等体"),
                    status = match s.status.as_str() {
                        "applied" => tt("Applied","已生效"),
                        "rolled_back" => tt("Restored","已回滚"),
                        "failed" if s.error_detail.ends_with("(rollback_ok=false)") => tt("Recovery failed","恢复失败"),
                        "failed" if s.error_detail.starts_with("subnetrad --check") => tt("Check failed","校验失败"),
                        "failed" => tt("Failed","失败"),
                        _ => tt("Check required","需要核查"),
                    },
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let bundle_rows = if bundles.is_empty() {
        format!(
            r#"<li><span class="sg-muted">{}</span></li>"#,
            tt("No offline bundles issued yet.", "尚未签发离线配置包。")
        )
    } else {
        bundles
            .iter()
            .map(|b| {
                let (state_label, badge) = if b.consumed_at.is_some() {
                    (tt("consumed", "已使用"), "")
                } else if now >= b.expires_at {
                    (tt("expired", "已过期"), "sg-warn")
                } else {
                    (tt("active", "有效"), "sg-good")
                };
                format!(
                    r#"<li><div><span class="sg-code">{node}</span> <span class="sg-type">{fmt}</span><small><span class="sg-code">{id}</span> · {by} {actor} · {expires} {exp}</small></div><span class="sg-badge {badge}">{state_label}</span></li>"#,
                    by = tt("by", "签发人"),
                    expires = tt("expires", "过期"),
                    exp = escape_html(&fmt_ts(b.expires_at)),
                    node = escape_html(&b.node_name),
                    fmt = b.format.as_str(),
                    id = escape_html(&b.id),
                    actor = escape_html(&b.created_by),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let body = format!(
        r#"{pagehead}
      <section class="sg-panel">
        <div class="sg-panel-head">
          <h2>{hub_title}</h2>
          {reload_action}
        </div>
        <dl class="sg-facts sg-facts-hub">
          <dt>Hub</dt><dd><span class="sg-code">{hub_id}</span> <span class="sg-badge sg-good">rev {rev} · {role}</span></dd>
          <dt>{l_cfg}</dt><dd><span class="sg-code">{cfg_path}</span></dd>
          <dt>{l_uds}</dt><dd><span class="sg-code">{uds}</span></dd>
          <dt>{l_preview}</dt><dd>{peers} {l_peers} · <span class="sg-code">sha256:{sha_short}…</span> <span class="sg-badge sg-info">{l_nopsk}</span></dd>
        </dl>
        <div data-diff-preview="{readable}"></div>
        <p class="sg-status" data-hub-reload-status aria-live="polite"></p>
      </section>
      <div class="sg-split">
        <section class="sg-panel">
          <div class="sg-panel-head">
            <h2 id="history">{snap_title}</h2>
            <span class="sg-muted">{snap_count} {l_records}</span>
          </div>
          <ul class="sg-list">{snap_rows}</ul>
        </section>
        <section class="sg-panel">
          <div class="sg-panel-head">
            <h2>{bundle_title}</h2>
            <span class="sg-muted">{bundle_count} {l_issued}</span>
          </div>
          <ul class="sg-list">{bundle_rows}</ul>
        </section>
      </div>"#,
        pagehead = page_head(
            title,
            tt(
                "Subgrid checks the config, swaps the file and restarts the Hub. Forwarding pauses briefly. If verification fails, Subgrid attempts to restore the previous config.",
                "校验并原子替换配置后，Subgrid 将重启 Hub，转发会短暂中断。验证失败时将尝试恢复原配置。"
            ),
            "",
        ),
        readable = current.access().allows(OperatorCapability::Diagnostics),
        l_cfg = tt("Config file", "配置文件"),
        l_uds = tt("UDS control socket", "本地控制接口"),
        l_preview = tt("Candidate preview", "候选配置预览"),
        l_peers = tt("active peers", "个活动对等体"),
        l_nopsk = tt("zero plaintext PSK in SQLite", "SQLite 中无明文 PSK"),
        l_records = tt("records", "条记录"),
        l_issued = tt("issued", "个已签发"),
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
    enrollment: bool,
    applications: &std::collections::BTreeMap<String, String>,
    version: &str,
    tab: Option<&str>,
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
            "Access center · Onboarding & Signed Sync",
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
            "接入中心 · 节点接入与签名同步",
            "设备授权申请",
            "暂无设备接入请求。",
            "预授权令牌",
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
                        r#"<button type="button" class="sg-btn sg-btn-sm sg-btn-primary" data-df-approve="{code}">{approve_lbl}</button>
                           <button type="button" class="sg-btn sg-btn-sm sg-btn-danger" data-df-deny="{code}">{deny_lbl}</button>"#,
                        code = escape_html(&r.user_code)
                    )
                } else {
                    "—".to_owned()
                };
                format!(
                    r#"<tr>
                        <td><code>{}</code></td>
                        <td><strong>{}</strong></td>
                        <td><span class="sg-type">{}</span></td>
                        <td><code>{}</code></td>
                        <td><code>{}</code></td>
                        <td>{}</td>
                        <td class="sg-cell-actions">{actions}</td>
                    </tr>"#,
                    escape_html(&r.user_code),
                    escape_html(&r.requested_name),
                    escape_html(type_caption(r.node_type, locale)),
                    escape_html(r.reserved_overlay_ip.as_deref().unwrap_or("-")),
                    escape_html(&r.underlay_subnets.join(", ")),
                    enrollment_badge(&r.state, locale),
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

    let zh = locale == Locale::ZhCn;
    let tt = |en: &'static str, cn: &'static str| if zh { cn } else { en };
    let create_tok_form = if can_onboard {
        format!(
            r#"<details class="sg-disclosure" id="issue-token">
              <summary>{create_tok_lbl}</summary>
              <div class="sg-disclosure-body">
              <form class="sg-form" data-create-enrtok-form>
                <div class="sg-form-grid sg-form-grid-5">
                <label>{l_type}<select name="node_type" class="sg-input">
                    {type_options}
                </select></label>
                <label>{l_uses}<input name="max_uses" type="number" min="1" max="10000" value="1" class="sg-input" placeholder="max_uses" required></label>
                <label>{l_ttl}<input name="ttl_secs" type="number" min="60" max="2592000" value="86400" class="sg-input" placeholder="TTL (s)" required></label>
                <label>{l_group}<select name="lan_group_id" class="sg-input">
                    <option value="">{l_nogroup}</option>
                    {group_options}
                </select></label>
                <label>{l_desc}<input name="description" type="text" maxlength="256" class="sg-input" placeholder="{l_desc}"></label>
                </div>
                <div class="sg-form-actions sg-actions-end"><button type="submit" class="sg-btn sg-btn-primary">{create_tok_lbl}</button></div>
              </form>
              <p class="sg-status" data-enrtok-status aria-live="polite"></p>
              </div>
            </details>"#,
            type_options = node_type_options(locale),
            l_type = tt("Node type", "节点类型"),
            l_uses = tt("Max uses", "最大使用次数"),
            l_ttl = tt("TTL (seconds)", "有效期（秒）"),
            l_group = tt("LAN group scope", "局域网组范围"),
            l_nogroup = tt("(no LAN group scope)", "（不限局域网组）"),
            l_desc = tt("Description", "描述"),
        )
    } else {
        format!(r#"<p class="sg-notice">{ro_notice}</p>"#)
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
                let status_html = enrollment_badge(status, locale);
                let revoke_btn = if can_onboard && t.revoked_at.is_none() {
                    format!(
                        r#"<button type="button" class="sg-btn sg-btn-sm sg-btn-danger" data-revoke-enrtok="{}">{revoke_lbl}</button>"#,
                        escape_html(&t.id)
                    )
                } else {
                    "—".to_owned()
                };
                format!(
                    r#"<tr>
                        <td><code>{}</code></td>
                        <td><code>{}</code></td>
                        <td><code>{}</code></td>
                        <td class="sg-num">{}/{}</td>
                        <td>{}</td>
                        <td>{status_html}</td>
                        <td class="sg-cell-actions">{revoke_btn}</td>
                    </tr>"#,
                    escape_html(&t.id),
                    escape_html(type_caption(t.node_type, locale)),
                    escape_html(t.lan_group_id.as_deref().unwrap_or("-")),
                    t.used_count,
                    t.max_uses,
                    escape_html(&t.description),
                )
            })
            .collect::<Vec<_>>()
            .join("
")
    };

    let pending = requests.iter().filter(|r| r.state == "pending").count();
    let active_tokens = tokens
        .iter()
        .filter(|t| t.revoked_at.is_none() && t.used_count < t.max_uses)
        .count();
    let pagehead = page_head(
        title,
        tt(
            "Approve RFC 8628 device requests, issue scoped pre-auth tokens and pin the Hub signing key.",
            "选择接入方式，或在下方处理设备申请、管理令牌与核对签名公钥。",
        ),
        "",
    );
    let k_pending = tt("Pending requests", "待审批请求");
    let k_requests = tt("Total requests", "请求总数");
    let req_total = requests.len();
    let k_active_tokens = tt("Active pre-auth tokens", "有效预授权令牌");
    let k_tokens = tt("Issued", "已签发");
    let tok_total = tokens.len();
    let k_key = tt("Signing key ID", "签名密钥 ID");
    let key_short = escape_html(signing_key_id);
    let h_code = tt("Code", "代码");
    let h_node = tt("Node", "节点");
    let h_type = tt("Type", "类型");
    let h_ip = tt("Reserved IP", "预留 IP");
    let h_underlay = tt("Underlay", "底层网段");
    let h_state = tt("State", "状态");
    let h_actions = tt("Actions", "操作");
    let h_scope = tt("Scope", "作用域");
    let h_group = tt("LAN group", "局域网组");
    let h_uses = tt("Uses", "使用次数");
    let h_desc = tt("Description", "描述");
    let h_status = tt("Status", "状态");
    let l_pub = tt("Public key (Ed25519)", "公钥（Ed25519）");
    let key_id = escape_html(signing_key_id);
    let pub_key = escape_html(signing_public_key);
    let show_qr = enrollment && can_onboard;
    let mut access = String::new();
    if can_onboard && tab.unwrap_or("device-flow") == "device-flow" {
        let lang = locale.html_lang();
        let mut task = |url: &str, title: &str, hint: &str| {
            access.push_str(&format!(
                r#"<a href="/console/{url}"><strong>{title} ↗</strong><span>{hint}</span></a>"#
            ));
        };
        task(
            &format!("nodes?lang={lang}#provision-node"),
            tt("Add network node", "添加网络节点"),
            tt("Servers, routers and hosts", "接入服务器、电脑或路由器"),
        );
        if show_qr {
            if !applications.is_empty() && operator.access_level == OperatorLevel::Admin {
                task(
                    &format!("applications?lang={lang}#pair"),
                    tt("Pair service node", "配对服务节点"),
                    tt("Use a code from the service", "输入服务端提供的配对码"),
                );
            }
            task(
                &format!("applications?lang={lang}#issue"),
                tt("Add app device", "添加应用设备"),
                tt("Authorize by QR code", "选择服务并生成授权二维码"),
            );
        }
        task(
            &format!("sublink?lang={lang}"),
            tt("Connect SubLink", "接入移动管理端"),
            tt("Manage this console on mobile", "通过手机监控与诊断网络"),
        );
        task(
            &format!("onboarding?lang={lang}&amp;tab=tokens"),
            tt("Automate enrollment", "自动化接入"),
            tt("Issue scoped tokens", "签发批量部署令牌"),
        );
        access = format!(r#"<nav id="access" class="sg-tasks">{access}</nav>"#);
    }
    let tab = if show_qr && tab == Some("qr") {
        "qr"
    } else {
        resolve_tab(tab, &["device-flow", "tokens"])
    };
    let tabs = render_tabs(
        "/console/onboarding",
        locale,
        tab,
        &[
            TabItem {
                key: "device-flow",
                label: tt("Device approvals", "设备审批"),
                count: Some(pending),
            },
            TabItem {
                key: "tokens",
                label: tt("Pre-Auth Tokens", "预授权令牌"),
                count: Some(active_tokens),
            },
            TabItem {
                key: "qr",
                label: if applications.is_empty() {
                    tt("Scan to join", "扫码接入")
                } else {
                    tt("Applications", "应用管理")
                },
                count: None,
            },
        ][..if show_qr { 3 } else { 2 }],
        tt("Onboarding sections", "接入页面分区"),
    );
    let panel = if tab == "qr" {
        pairing_panel(locale, operator, applications)
    } else if tab == "tokens" {
        format!(
            r#"        <section class="sg-kpi-grid sg-kpi-3">
            <article class="sg-kpi"><div class="sg-kpi-label">{k_pending}</div><div class="sg-kpi-value">{pending}</div><div class="sg-kpi-meta">{k_requests}: {req_total}</div></article>
            <article class="sg-kpi"><div class="sg-kpi-label">{k_active_tokens}</div><div class="sg-kpi-value">{active_tokens}</div><div class="sg-kpi-meta">{k_tokens}: {tok_total}</div></article>
            <article class="sg-kpi"><div class="sg-kpi-label">{k_key}</div><div class="sg-kpi-value sg-kpi-code">{key_short}</div><div class="sg-kpi-meta">Ed25519</div></article>
        </section>
        {create_tok_form}
        <section class="sg-card">
            <h2>{tok_heading}</h2>
            <div class="sg-table-wrap"><table class="sg-table">
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>{h_scope}</th>
                        <th>{h_group}</th>
                        <th class="sg-num">{h_uses}</th>
                        <th>{h_desc}</th>
                        <th>{h_status}</th>
                        <th class="sg-th-actions">{h_actions}</th>
                    </tr>
                </thead>
                <tbody>{tok_rows}</tbody>
            </table></div>
        </section>
"#,
        )
    } else {
        format!(
            r#"        <section class="sg-kpi-grid sg-kpi-3">
            <article class="sg-kpi"><div class="sg-kpi-label">{k_pending}</div><div class="sg-kpi-value">{pending}</div><div class="sg-kpi-meta">{k_requests}: {req_total}</div></article>
            <article class="sg-kpi"><div class="sg-kpi-label">{k_active_tokens}</div><div class="sg-kpi-value">{active_tokens}</div><div class="sg-kpi-meta">{k_tokens}: {tok_total}</div></article>
            <article class="sg-kpi"><div class="sg-kpi-label">{k_key}</div><div class="sg-kpi-value sg-kpi-code">{key_short}</div><div class="sg-kpi-meta">Ed25519</div></article>
        </section>
        <section class="sg-card">
            <h2>{df_heading}</h2>
            <p class="sg-status" data-df-status aria-live="polite"></p>
            <div class="sg-table-wrap"><table class="sg-table">
                <thead>
                    <tr>
                        <th>{h_code}</th>
                        <th>{h_node}</th>
                        <th>{h_type}</th>
                        <th>{h_ip}</th>
                        <th>{h_underlay}</th>
                        <th>{h_state}</th>
                        <th class="sg-th-actions">{h_actions}</th>
                    </tr>
                </thead>
                <tbody>{df_rows}</tbody>
            </table></div>
        </section>
        <section class="sg-card">
            <h2>{key_heading}</h2>
            <dl class="sg-facts">
              <dt>Key ID</dt><dd><code>{key_id}</code></dd>
              <dt>{l_pub}</dt><dd><code>{pub_key}</code></dd>
            </dl>
        </section>
"#,
        )
    };

    let body = format!(
        r#"{pagehead}
{access}
{tabs}
{panel}"#
    );
    keep_query_in_lang_links(
        render_shell(
            title,
            locale,
            version,
            "onboarding",
            Some(operator),
            Some(csrf_token),
            &body,
        ),
        &[("tab", tab)],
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
    tab: Option<&str>,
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

    let zh_probe = locale == Locale::ZhCn;
    let probe_mode_lbl = if zh_probe {
        "探测模式"
    } else {
        "Probe mode"
    };
    let port_lbl = if zh_probe {
        "TCP 端口（可选，仅 TCP 探测使用）"
    } else {
        "TCP port (optional, only used by TCP probes)"
    };
    let port_ph = if zh_probe {
        "TCP 端口（可选）"
    } else {
        "TCP port (optional)"
    };

    let peer_rows = if items.is_empty() {
        format!(r#"<tr><td colspan="6" class="sg-muted">{empty_peers}</td></tr>"#)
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
                        <td><strong>{}</strong><small class="sg-cell-sub"><code>{}</code></small></td>
                        <td>{}</td>
                        <td><code>{}</code></td>
                        <td class="sg-num">{}</td>
                        <td><code>{}</code><small class="sg-cell-sub">{}</small></td>
                        <td class="sg-explain">{}</td>
                    </tr>"#,
                    escape_html(&item.node.name),
                    escape_html(&item.node.overlay_ip),
                    state_badge(item.liveness_state.as_str()),
                    escape_html(item.root_cause.as_str()),
                    escape_html(&age_str),
                    escape_html(&traffic_str),
                    escape_html(&drops_str),
                    escape_html(&explanation),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let probe_peer_rows = if items.is_empty() {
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
                        <td><strong>{}</strong><small class="sg-cell-sub"><code>{}</code></small></td>
                        <td>{}</td>
                        <td><code>{}</code></td>
                        <td class="sg-num">{}</td>
                        <td><code>{}</code><small class="sg-cell-sub">{}</small></td>
                        <td class="sg-explain">{}</td>
                        <td class="sg-cell-actions">
                            <form class="sg-form-inline sg-probe-form" data-probe-form="{}">
                                <select name="mode" class="sg-input" aria-label="{probe_mode_lbl}" data-probe-mode>
                                    <option value="icmp" selected>ICMP</option>
                                    <option value="tcp">TCP</option>
                                    <option value="pmtu">PMTU</option>
                                </select>
                                <input name="port" type="number" min="1" max="65535" class="sg-input sg-input-sm" placeholder="{port_ph}" aria-label="{port_lbl}" title="{port_lbl}">
                                <button type="submit" class="sg-btn sg-btn-sm">{run_probe_lbl}</button>
                            </form>
                        </td>
                    </tr>"#,
                    escape_html(&item.node.name),
                    escape_html(&item.node.overlay_ip),
                    state_badge(item.liveness_state.as_str()),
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
                        <td><span class="sg-type">{}</span></td>
                        <td>{}</td>
                        <td><code>{}</code></td>
                        <td><code>{}</code></td>
                        <td>{}</td>
                    </tr>"#,
                    escape_html(&p.node_id),
                    escape_html(&p.target_ip),
                    escape_html(p.probe_kind.as_str()),
                    state_badge(p.status.as_str()),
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
    let zh = locale == Locale::ZhCn;
    let tt = |en: &'static str, cn: &'static str| if zh { cn } else { en };
    let poll_action =
        format!(r#"<button type="button" class="sg-btn" data-diag-poll-btn>{poll_btn}</button>"#);
    let pagehead = page_head(
        title,
        tt(
            "Passive liveness from the Hub UDS, drop-counter root causes, isolated active probes and webhook alerts.",
            "基于 Hub UDS 的被动探活、丢包计数根因分类、隔离主动探测与 Webhook 告警。",
        ),
        &poll_action,
    );
    let hub = escape_html(hub_id);
    let h_node = tt("Node / Overlay IP", "节点 / Overlay IP");
    let h_live = tt("Liveness", "在线状态");
    let h_cause = tt("Root cause", "根因");
    let h_seen = tt("Last seen", "最近可见");
    let h_traffic = tt("Traffic &amp; drop deltas", "流量与丢包增量");
    let h_explain = tt("Explanation", "说明");
    let h_probe = tt("Active probe", "主动探测");
    let h_nodeid = tt("Node ID", "节点 ID");
    let h_target = tt("Target IP", "目标 IP");
    let h_mode = tt("Mode", "模式");
    let h_status = tt("Status", "状态");
    let h_hint = tt("Hint", "提示");
    let h_detail = tt("Detail", "详情");
    let c_online = counts.online;
    let c_degraded = counts.degraded;
    let c_offline = counts.offline;
    let c_unknown = counts.unknown;
    let tab = resolve_tab(tab, &["liveness", "topology", "probe", "alerts"]);
    let lang = locale.html_lang();
    let tabs = render_tabs(
        "/console/diagnostics",
        locale,
        tab,
        &[
            TabItem {
                key: "liveness",
                label: tt("Peer Liveness", "对等体探活"),
                count: Some(items.len()),
            },
            TabItem {
                key: "topology",
                label: tt("Topology", "网络拓扑"),
                count: None,
            },
            TabItem {
                key: "probe",
                label: tt("Active Probe", "主动探测"),
                count: Some(recent_probes.len()),
            },
            TabItem {
                key: "alerts",
                label: tt("Webhook Alerts", "Webhook 告警"),
                count: None,
            },
        ],
        tt("Diagnostics sections", "诊断页面分区"),
    );
    let probe_peers = format!(
        r#"<section class="sg-card">
            <h2>{peers_heading}</h2>
            <p class="sg-muted sg-card-sub">{probe_hint} · Hub <code>{hub}</code> <span class="sg-status" data-diag-status aria-live="polite"></span></p>
            <div class="sg-table-wrap"><table class="sg-table">
                <thead>
                    <tr>
                        <th>{h_node}</th>
                        <th>{h_live}</th>
                        <th>{h_cause}</th>
                        <th class="sg-num">{h_seen}</th>
                        <th>{h_traffic}</th>
                        <th>{h_explain}</th>
                        <th class="sg-th-actions">{h_probe}</th>
                    </tr>
                </thead>
                <tbody>{probe_peer_rows}</tbody>
            </table></div>
        </section>"#,
        probe_hint = tt(
            "Default probe mode is ICMP; the TCP port is optional and only used by TCP probes.",
            "默认探测模式为 ICMP；TCP 端口为可选，仅 TCP 探测使用。",
        ),
    );
    let panel = match tab {
        "topology" => format!(
            r#"        <section class="sg-card sg-topology-card">
            <h2>{topo_heading} <a class="sg-muted sg-topo-pagelink" href="/console/topology?lang={lang}">{topo_link} →</a></h2>
            {topology_svg}
        </section>
"#,
        ),
        "probe" => format!(
            r#"{probe_peers}
        <section class="sg-card">
            <h2>{probes_heading}</h2>
            <div class="sg-table-wrap"><table class="sg-table">
                <thead>
                    <tr>
                        <th>{h_nodeid}</th>
                        <th>{h_target}</th>
                        <th>{h_mode}</th>
                        <th>{h_status}</th>
                        <th>RTT / PMTU</th>
                        <th>{h_hint}</th>
                        <th>{h_detail}</th>
                    </tr>
                </thead>
                <tbody>{probe_rows}</tbody>
            </table></div>
        </section>"#
        ),
        "alerts" => format!(
            r#"        {alerts_panel}
"#,
        ),
        _ => format!(
            r#"        <section class="sg-grid" aria-label="{summary_heading}">
            <div class="sg-stat sg-stat-online"><span class="sg-stat-label">{lbl_online}</span><strong>{c_online}</strong></div>
            <div class="sg-stat sg-stat-degraded"><span class="sg-stat-label">{lbl_degraded}</span><strong>{c_degraded}</strong></div>
            <div class="sg-stat sg-stat-offline"><span class="sg-stat-label">{lbl_offline}</span><strong>{c_offline}</strong></div>
            <div class="sg-stat"><span class="sg-stat-label">{lbl_unknown}</span><strong>{c_unknown}</strong></div>
        </section>
        <section class="sg-card">
            <h2>{peers_heading}</h2>
            <p class="sg-muted sg-card-sub">{summary_heading} · Hub <code>{hub}</code> <span class="sg-status" data-diag-status aria-live="polite"></span></p>
            <div class="sg-table-wrap"><table class="sg-table">
                <thead>
                    <tr>
                        <th>{h_node}</th>
                        <th>{h_live}</th>
                        <th>{h_cause}</th>
                        <th class="sg-num">{h_seen}</th>
                        <th>{h_traffic}</th>
                        <th>{h_explain}</th>
                    </tr>
                </thead>
                <tbody>{peer_rows}</tbody>
            </table></div>
        </section>
"#,
        ),
    };

    let body = format!(
        r#"{pagehead}
{tabs}
{panel}"#
    );
    keep_query_in_lang_links(
        render_shell(
            title,
            locale,
            version,
            "diagnostics",
            Some(operator),
            Some(csrf_token),
            &body,
        ),
        &[("tab", tab)],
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
                    r#"<tr><td class="sg-code sg-muted sg-nowrap">#{id}</td><td class="sg-nowrap"><time datetime="{iso}">{iso}</time></td><td class="sg-code sg-actor">{actor}</td><td class="sg-nowrap"><span class="sg-code">{action}</span></td><td class="sg-target">{tt}:<wbr><span class="sg-code">{tid_wbr}</span></td><td><span class="sg-badge {badge}">{outcome}</span></td><td class="sg-detail">{detail}</td></tr>"#,
                    id = ev.id,
                    iso = format_utc_iso(ev.created_at),
                    actor = escape_html(&ev.actor_id),
                    action = escape_html(&ev.action),
                    tt = escape_html(&ev.target_type),
                    tid_wbr = escape_html(&ev.target_id).replace('_', "_<wbr>"),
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
        r#"{pagehead}
      <section class="sg-panel">
        <div class="sg-panel-head">
          <h2>{title}</h2>
          <span class="sg-muted">{showing} {shown_from}–{shown_to} / {total}</span>
        </div>
        {error_html}
        <form class="sg-filter" method="get" action="/console/audit">
          <input type="hidden" name="lang" value="{lang}">
          <label>{lbl_action}<input type="text" name="action_prefix" maxlength="64" value="{v_prefix}" placeholder="node."></label>
          <label>{lbl_actor}<input type="text" name="actor" maxlength="64" value="{v_actor}"></label>
          <label>{lbl_target}<input type="text" name="target_type" maxlength="32" value="{v_target}" placeholder="node"></label>
          <label>{lbl_since}<input type="text" name="since" maxlength="32" value="{v_since}" placeholder="2026-12-01"></label>
          <label>{lbl_until}<input type="text" name="until" maxlength="32" value="{v_until}" placeholder="2026-12-31"></label>
          <label class="sg-filter-limit">{lbl_limit}<input type="number" name="limit" min="1" max="500" value="{limit}"></label>
          <div class="sg-form-actions">
            <a class="sg-btn" href="/api/v1/audit?{export_qs_json}">{btn_json}</a>
            <a class="sg-btn" href="/api/v1/audit?{export_qs_csv}">{btn_csv}</a>
            <a class="sg-btn" href="/console/audit?lang={lang}">{btn_reset}</a>
            <button type="submit" class="sg-btn sg-btn-primary">{btn_filter}</button>
          </div>
        </form>
        <div class="sg-table-wrap">
          <table class="sg-table sg-audit-table">
            <thead><tr><th>#</th><th>{col_time}</th><th>{lbl_actor}</th><th>{col_action}</th><th>{col_target}</th><th>{col_outcome}</th><th>{col_detail}</th></tr></thead>
            <tbody>
            {rows}
            </tbody>
          </table>
        </div>
        <div class="sg-pagination">{prev_link} {next_link}</div>
      </section>"#,
        pagehead = page_head(
            title,
            t(
                "Tamper-evident record of operator, node and system actions. Filter, page and export as JSON or CSV.",
                "操作员、节点与系统操作的审计记录，支持筛选、分页，并可导出 JSON 或 CSV。"
            ),
            "",
        ),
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
    tab: Option<&str>,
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
          <p class="sg-status" data-op-admin-status aria-live="polite"></p>
        </section>
        <details class="sg-disclosure" id="create-operator">
          <summary>{create_title}</summary>
          <div class="sg-disclosure-body">
          <form class="sg-form" data-op-create>
            <div class="sg-form-grid">
            <label>{h_user}<input name="username" required minlength="3" maxlength="64" autocomplete="off"></label>
            <label>{h_display}<input name="display_name" maxlength="128" autocomplete="off"></label>
            <label>{h_password}<input name="password" type="password" required minlength="10" autocomplete="new-password"></label>
            <label>{h_role}<select name="access_level"><option value="viewer">viewer</option><option value="operator" selected>operator</option><option value="admin">admin</option></select></label>
            <label>{h_caps}<input name="capabilities" type="number" min="0" max="63" value="0"></label>
            </div>
            <div class="sg-form-actions sg-actions-end"><button type="submit" class="sg-btn sg-btn-primary">{create_btn}</button></div>
          </form>
          </div>
        </details>"#,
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

    let my_pk_title = t(
        "My Passkeys (WebAuthn ES256)",
        "我的通行密钥（WebAuthn ES256）",
    );
    let add_pk_btn = t("Register Passkey", "注册 Passkey");
    let sessions_title = if admin {
        t("Active sessions (all operators)", "活动会话（全部操作员）")
    } else {
        t("My active sessions", "我的活动会话")
    };
    let passkeys_title = if admin {
        t("Passkeys (all operators)", "通行密钥（全部操作员）")
    } else {
        t(
            "My passkeys — rename or remove",
            "我的通行密钥 — 重命名或移除",
        )
    };
    let h_user = t("Operator", "操作员");
    let h_sid = t("Session", "会话");
    let h_method = t("Method", "认证方式");
    let h_created = t("Created (UTC)", "创建时间（UTC）");
    let h_expires = t("Expires (UTC)", "过期时间（UTC）");
    let h_label = t("Label", "标签");
    let h_actions = t("Actions", "操作");
    let pagehead = page_head(
        t("Operators &amp; Passkeys", "操作员与通行密钥"),
        t(
            "Manage console operators, active sessions, WebAuthn passkeys and review key status.",
            "管理控制台操作员、活动会话、WebAuthn 通行密钥，并查看密钥状态。",
        ),
        "",
    );
    let key_status_panel = match key_status.filter(|_| admin) {
        Some(ks) => render_key_status_panel(locale, ks),
        None => String::new(),
    };
    let allowed: &[&str] = if admin {
        &["operators", "passkeys", "sessions", "keys"]
    } else {
        &["passkeys", "sessions"]
    };
    let tab = resolve_tab(tab, allowed);
    let mut tab_items = Vec::new();
    if admin {
        tab_items.push(TabItem {
            key: "operators",
            label: t("Operators", "操作员"),
            count: Some(operators.len()),
        });
    }
    tab_items.push(TabItem {
        key: "passkeys",
        label: t("Passkeys", "通行密钥"),
        count: Some(passkeys.len()),
    });
    tab_items.push(TabItem {
        key: "sessions",
        label: t("Sessions", "会话"),
        count: Some(sessions.len()),
    });
    if admin {
        tab_items.push(TabItem {
            key: "keys",
            label: t("Key Status", "密钥状态"),
            count: None,
        });
    }
    let tabs = render_tabs(
        "/console/operators",
        locale,
        tab,
        &tab_items,
        t("Operators sections", "操作员页面分区"),
    );
    let pk_label_lbl = t("Passkey label", "通行密钥标签");
    let pk_label_ph = t("e.g. Security Key", "例如：安全密钥");
    let cur_pw_lbl = t("Current Password", "当前密码");
    let pw_hint = t(
        "Registering a passkey requires your current password.",
        "注册通行密钥需要验证您的当前密码。",
    );
    let my_panel = format!(
        r#"      <section class="sg-panel">
        <div class="sg-panel-head">
          <h2>{my_pk_title}</h2>
        </div>
        <form class="sg-form sg-passkey-register" data-register-passkey-form>
          <div class="sg-form-grid">
            <label>{pk_label_lbl}<input name="label" maxlength="80" autocomplete="off" placeholder="{pk_label_ph}"></label>
            <label>{cur_pw_lbl}<input name="current_password" type="password" autocomplete="current-password" required></label>
          </div>
          <p class="sg-muted sg-form-hint">{pw_hint}</p>
          <div class="sg-form-actions"><button type="submit" class="sg-btn sg-btn-primary" data-register-passkey-btn>{add_pk_btn}</button></div>
        </form>
        <ul class="sg-list">{pk_rows}</ul>
        <p class="sg-status" data-passkey-status aria-live="polite"></p>
      </section>
"#,
    );
    let panel = match tab {
        "operators" => format!(
            r#"      {operators_panel}
"#,
        ),
        "sessions" => format!(
            r#"      <section class="sg-panel">
        <div class="sg-panel-head"><h2>{sessions_title}</h2></div>
        <div class="sg-table-wrap"><table class="sg-table">
          <thead><tr><th>{h_user}</th><th>{h_sid}</th><th>{h_method}</th><th>{h_created}</th><th>{h_expires}</th><th>{h_actions}</th></tr></thead>
          <tbody>{session_rows}</tbody>
        </table></div>
        <p class="sg-status" data-session-status aria-live="polite"></p>
      </section>
"#,
        ),
        "keys" => format!(
            r#"      {key_status_panel}
"#,
        ),
        _ => format!(
            r#"{my_panel}
      <section class="sg-panel">
        <div class="sg-panel-head"><h2>{passkeys_title}</h2></div>
        <div class="sg-table-wrap"><table class="sg-table">
          <thead><tr><th>{h_user}</th><th>{h_label}</th><th>{h_created}</th><th>{h_actions}</th></tr></thead>
          <tbody>{passkey_rows}</tbody>
        </table></div>
        <p class="sg-status" data-pk-admin-status aria-live="polite"></p>
      </section>"#,
        ),
    };

    let body = format!(
        r#"{pagehead}
{tabs}
{panel}"#
    );
    keep_query_in_lang_links(
        render_shell(
            t("Operators & Passkeys", "操作员与通行密钥"),
            locale,
            version,
            "operators",
            Some(current),
            Some(csrf_token),
            &body,
        ),
        &[("tab", tab)],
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
            <div class="sg-alert-row"><h2>{heading}</h2><div class="sg-alert-status">{status_html}</div></div>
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
    let zh = locale == Locale::ZhCn;
    let body = format!(
        r#"{pagehead}
        <section class="sg-card sg-topology-card">
            {topology_svg}
            <p class="sg-card-foot"><a href="/api/v1/topology"><code>GET /api/v1/topology</code></a></p>
        </section>"#,
        pagehead = page_head(
            title,
            if zh {
                "本地 Hub、远端 Hub 与受管节点的实时连接关系；连线与状态条颜色表示在线状态。"
            } else {
                "Live relationships between the local Hub, remote Hubs and managed nodes; link and bar colours show liveness."
            },
            &format!(r#"<a class="sg-btn" href="/console/diagnostics?lang={lang}">← {back}</a>"#),
        ),
    );
    render_shell(
        title,
        locale,
        version,
        "topology",
        Some(operator),
        Some(csrf_token),
        &body,
    )
}

fn gateway_bandwidth(locale: Locale, admin: bool) -> String {
    let tt = |en: &'static str, cn: &'static str| if locale == Locale::ZhCn { cn } else { en };
    let editor = if admin {
        format!(
            r#"<form class="sg-form" data-bandwidth-editor autocomplete="off" hidden>
            <div class="sg-form-grid">
              <label>{download}<input name="download_mbps" required inputmode="decimal" aria-describedby="rate-help rate-warning"></label>
              <label>{upload}<input name="upload_mbps" required inputmode="decimal" aria-describedby="rate-help rate-warning"></label>
            </div>
            <small class="sg-muted" id="rate-help">{help}</small>
            <p id="rate-warning" role="alert"></p>
            <div class="sg-actions">
              <button class="sg-btn sg-btn-primary" type="submit" data-bandwidth-review disabled>{review}</button>
              <button class="sg-btn" type="button" data-bandwidth-clear>{clear}</button>
              <button class="sg-btn" type="button" data-bandwidth-reset hidden>{reset}</button>
            </div>
          </form>"#,
            download = tt("Download (Mbps)", "下载上限（Mbps）"),
            upload = tt("Upload (Mbps)", "上传上限（Mbps）"),
            help = tt(
                "Enter 0.064–1000 Mbps with up to 3 decimal places. Set either direction to 0 for unlimited speed.",
                "可填 0.064–1000 Mbps，最多 3 位小数。任一方向填 0 即不限速。"
            ),
            review = tt("Review limits", "核对限速"),
            clear = tt("Clear limits", "清除限速"),
            reset = tt("Load latest", "载入最新设置"),
        )
    } else {
        String::new()
    };
    format!(
        r#"<p role="alert" data-bandwidth-unavailable hidden>{unavailable}</p>
        <section data-gateway-bandwidth aria-labelledby="rate-title" hidden>
          <div class="sg-actions">
            <h2 id="rate-title">{title}</h2>
            <span data-bandwidth-state></span>
            <span data-bandwidth-summary></span>
          </div>
          <strong data-bandwidth-subject></strong>
          <p class="sg-muted">{scope}</p>
          {editor}
          <button class="sg-btn" type="button" data-bandwidth-cancel>{close}</button>
        </section>"#,
        title = tt("Bandwidth limits", "网关限速"),
        close = tt("Close", "关闭"),
        unavailable = tt(
            "Bandwidth limits unavailable. Retrying…",
            "暂时无法获取网关限速设置，正在重试…"
        ),
        scope = tt(
            "All devices on this gateway share these limits. Download and upload refer to the device.",
            "使用此网关的全部设备共享限速，下载和上传均以设备端为准。"
        ),
    )
}

fn pairing_panel(
    locale: Locale,
    operator: &OperatorRecord,
    applications: &std::collections::BTreeMap<String, String>,
) -> String {
    let tt = |en: &'static str, cn: &'static str| if locale == Locale::ZhCn { cn } else { en };
    let h_state = tt("State", "状态");
    let h_actions = tt("Actions", "操作");
    let mut registry = String::new();
    if !applications.is_empty() {
        let options = applications
            .keys()
            .map(|id| format!("<option>{id}</option>"))
            .collect::<String>();
        let pairing = if operator.access_level == OperatorLevel::Admin {
            format!(
                r#"<details class="sg-disclosure" id="pair"><summary>{}</summary><div class="sg-disclosure-body"><p class="sg-muted">{}</p><form class="sg-form" data-pair autocomplete="off">
                <label>{}<input name="label" required maxlength="32" pattern="[a-z0-9\-]{{1,32}}" placeholder="node-01"></label>
                <label>{}<input name="paircode" inputmode="numeric" autocomplete="off" required pattern="[0-9]{{4}}-?[0-9]{{4}}" maxlength="9" placeholder="0000-0000"></label>
                <button class="sg-btn sg-btn-primary" type="submit" value="pair">{}</button>
                <button class="sg-btn sg-btn-danger" type="submit" value="reject" formnovalidate>{}</button></form></div></details>"#,
                tt("Pair service node", "配对服务节点"),
                tt(
                    "Enter the code shown on the node. Compare fingerprints before approving.",
                    "输入节点显示的配对码，批准前请核对两端指纹。"
                ),
                tt("Node name", "节点名称"),
                tt("Pairing code", "配对码"),
                tt("Pair node", "配对节点"),
                tt("Reject", "拒绝")
            )
        } else {
            String::new()
        };
        let alias = if operator.access_level == OperatorLevel::Admin {
            format!(
                r#"<form class="sg-form" data-gateway-alias autocomplete="off" hidden>
                <strong data-alias-subject></strong>
                <label>{}<input name="alias" aria-describedby="alias-help"></label>
                <div class="sg-actions">
                  <button type="submit" class="sg-btn sg-btn-primary" disabled>{}</button>
                  <button type="button" class="sg-btn" data-alias-cancel>{}</button>
                </div>
                <small id="alias-help" class="sg-muted">{}</small>
            </form>"#,
                tt("Display name", "管理名称"),
                tt("Review name", "核对名称"),
                tt("Cancel", "取消"),
                tt(
                    "Shown only in this console. Enter up to 48 characters or leave blank to clear. The app’s lab number stays the same.",
                    "仅在控制台显示，最多 48 个字符，留空可清除。应用中的实验室编号保持不变。"
                )
            )
        } else {
            String::new()
        };
        let bandwidth = gateway_bandwidth(locale, operator.access_level == OperatorLevel::Admin);
        registry = format!(
            r#"<label class="sg-form-inline">{} <select data-application>{options}</select></label>
            <section data-services><h3>{}</h3>{pairing}{alias}{bandwidth}<div class="sg-table-wrap"><table class="sg-table"><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody data-nodes></tbody></table></div></section>"#,
            tt("Application", "应用"),
            tt("Service nodes", "服务节点"),
            tt("Node", "节点"),
            h_state,
            tt("Devices", "设备"),
            h_actions,
        );
    }
    format!(
        r#"<section class="sg-card" data-enrollment>
        <h1>{}</h1>{registry}<p role="status"></p><section data-devices><p class="sg-muted" data-private-binding hidden></p><details class="sg-disclosure" id="issue"><summary>{}</summary><div class="sg-disclosure-body"><p class="sg-muted">{}</p>
        <form class="sg-form" data-issue>
        <label>{}<input name="label" required maxlength="32" pattern="[a-z0-9\-]{{1,32}}" placeholder="device-01"></label>
        <label>{}<select name="target" required></select></label>
        <button type="submit" class="sg-btn sg-btn-primary" disabled>{}</button></form>
        </div></details><div data-code></div>
        <div class="sg-table-wrap"><table class="sg-table"><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody></tbody></table></div></section></section>"#,
        if applications.is_empty() {
            tt("Service enrollment", "服务接入")
        } else {
            tt("Applications", "应用管理")
        },
        tt("Add device", "添加设备"),
        tt(
            "The first device to scan receives access. Keep this code private.",
            "首台扫码设备将获得授权，请勿分享二维码。"
        ),
        tt("Device", "设备"),
        tt("Service node", "服务节点"),
        tt("Generate QR", "生成二维码"),
        tt("Device", "设备"),
        tt("Service node", "服务节点"),
        h_state,
        h_actions
    )
}

pub fn applications(
    locale: Locale,
    operator: &OperatorRecord,
    csrf: &str,
    config: &crate::config::ServerConfig,
    version: &str,
) -> String {
    let zh = locale == Locale::ZhCn;
    let title = if zh { "应用管理" } else { "Applications" };
    let body = if config.applications.is_empty() && config.enrollment_socket.is_none() {
        let hint = if zh {
            "请在服务器配置的 [server.applications] 中登记应用及本地服务套接字，重启后即可配对。"
        } else {
            "Register an application and its local socket in [server.applications], then restart the server."
        };
        format!(r#"<section class="sg-card"><h2>{title}</h2><p>{hint}</p></section>"#)
    } else {
        pairing_panel(locale, operator, &config.applications)
    };
    render_shell(
        title,
        locale,
        version,
        "applications",
        Some(operator),
        Some(csrf),
        &body,
    )
}
