//! Frameless server-rendered NOC console HTML and embedded static assets.
//! Follows the Radix layout contract: zero frontend frameworks, native
//! `light-dark()` theming, `tabular-nums`, and minimal progressive-enhancement JS.

use crate::config::AppConfig;

pub const CSS: &str = include_str!("../assets/console/console.css");
pub const JS: &str = include_str!("../assets/console/console.js");
pub const LOGO_SVG: &str = include_str!("../assets/console/logo.svg");

pub fn render_overview(cfg: &AppConfig, schema_version: i64, version: &str) -> String {
    let hub_id = escape(&cfg.default_hub.id);
    let hub_name = escape(&cfg.default_hub.display_name);
    let subnet = escape(&cfg.ipam.default_hub_subnet);
    let port = cfg.default_hub.listen_port;
    let probe_note = if cfg.ipam.reserve_probe_slot {
        ".2 reserved (probe)"
    } else {
        ".2 available"
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Overview · Subgrid Console</title>
  <link rel="icon" type="image/svg+xml" href="/console/assets/logo.svg">
  <link rel="stylesheet" href="/console/assets/console.css">
</head>
<body>
  <div class="sg-shell">
    <aside class="sg-sidebar">
      <div class="sg-sidebar-head">
        <a class="sg-brand" href="/console/">
          <img class="sg-mark" src="/console/assets/logo.svg" alt="">
          <div><strong>Subgrid</strong><br><span>Subnetra Control Plane</span></div>
        </a>
      </div>
      <nav class="sg-nav" aria-label="Primary">
        <div class="sg-navgroup">
          <span class="sg-nav-label">Workspace</span>
          <a href="/console/" aria-current="page">Overview</a>
          <a href="/console/?view=hubs">Hubs</a>
          <a href="/console/?view=nodes">Nodes</a>
          <a href="/console/?view=subnets">Subnets &amp; Groups</a>
        </div>
        <div class="sg-navgroup">
          <span class="sg-nav-label">Access &amp; Diagnostics</span>
          <a href="/console/?view=enrollment">Enrollment</a>
          <a href="/console/?view=policies">Policies</a>
          <a href="/console/?view=diagnostics">Diagnostics</a>
        </div>
        <div class="sg-navgroup">
          <span class="sg-nav-label">Operations</span>
          <a href="/console/?view=audit">Audit</a>
          <a href="/console/?view=system">System</a>
          <a href="/console/?view=operators">Operators</a>
        </div>
      </nav>
      <div class="sg-sidefoot">
        <span>M0 Bootstrap</span>
        <span>v{version}</span>
      </div>
    </aside>

    <header class="sg-top">
      <div class="sg-location">
        <span>Subgrid</span>
        <span aria-hidden="true">/</span>
        <strong>Mesh overview</strong>
      </div>
      <div class="sg-top-actions">
        <span class="sg-chip">Localhost preview</span>
        <button class="sg-button" type="button" data-theme-toggle>Theme</button>
      </div>
    </header>

    <main class="sg-main">
      <div class="sg-stack">
        <section class="sg-panel sg-banner">
          <div>
            <h1><span class="sg-badge sg-info">M0 Bootstrap</span> {hub_name}</h1>
            <div class="sg-banner-meta">
              <span class="sg-code">{hub_id}</span>
              <span>UDP :{port}</span>
              <span class="sg-code">{subnet}</span>
              <span>{probe_note}</span>
              <span>SQLite schema v{schema_version}</span>
            </div>
          </div>
          <div>
            <a class="sg-button sg-primary" href="/console/?view=enrollment">Onboarding (M3)</a>
            <a class="sg-button" href="/console/?view=nodes">Add Node (M2)</a>
          </div>
        </section>

        <section class="sg-metrics" aria-label="Key metrics">
          <div class="sg-panel sg-metric">
            <span class="sg-metric-label">Hub Cluster</span>
            <span class="sg-metric-val">1 configured</span>
            <span class="sg-metric-sub">Default co-located hub · UDS ready in M2</span>
          </div>
          <div class="sg-panel sg-metric">
            <span class="sg-metric-label">Spoke Nodes</span>
            <span class="sg-metric-val">0 / 127</span>
            <span class="sg-metric-sub">Host 0 · Network 0 · Edge 0</span>
          </div>
          <div class="sg-panel sg-metric">
            <span class="sg-metric-label">IPAM &amp; Export Quota</span>
            <span class="sg-metric-val">0%</span>
            <meter class="sg-meter" min="0" max="128" value="0">0%</meter>
            <span class="sg-metric-sub">0 / 128 exported LAN prefixes</span>
          </div>
          <div class="sg-panel sg-metric">
            <span class="sg-metric-label">Attention &amp; Pending</span>
            <span class="sg-metric-val">0</span>
            <span class="sg-metric-sub">0 pending Device Flow · 0 degraded</span>
          </div>
        </section>

        <div class="sg-split">
          <section class="sg-panel">
            <div class="sg-panel-head">
              <h2>Attention &amp; Pending Onboarding</h2>
              <span class="sg-badge sg-good">Clean</span>
            </div>
            <p class="sg-muted">Pending RFC 8628 Device Flow requests, offline network devices, and clock/epoch anomalies will surface here for one-click review.</p>
          </section>

          <section class="sg-panel">
            <div class="sg-panel-head">
              <h2>Silent-Drop Anomaly Radar</h2>
              <span class="sg-muted">15m / 1h delta</span>
            </div>
            <ul class="sg-list">
              <li><div><span class="sg-code">auth_or_invalid</span><small>PSK mismatch, obfuscate drift, or clock rollback</small></div><span class="sg-badge sg-good">0</span></li>
              <li><div><span class="sg-code">spoof</span><small>Unregistered inner source prefix</small></div><span class="sg-badge sg-good">0</span></li>
              <li><div><span class="sg-code">no_route</span><small>Blocked by lan_groups or missing rule</small></div><span class="sg-badge sg-good">0</span></li>
              <li><div><span class="sg-code">unknown_peer</span><small>Public scanner background noise</small></div><span class="sg-badge">0</span></li>
            </ul>
          </section>
        </div>

        <section class="sg-panel">
          <div class="sg-panel-head">
            <h2>Hub Cluster Status</h2>
            <span class="sg-muted">Default hub + remote mTLS shards (M5)</span>
          </div>
          <div class="sg-table-wrap">
            <table class="sg-table">
              <thead>
                <tr>
                  <th>Hub</th>
                  <th>Role</th>
                  <th>Management Subnet</th>
                  <th>Slots</th>
                  <th>Obfuscate</th>
                  <th>State</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td><strong>{hub_name}</strong><br><span class="sg-code sg-muted">{hub_id}</span></td>
                  <td>Default (co-located)</td>
                  <td class="sg-code">{subnet}</td>
                  <td>0 / 127</td>
                  <td><span class="sg-badge sg-info">{}</span></td>
                  <td><span class="sg-badge sg-warn">Standby (M2)</span></td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <section class="sg-panel">
          <div class="sg-panel-head">
            <h2>Overlay / LAN Prefix Lookup</h2>
            <span class="sg-muted">Authoritative IPAM &amp; route ownership</span>
          </div>
          <form class="sg-search-row" method="get" action="/console/">
            <input class="sg-input sg-code" type="search" name="q" placeholder="10.70.0.12 or 192.168.88.0/24" spellcheck="false">
            <button class="sg-button sg-primary" type="submit">Locate &amp; Diagnose</button>
          </form>
        </section>
      </div>
    </main>
  </div>
  <script src="/console/assets/console.js" defer></script>
</body>
</html>
"#,
        if cfg.default_hub.obfuscate {
            "On"
        } else {
            "Off"
        },
        version = escape(version),
    )
}

fn escape(input: &str) -> String {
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
