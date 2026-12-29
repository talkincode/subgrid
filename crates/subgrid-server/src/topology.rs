//! v0.2 Wave 4: pure server-side-rendered SVG live network topology.
//!
//! Builds a deterministic topology graph (local Hub, registered remote Hubs, managed
//! nodes and the links between them) from SQLite and renders it as inline SVG that is
//! compliant with the strict console CSP: no `<script>`, no `style="..."` attributes,
//! styling exclusively through CSS classes in `console.css` (plus XML presentation
//! attributes where needed). All dynamic text is XML/HTML-escaped.

use crate::console::{Locale, escape_html};
use crate::http::AppState;
use serde::Serialize;
use subgrid_core::diagnostics::{LivenessState, RootCause};
use subgrid_store::StoreError;

/// Local Hub vertex of the topology graph.
#[derive(Clone, Debug, Serialize)]
pub struct TopologyHub {
    pub id: String,
    pub display_name: String,
    pub endpoint: String,
    pub management_subnet: String,
    pub config_revision: i64,
}

/// Remote Hub vertex (from the `remote_hubs` cluster registry).
#[derive(Clone, Debug, Serialize)]
pub struct TopologyRemoteHub {
    pub id: String,
    pub hub_id: String,
    pub name: String,
    pub cluster_role: String,
    pub ha_pattern: String,
    pub endpoint_url: String,
    pub status: String,
    pub current_epoch: i64,
    pub last_applied_revision: i64,
    pub last_seen_at: Option<i64>,
}

/// Managed node vertex with its latest passive liveness assessment.
#[derive(Clone, Debug, Serialize)]
pub struct TopologyNode {
    pub id: String,
    pub hub_id: String,
    pub peer_id: u16,
    pub name: String,
    pub display_name: String,
    pub node_type: String,
    pub overlay_ip: String,
    pub status: String,
    pub lan_cidrs: Vec<String>,
    pub lan_cidr_count: usize,
    pub liveness_state: LivenessState,
    pub root_cause: RootCause,
    pub last_snapshot_at: Option<i64>,
}

/// Directed link between two vertices.
#[derive(Clone, Debug, Serialize)]
pub struct TopologyEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    /// `hub_node` for local Hub -> managed node links, `cluster` for local Hub -> remote Hub links.
    pub kind: &'static str,
    pub liveness_state: LivenessState,
}

/// Liveness histogram over managed nodes.
#[derive(Clone, Debug, Default, Serialize)]
pub struct TopologyCounts {
    pub online: usize,
    pub degraded: usize,
    pub offline: usize,
    pub unknown: usize,
}

/// Full structured topology graph returned by `GET /api/v1/topology`.
#[derive(Clone, Debug, Serialize)]
pub struct TopologyGraph {
    pub generated_at: i64,
    pub hub: TopologyHub,
    pub remote_hubs: Vec<TopologyRemoteHub>,
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
    pub counts: TopologyCounts,
}

fn hub_vertex_id(hub_id: &str) -> String {
    format!("hub:{hub_id}")
}

fn remote_vertex_id(id: &str) -> String {
    format!("remote:{id}")
}

fn node_vertex_id(id: &str) -> String {
    format!("node:{id}")
}

/// Map a remote Hub registry status onto a liveness colour for its cluster link.
pub fn remote_hub_liveness(status: &str) -> LivenessState {
    match status.trim().to_ascii_lowercase().as_str() {
        "online" | "active" | "synced" | "healthy" | "ok" => LivenessState::Online,
        "degraded" | "stale" | "syncing" => LivenessState::Degraded,
        "offline" | "unreachable" | "error" | "failed" => LivenessState::Offline,
        _ => LivenessState::Unknown,
    }
}

/// Load the topology graph for the local default Hub.
pub fn build_topology(state: &AppState) -> Result<TopologyGraph, StoreError> {
    let hub_id = state.cfg.default_hub.id.as_str();
    let store = state
        .store
        .lock()
        .map_err(|_| StoreError::InvalidInput("store lock poisoned".to_owned()))?;
    let hub_rec = store.get_hub(hub_id)?;
    let hub = TopologyHub {
        id: hub_rec.id.clone(),
        display_name: hub_rec.display_name.clone(),
        endpoint: hub_rec.endpoint.clone(),
        management_subnet: hub_rec.management_subnet.clone(),
        config_revision: hub_rec.config_revision,
    };
    let local_id = hub_vertex_id(&hub.id);

    let mut remote_hubs: Vec<TopologyRemoteHub> = store
        .list_remote_hubs(hub_id)?
        .into_iter()
        .map(|r| TopologyRemoteHub {
            id: r.id,
            hub_id: r.hub_id,
            name: r.name,
            cluster_role: r.cluster_role,
            ha_pattern: r.ha_pattern,
            endpoint_url: r.endpoint_url,
            status: r.status,
            current_epoch: r.current_epoch,
            last_applied_revision: r.last_applied_revision,
            last_seen_at: r.last_seen_at,
        })
        .collect();
    remote_hubs.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));

    let mut raw_nodes = store.list_nodes(Some(hub_id))?;
    raw_nodes.sort_by(|a, b| a.peer_id.cmp(&b.peer_id).then_with(|| a.id.cmp(&b.id)));

    let mut counts = TopologyCounts::default();
    let mut nodes = Vec::with_capacity(raw_nodes.len());
    for n in raw_nodes {
        let snap = store.latest_node_snapshot(&n.id)?;
        let liveness_state = snap
            .as_ref()
            .map_or(LivenessState::Unknown, |s| s.liveness_state);
        let root_cause = snap.as_ref().map_or(RootCause::Healthy, |s| s.root_cause);
        match liveness_state {
            LivenessState::Online => counts.online += 1,
            LivenessState::Degraded => counts.degraded += 1,
            LivenessState::Offline => counts.offline += 1,
            LivenessState::Unknown => counts.unknown += 1,
        }
        let lan_cidr_count = n.exports.len();
        nodes.push(TopologyNode {
            id: n.id,
            hub_id: n.hub_id,
            peer_id: n.peer_id,
            name: n.name,
            display_name: n.display_name,
            node_type: n.node_type.as_str().to_owned(),
            overlay_ip: n.overlay_ip,
            status: n.status,
            lan_cidrs: n.exports,
            lan_cidr_count,
            liveness_state,
            root_cause,
            last_snapshot_at: snap.map(|s| s.captured_at),
        });
    }

    let mut edges = Vec::with_capacity(nodes.len() + remote_hubs.len());
    for r in &remote_hubs {
        let target = remote_vertex_id(&r.id);
        edges.push(TopologyEdge {
            id: format!("{local_id}->{target}"),
            source: local_id.clone(),
            target,
            kind: "cluster",
            liveness_state: remote_hub_liveness(&r.status),
        });
    }
    for n in &nodes {
        let target = node_vertex_id(&n.id);
        edges.push(TopologyEdge {
            id: format!("{local_id}->{target}"),
            source: local_id.clone(),
            target,
            kind: "hub_node",
            liveness_state: n.liveness_state,
        });
    }

    Ok(TopologyGraph {
        generated_at: state.now(),
        hub,
        remote_hubs,
        nodes,
        edges,
        counts,
    })
}

const fn state_class(s: LivenessState) -> &'static str {
    match s {
        LivenessState::Online => "online",
        LivenessState::Degraded => "degraded",
        LivenessState::Offline => "offline",
        LivenessState::Unknown => "unknown",
    }
}

fn state_label(locale: Locale, s: LivenessState) -> &'static str {
    match (locale, s) {
        (Locale::En, LivenessState::Online) => "Online",
        (Locale::En, LivenessState::Degraded) => "Degraded",
        (Locale::En, LivenessState::Offline) => "Offline",
        (Locale::En, LivenessState::Unknown) => "Unknown",
        (Locale::ZhCn, LivenessState::Online) => "在线",
        (Locale::ZhCn, LivenessState::Degraded) => "降级",
        (Locale::ZhCn, LivenessState::Offline) => "离线",
        (Locale::ZhCn, LivenessState::Unknown) => "未知",
    }
}

/// Shorten a label to at most `max` characters (adding an ellipsis when truncated).
fn shorten(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn lan_summary(locale: Locale, cidrs: &[String]) -> String {
    let word = match locale {
        Locale::En => "LAN",
        Locale::ZhCn => "局域网",
    };
    match cidrs {
        [] => format!("0 {word}"),
        [only] => format!("1 {word}: {only}"),
        [first, rest @ ..] => format!("{} {word}: {first} +{}", cidrs.len(), rest.len()),
    }
}

fn fmt(v: f64) -> String {
    format!("{v:.1}")
}

/// Render the topology graph as an inline, CSP-safe svg element.
///
/// Layout: the local Hub is a card in the centre; up to 12 managed nodes are drawn as
/// cards in balanced left/right columns joined to the Hub by smooth curves; larger
/// fleets fall back to a card grid below the Hub joined through an orthogonal bus.
/// Remote Hubs sit in a row above the local Hub. All colours come from CSS classes.
pub fn render_topology_svg(graph: &TopologyGraph, locale: Locale) -> String {
    const WIDTH: f64 = 1000.0;
    const CX: f64 = 500.0;
    /// Node counts above this switch from side columns to a card grid.
    const COLUMN_MAX_NODES: usize = 12;
    const CARD_W: f64 = 236.0;
    const CARD_H: f64 = 84.0;
    const CARD_GAP: f64 = 18.0;
    const SIDE_X: f64 = 28.0;
    const HUB_W: f64 = 224.0;
    const HUB_H: f64 = 100.0;
    const REMOTE_W: f64 = 214.0;
    const REMOTE_H: f64 = 58.0;
    const GRID_COLS: usize = 4;
    const GRID_CELL_W: f64 = 240.0;
    const GRID_ROW_H: f64 = 104.0;

    let n = graph.nodes.len();
    let remote_count = graph.remote_hubs.len();
    let grid = n > COLUMN_MAX_NODES;

    let remote_top = 22.0;
    let content_top = if remote_count > 0 {
        remote_top + REMOTE_H + 54.0
    } else {
        26.0
    };

    // Column split: left gets the extra card when odd.
    let left_n = n.div_ceil(2);
    let right_n = n - left_n;
    let rows = left_n.max(1);
    let columns_h = rows as f64 * CARD_H + (rows.saturating_sub(1)) as f64 * CARD_GAP;

    let grid_rows = n.div_ceil(GRID_COLS);
    let (hub_cy, content_bottom) = if grid {
        let hub_cy = content_top + HUB_H / 2.0;
        let grid_top = content_top + HUB_H + 64.0;
        let bottom = if n == 0 {
            content_top + HUB_H
        } else {
            grid_top + GRID_ROW_H * grid_rows.saturating_sub(1) as f64 + CARD_H
        };
        (hub_cy, bottom)
    } else {
        let block_h = columns_h.max(HUB_H);
        let hub_cy = content_top + block_h / 2.0;
        (hub_cy, content_top + block_h)
    };
    let grid_top = content_top + HUB_H + 64.0;

    let legend_top = content_bottom + 26.0;
    let height = legend_top + 40.0 + 18.0;

    let (title, desc, hub_kind, remote_kind, empty_msg, legend_lbl, cluster_lbl) = match locale {
        Locale::En => (
            "Live network topology",
            "Local Hub with managed node cards; link colours and status bars show live liveness.",
            "LOCAL HUB",
            "REMOTE HUB",
            "No managed nodes registered yet.",
            "Legend",
            "Cluster link",
        ),
        Locale::ZhCn => (
            "实时网络拓扑",
            "本地 Hub 与受管节点卡片；连线颜色与状态条表示实时在线状态。",
            "本地 HUB",
            "远程 HUB",
            "尚未注册受管节点。",
            "图例",
            "集群链路",
        ),
    };

    let mut svg = String::with_capacity(4096 + n * 900);
    svg.push_str(&format!(
        r#"<svg class="sg-topology" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {} {}" width="100%" role="img" aria-labelledby="sg-topo-title sg-topo-desc" data-topology-nodes="{n}" data-topology-remote-hubs="{remote_count}">"#,
        fmt(WIDTH),
        fmt(height),
    ));
    svg.push_str(&format!(
        r#"<title id="sg-topo-title">{}</title><desc id="sg-topo-desc">{}</desc>"#,
        escape_html(title),
        escape_html(desc)
    ));
    svg.push_str(
        r#"<defs><pattern id="sg-topo-dots" width="18" height="18" patternUnits="userSpaceOnUse"><circle class="sg-topo-dot" cx="1.2" cy="1.2" r="1.1"/></pattern><clipPath id="sg-topo-clip"><rect x="0" y="0" width="1000" height="10000" rx="10"/></clipPath></defs>"#,
    );
    svg.push_str(&format!(
        r#"<rect class="sg-topo-bg" x="0.5" y="0.5" width="{}" height="{}" rx="10"/><rect x="0.5" y="0.5" width="{}" height="{}" rx="10" fill="url(#sg-topo-dots)" clip-path="url(#sg-topo-clip)"/>"#,
        fmt(WIDTH - 1.0),
        fmt(height - 1.0),
        fmt(WIDTH - 1.0),
        fmt(height - 1.0),
    ));

    // Node card positions: (x, y, on_left)
    let mut positions: Vec<(f64, f64, bool)> = Vec::with_capacity(n);
    if grid {
        for i in 0..n {
            let row = i / GRID_COLS;
            let col = i % GRID_COLS;
            let row_len = (n - row * GRID_COLS).min(GRID_COLS);
            let row_w = GRID_CELL_W * row_len as f64;
            let x = CX - row_w / 2.0 + GRID_CELL_W * col as f64 + (GRID_CELL_W - CARD_W) / 2.0;
            let y = grid_top + GRID_ROW_H * row as f64;
            positions.push((x, y, false));
        }
    } else {
        let left_h = left_n as f64 * CARD_H + left_n.saturating_sub(1) as f64 * CARD_GAP;
        let right_h = right_n as f64 * CARD_H + right_n.saturating_sub(1) as f64 * CARD_GAP;
        for i in 0..left_n {
            let y = hub_cy - left_h / 2.0 + i as f64 * (CARD_H + CARD_GAP);
            positions.push((SIDE_X, y, true));
        }
        for i in 0..right_n {
            let y = hub_cy - right_h / 2.0 + i as f64 * (CARD_H + CARD_GAP);
            positions.push((WIDTH - SIDE_X - CARD_W, y, false));
        }
    }

    // Remote Hub positions: horizontal row near the top.
    let remote_positions: Vec<(f64, f64)> = (0..remote_count)
        .map(|i| {
            let spacing = (WIDTH - 160.0) / remote_count.max(1) as f64;
            let x = if remote_count == 1 {
                CX
            } else {
                80.0 + spacing * (i as f64 + 0.5)
            };
            (x, remote_top + REMOTE_H / 2.0)
        })
        .collect();

    let hub_left = CX - HUB_W / 2.0;
    let hub_right = CX + HUB_W / 2.0;
    let hub_top = hub_cy - HUB_H / 2.0;
    let hub_bottom = hub_cy + HUB_H / 2.0;

    // Edges first so cards paint on top.
    for (r, (x, y)) in graph.remote_hubs.iter().zip(remote_positions.iter()) {
        let cls = state_class(remote_hub_liveness(&r.status));
        let y0 = y + REMOTE_H / 2.0;
        let mid = (y0 + hub_top) / 2.0;
        svg.push_str(&format!(
            r#"<path class="sg-topo-edge sg-topo-cluster sg-topo-{cls}" d="M{},{} C{},{} {},{} {},{}" data-edge-kind="cluster"/>"#,
            fmt(*x),
            fmt(y0),
            fmt(*x),
            fmt(mid),
            fmt(CX),
            fmt(mid),
            fmt(CX),
            fmt(hub_top),
        ));
    }
    if grid && n > 0 {
        let bus_y = grid_top - 32.0;
        svg.push_str(&format!(
            r#"<line class="sg-topo-edge sg-topo-bus" x1="{}" y1="{}" x2="{}" y2="{}" data-edge-kind="bus"/>"#,
            fmt(CX),
            fmt(hub_bottom),
            fmt(CX),
            fmt(bus_y),
        ));
        let centers: Vec<f64> = positions.iter().map(|(x, _, _)| x + CARD_W / 2.0).collect();
        let min_x = centers.iter().copied().fold(f64::INFINITY, f64::min);
        let max_x = centers.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        svg.push_str(&format!(
            r#"<line class="sg-topo-edge sg-topo-bus" x1="{}" y1="{}" x2="{}" y2="{}" data-edge-kind="bus"/>"#,
            fmt(min_x.min(CX)),
            fmt(bus_y),
            fmt(max_x.max(CX)),
            fmt(bus_y),
        ));
    }
    for (i, (node, (x, y, on_left))) in graph.nodes.iter().zip(positions.iter()).enumerate() {
        let cls = if node.status == "suspended" {
            "suspended"
        } else {
            state_class(node.liveness_state)
        };
        if grid {
            let bus_y = grid_top - 32.0;
            let cx = x + CARD_W / 2.0;
            let row = i / GRID_COLS;
            if row == 0 {
                svg.push_str(&format!(
                    r#"<polyline class="sg-topo-edge sg-topo-{cls}" points="{},{} {},{}" data-edge-kind="hub_node" data-liveness="{cls}"/>"#,
                    fmt(cx),
                    fmt(bus_y),
                    fmt(cx),
                    fmt(*y),
                ));
            } else {
                let gutter = x + GRID_CELL_W - (GRID_CELL_W - CARD_W) / 2.0;
                svg.push_str(&format!(
                    r#"<polyline class="sg-topo-edge sg-topo-{cls}" points="{},{} {},{} {},{}" data-edge-kind="hub_node" data-liveness="{cls}"/>"#,
                    fmt(gutter),
                    fmt(bus_y),
                    fmt(gutter),
                    fmt(y + CARD_H / 2.0),
                    fmt(x + CARD_W),
                    fmt(y + CARD_H / 2.0),
                ));
            }
            svg.push_str(&format!(
                r#"<circle class="sg-topo-port sg-topo-{cls}" cx="{}" cy="{}" r="3.5"/>"#,
                fmt(cx),
                fmt(*y),
            ));
            continue;
        }
        // Spread attachment points along the hub side so curves stay distinct.
        let (col_idx, col_len) = if *on_left {
            (i, left_n)
        } else {
            (i - left_n, right_n)
        };
        let attach_y = if col_len <= 1 {
            hub_cy
        } else {
            hub_top + 18.0 + (HUB_H - 36.0) * col_idx as f64 / (col_len - 1) as f64
        };
        let (hx, nx) = if *on_left {
            (hub_left, x + CARD_W)
        } else {
            (hub_right, *x)
        };
        let ny = y + CARD_H / 2.0;
        let dx = (nx - hx).abs() * 0.5;
        let (c1, c2) = if *on_left {
            (hx - dx, nx + dx)
        } else {
            (hx + dx, nx - dx)
        };
        svg.push_str(&format!(
            r#"<path class="sg-topo-edge sg-topo-{cls}" d="M{},{} C{},{} {},{} {},{}" data-edge-kind="hub_node" data-liveness="{cls}"/>"#,
            fmt(hx),
            fmt(attach_y),
            fmt(c1),
            fmt(attach_y),
            fmt(c2),
            fmt(ny),
            fmt(nx),
            fmt(ny),
        ));
        svg.push_str(&format!(
            r#"<circle class="sg-topo-port sg-topo-{cls}" cx="{}" cy="{}" r="3.5"/>"#,
            fmt(nx),
            fmt(ny),
        ));
    }

    // Remote hubs.
    for (r, (x, y)) in graph.remote_hubs.iter().zip(remote_positions.iter()) {
        let state = remote_hub_liveness(&r.status);
        let cls = state_class(state);
        let rx = x - REMOTE_W / 2.0;
        let ry = y - REMOTE_H / 2.0;
        let label = state_label(locale, state);
        svg.push_str(&format!(
            r#"<g class="sg-topo-remote" data-remote-hub="{}"><title>{}: {} ({})</title><rect class="sg-topo-card-bg" x="{}" y="{}" width="{}" height="{}" rx="9"/><rect class="sg-topo-bar-{cls}" x="{}" y="{}" width="4" height="{}" rx="2"/><text class="sg-topo-remote-kind" x="{}" y="{}">{} · {}</text><circle class="sg-topo-fill-{cls}" cx="{}" cy="{}" r="3.5"/><text class="sg-topo-state-text sg-topo-state-{cls}" x="{}" y="{}" text-anchor="end">{}</text><text class="sg-topo-remote-label" x="{}" y="{}">{}</text></g>"#,
            escape_html(&r.id),
            escape_html(remote_kind),
            escape_html(&r.name),
            escape_html(&r.status),
            fmt(rx),
            fmt(ry),
            fmt(REMOTE_W),
            fmt(REMOTE_H),
            fmt(rx + 7.0),
            fmt(ry + 10.0),
            fmt(REMOTE_H - 20.0),
            fmt(rx + 20.0),
            fmt(ry + 22.0),
            escape_html(remote_kind),
            escape_html(&r.cluster_role),
            fmt(rx + REMOTE_W - 16.0 - text_width(label, 10.5) - 8.0),
            fmt(ry + 18.5),
            fmt(rx + REMOTE_W - 16.0),
            fmt(ry + 22.0),
            escape_html(label),
            fmt(rx + 20.0),
            fmt(ry + 43.0),
            escape_html(&shorten(&r.name, 24)),
        ));
    }

    // Central local Hub card with ocean-teal header band.
    let peers_line = match locale {
        Locale::En => format!("{} nodes · rev {}", n, graph.hub.config_revision),
        Locale::ZhCn => format!("{} 个节点 · rev {}", n, graph.hub.config_revision),
    };
    svg.push_str(&format!(
        r#"<g class="sg-topo-hub" data-hub="{}"><title>{}: {} ({})</title><rect class="sg-topo-card-bg sg-topo-hub-card" x="{}" y="{}" width="{}" height="{}" rx="11"/><path class="sg-topo-hub-head" d="M{},{} h{} a11,11 0 0 1 11,11 v15 h-{} v-15 a11,11 0 0 1 11,-11 z"/><text class="sg-topo-hub-head-text" x="{}" y="{}" text-anchor="middle">{}</text><text class="sg-topo-hub-label" x="{}" y="{}" text-anchor="middle">{}</text><text class="sg-topo-hub-sub" x="{}" y="{}" text-anchor="middle">{}</text><text class="sg-topo-hub-meta" x="{}" y="{}" text-anchor="middle">{}</text></g>"#,
        escape_html(&graph.hub.id),
        escape_html(hub_kind),
        escape_html(&graph.hub.display_name),
        escape_html(&graph.hub.management_subnet),
        fmt(hub_left),
        fmt(hub_top),
        fmt(HUB_W),
        fmt(HUB_H),
        fmt(hub_left),
        fmt(hub_top),
        fmt(HUB_W - 22.0),
        fmt(HUB_W),
        fmt(CX),
        fmt(hub_top + 17.0),
        escape_html(hub_kind),
        fmt(CX),
        fmt(hub_top + 48.0),
        escape_html(&shorten(&graph.hub.display_name, 24)),
        fmt(CX),
        fmt(hub_top + 67.0),
        escape_html(&shorten(&graph.hub.management_subnet, 22)),
        fmt(CX),
        fmt(hub_top + 86.0),
        escape_html(&peers_line),
    ));

    // Managed node cards.
    for (node, (x, y, _)) in graph.nodes.iter().zip(positions.iter()) {
        let cls = if node.status == "suspended" {
            "suspended"
        } else {
            state_class(node.liveness_state)
        };
        let state_txt = match (node.status.as_str(), locale) {
            ("suspended", Locale::En) => "Suspended",
            ("suspended", Locale::ZhCn) => "已暂停",
            _ => state_label(locale, node.liveness_state),
        };
        let lans = lan_summary(locale, &node.lan_cidrs);
        let pill_text = shorten(&lans, 30);
        let pill_w = (text_width(&pill_text, 10.5) + 16.0).min(CARD_W - 32.0);
        svg.push_str(&format!(
            r#"<g class="sg-topo-node" data-node="{}" data-liveness="{cls}"><title>{} ({}) · {} · {} · {}</title><rect class="sg-topo-card-bg" x="{}" y="{}" width="{}" height="{}" rx="9"/><rect class="sg-topo-bar-{cls}" x="{}" y="{}" width="4" height="{}" rx="2"/><text class="sg-topo-node-label" x="{}" y="{}">{}</text><text class="sg-topo-node-id" x="{}" y="{}" text-anchor="end">#{}</text><circle class="sg-topo-fill-{cls}" cx="{}" cy="{}" r="3.5"/><text class="sg-topo-state-text sg-topo-state-{cls}" x="{}" y="{}">{}</text><text class="sg-topo-ip" x="{}" y="{}">{}</text><rect class="sg-topo-pill" x="{}" y="{}" width="{}" height="17" rx="8.5"/><text class="sg-topo-pill-text" x="{}" y="{}">{}</text></g>"#,
            escape_html(&node.id),
            escape_html(&node.name),
            escape_html(&node.node_type),
            escape_html(state_txt),
            escape_html(&node.overlay_ip),
            escape_html(&lans),
            fmt(*x),
            fmt(*y),
            fmt(CARD_W),
            fmt(CARD_H),
            fmt(x + 7.0),
            fmt(y + 10.0),
            fmt(CARD_H - 20.0),
            fmt(x + 20.0),
            fmt(y + 24.0),
            escape_html(&shorten(&node.name, 22)),
            fmt(x + CARD_W - 14.0),
            fmt(y + 23.0),
            node.peer_id,
            fmt(x + 24.0),
            fmt(y + 42.5),
            fmt(x + 33.0),
            fmt(y + 46.0),
            escape_html(state_txt),
            fmt(x + 41.0 + text_width(state_txt, 10.5)),
            fmt(y + 46.0),
            escape_html(&node.overlay_ip),
            fmt(x + 20.0),
            fmt(y + 56.0),
            fmt(pill_w),
            fmt(x + 28.0),
            fmt(y + 68.0),
            escape_html(&pill_text),
        ));
    }

    if n == 0 {
        svg.push_str(&format!(
            r#"<text class="sg-topo-empty" x="{}" y="{}" text-anchor="middle" data-topology-empty="true">{}</text>"#,
            fmt(CX),
            fmt(hub_bottom + 40.0),
            escape_html(empty_msg),
        ));
    }

    // Legend bar.
    svg.push_str(&format!(
        r#"<g class="sg-topo-legend"><rect class="sg-topo-legend-bg" x="18" y="{}" width="{}" height="40" rx="8"/><text class="sg-topo-legend-title" x="34" y="{}">{}</text>"#,
        fmt(legend_top),
        fmt(WIDTH - 36.0),
        fmt(legend_top + 24.5),
        escape_html(legend_lbl),
    ));
    let ly = legend_top + 20.0;
    let mut lx = 104.0;
    for st in [
        LivenessState::Online,
        LivenessState::Degraded,
        LivenessState::Offline,
        LivenessState::Unknown,
    ] {
        let cls = state_class(st);
        let label = state_label(locale, st);
        svg.push_str(&format!(
            r#"<line class="sg-topo-edge sg-topo-{cls}" x1="{}" y1="{}" x2="{}" y2="{}"/><circle class="sg-topo-fill-{cls}" cx="{}" cy="{}" r="4.5"/><text class="sg-topo-legend-text" x="{}" y="{}">{}</text>"#,
            fmt(lx),
            fmt(ly),
            fmt(lx + 28.0),
            fmt(ly),
            fmt(lx + 14.0),
            fmt(ly),
            fmt(lx + 36.0),
            fmt(ly + 4.0),
            escape_html(label),
        ));
        lx += 36.0 + text_width(label, 11.5) + 34.0;
    }
    svg.push_str(&format!(
        r#"<line class="sg-topo-edge sg-topo-cluster sg-topo-unknown" x1="{}" y1="{}" x2="{}" y2="{}"/><text class="sg-topo-legend-text" x="{}" y="{}">{}</text></g>"#,
        fmt(lx),
        fmt(ly),
        fmt(lx + 28.0),
        fmt(ly),
        fmt(lx + 36.0),
        fmt(ly + 4.0),
        escape_html(cluster_lbl),
    ));

    svg.push_str("</svg>");
    svg
}

/// Approximate rendered text width in px for sizing pills (CJK glyphs are full-width).
fn text_width(s: &str, font_px: f64) -> f64 {
    s.chars()
        .map(|c| {
            if c.is_ascii() {
                if c.is_ascii_digit() || c == '.' || c == ':' || c == '/' {
                    0.6
                } else {
                    0.56
                }
            } else {
                1.0
            }
        })
        .sum::<f64>()
        * font_px
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(i: u16, name: &str, state: LivenessState, lans: &[&str]) -> TopologyNode {
        TopologyNode {
            id: format!("node-{i}"),
            hub_id: "hub-default".to_owned(),
            peer_id: i,
            name: name.to_owned(),
            display_name: name.to_owned(),
            node_type: "edge_node".to_owned(),
            overlay_ip: format!("10.70.0.{i}/32"),
            status: "active".to_owned(),
            lan_cidrs: lans.iter().map(|s| (*s).to_owned()).collect(),
            lan_cidr_count: lans.len(),
            liveness_state: state,
            root_cause: RootCause::Healthy,
            last_snapshot_at: None,
        }
    }

    fn graph(nodes: Vec<TopologyNode>, remotes: Vec<TopologyRemoteHub>) -> TopologyGraph {
        TopologyGraph {
            generated_at: 0,
            hub: TopologyHub {
                id: "hub-default".to_owned(),
                display_name: "Default Hub #1".to_owned(),
                endpoint: "127.0.0.1:18020".to_owned(),
                management_subnet: "10.70.0.0/24".to_owned(),
                config_revision: 1,
            },
            remote_hubs: remotes,
            nodes,
            edges: vec![],
            counts: TopologyCounts::default(),
        }
    }

    #[test]
    fn empty_state_renders_hub_legend_and_message() {
        let svg = render_topology_svg(&graph(vec![], vec![]), Locale::En);
        assert!(svg.starts_with("<svg"));
        assert!(svg.contains(r#"data-topology-empty="true""#));
        assert!(svg.contains("No managed nodes registered yet."));
        assert!(svg.contains("Default Hub #1"));
        assert!(svg.contains("Legend"));
        let zh = render_topology_svg(&graph(vec![], vec![]), Locale::ZhCn);
        assert!(zh.contains("尚未注册受管节点。"));
        assert!(zh.contains("图例"));
    }

    #[test]
    fn populated_graph_is_deterministic_csp_safe_and_escaped() {
        let nodes = vec![
            node(
                3,
                "<script>alert(1)</script>",
                LivenessState::Online,
                &["192.168.10.0/24"],
            ),
            node(4, "a\"b'c&d", LivenessState::Degraded, &[]),
            node(
                5,
                "branch-offline",
                LivenessState::Offline,
                &["192.168.20.0/24", "192.168.21.0/24"],
            ),
            node(6, "fresh", LivenessState::Unknown, &[]),
        ];
        let remotes = vec![TopologyRemoteHub {
            id: "rh-1".to_owned(),
            hub_id: "hub-default".to_owned(),
            name: "standby <hub>".to_owned(),
            cluster_role: "standby".to_owned(),
            ha_pattern: "pattern_a".to_owned(),
            endpoint_url: "https://198.51.100.2:9443".to_owned(),
            status: "offline".to_owned(),
            current_epoch: 1,
            last_applied_revision: 1,
            last_seen_at: None,
        }];
        let g = graph(nodes, remotes);
        let svg = render_topology_svg(&g, Locale::En);
        assert_eq!(svg, render_topology_svg(&g, Locale::En));
        assert!(!svg.contains("style="), "{svg}");
        assert!(!svg.to_ascii_lowercase().contains("<script"));
        assert!(!svg.contains("<script>alert"));
        assert!(svg.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(svg.contains("a&quot;b&#39;c&amp;d"));
        assert!(svg.contains("standby &lt;hub&gt;"));
        assert!(svg.contains("sg-topo-edge sg-topo-online"));
        assert!(svg.contains("sg-topo-edge sg-topo-degraded"));
        assert!(svg.contains("sg-topo-edge sg-topo-offline"));
        assert!(svg.contains("sg-topo-edge sg-topo-unknown"));
        assert!(svg.contains(r#"data-edge-kind="cluster""#));
        assert!(svg.contains("1 LAN: 192.168.10.0/24"));
        assert!(svg.contains("2 LAN: 192.168.20.0/24 +1"));
        assert!(svg.contains("10.70.0.3/32"));
        assert!(!svg.contains("data-topology-empty"));
        assert!(svg.contains(r#"data-topology-nodes="4""#));
    }

    #[test]
    fn suspended_node_is_not_rendered_as_an_outage() {
        let mut paused = node(3, "paused", LivenessState::Offline, &[]);
        paused.status = "suspended".into();
        let graph = graph(vec![paused], vec![]);
        for (locale, label) in [(Locale::En, "Suspended"), (Locale::ZhCn, "已暂停")] {
            let svg = render_topology_svg(&graph, locale);
            assert!(svg.contains(label) && svg.contains(r#"data-liveness="suspended""#));
        }
    }

    #[test]
    fn many_nodes_use_multiple_rings() {
        let nodes = (3..30)
            .map(|i| node(i, &format!("n{i}"), LivenessState::Online, &[]))
            .collect();
        let svg = render_topology_svg(&graph(nodes, vec![]), Locale::En);
        assert_eq!(svg.matches(r#"class="sg-topo-node""#).count(), 27);
        assert!(!svg.contains("NaN"));
    }
}
