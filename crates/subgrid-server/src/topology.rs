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
use std::f64::consts::PI;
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

/// Render the topology graph as an inline, CSP-safe `<svg>` element.
pub fn render_topology_svg(graph: &TopologyGraph, locale: Locale) -> String {
    const WIDTH: f64 = 960.0;
    const CX: f64 = 480.0;
    const HUB_R: f64 = 44.0;
    const NODE_R: f64 = 20.0;
    const TOP: f64 = 96.0;
    /// Node counts above this switch from a radial layout to a balanced grid.
    const RADIAL_MAX_NODES: usize = 12;
    const GRID_COLS: usize = 6;
    const GRID_CELL_W: f64 = 150.0;
    const GRID_ROW_H: f64 = 118.0;

    let n = graph.nodes.len();
    let remote_count = graph.remote_hubs.len();
    let grid = n > RADIAL_MAX_NODES;
    let outer_r = 180.0;
    // Vertical room above the hub for remote hubs plus the labels of the topmost node.
    let hub_top_room = if remote_count > 0 { TOP + 120.0 } else { TOP };
    let cy = if grid {
        hub_top_room - TOP + 70.0
    } else {
        hub_top_room + outer_r
    };
    let grid_rows = n.div_ceil(GRID_COLS);
    let grid_top = cy + HUB_R + 70.0;
    let content_bottom = if grid {
        grid_top + GRID_ROW_H * grid_rows.saturating_sub(1) as f64 + NODE_R + 50.0
    } else {
        cy + outer_r + NODE_R + 50.0
    };
    let legend_y = content_bottom + 30.0;
    let height = legend_y + 26.0;
    let (title, desc, hub_kind, remote_kind, empty_msg, legend_lbl, cluster_lbl) = match locale {
        Locale::En => (
            "Live network topology",
            "Local Hub with managed nodes arranged radially; link colours show live liveness.",
            "Local Hub",
            "Remote Hub",
            "No managed nodes registered yet.",
            "Legend",
            "Cluster link",
        ),
        Locale::ZhCn => (
            "实时网络拓扑",
            "本地 Hub 与环绕分布的受管节点；连线颜色表示实时在线状态。",
            "本地 Hub",
            "远程 Hub",
            "尚未注册受管节点。",
            "图例",
            "集群链路",
        ),
    };

    let mut svg = String::with_capacity(4096 + n * 600);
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
    svg.push_str(&format!(
        r#"<rect class="sg-topo-bg" x="0" y="0" width="{}" height="{}" rx="10"/>"#,
        fmt(WIDTH),
        fmt(height)
    ));

    // Node positions: radial ring for up to 12 nodes, balanced grid below the hub otherwise.
    let mut positions: Vec<(f64, f64)> = Vec::with_capacity(n);
    if grid {
        for i in 0..n {
            let row = i / GRID_COLS;
            let col = i % GRID_COLS;
            let row_len = (n - row * GRID_COLS).min(GRID_COLS);
            let row_w = GRID_CELL_W * row_len as f64;
            let x = CX - row_w / 2.0 + GRID_CELL_W * (col as f64 + 0.5);
            let y = grid_top + GRID_ROW_H * row as f64;
            positions.push((x, y));
        }
    } else {
        for i in 0..n {
            let angle = -PI / 2.0 + 2.0 * PI * i as f64 / n.max(1) as f64;
            positions.push((CX + outer_r * angle.cos(), cy + outer_r * angle.sin()));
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
            (x, 46.0)
        })
        .collect();

    // Edges first so vertices paint on top.
    for (r, (x, y)) in graph.remote_hubs.iter().zip(remote_positions.iter()) {
        let cls = state_class(remote_hub_liveness(&r.status));
        svg.push_str(&format!(
            r#"<line class="sg-topo-edge sg-topo-cluster sg-topo-{cls}" x1="{}" y1="{}" x2="{}" y2="{}" data-edge-kind="cluster"/>"#,
            fmt(CX),
            fmt(cy - HUB_R),
            fmt(*x),
            fmt(*y + 16.0),
        ));
    }
    if grid && n > 0 {
        // Shared neutral bus under the hub; coloured drops leave the bus for each node.
        let bus_y = grid_top - 40.0;
        svg.push_str(&format!(
            r#"<line class="sg-topo-edge sg-topo-unknown" x1="{}" y1="{}" x2="{}" y2="{}" data-edge-kind="bus"/>"#,
            fmt(CX),
            fmt(cy + HUB_R),
            fmt(CX),
            fmt(bus_y),
        ));
        let xs: Vec<f64> = positions.iter().map(|(x, _)| *x).collect();
        let min_x = xs.iter().copied().fold(f64::INFINITY, f64::min);
        let max_x = xs.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        svg.push_str(&format!(
            r#"<line class="sg-topo-edge sg-topo-unknown" x1="{}" y1="{}" x2="{}" y2="{}" data-edge-kind="bus"/>"#,
            fmt(min_x.min(CX)),
            fmt(bus_y),
            fmt(max_x.max(CX)),
            fmt(bus_y),
        ));
    }
    for (i, (node, (x, y))) in graph.nodes.iter().zip(positions.iter()).enumerate() {
        let cls = state_class(node.liveness_state);
        if grid {
            let bus_y = grid_top - 40.0;
            let row = i / GRID_COLS;
            if row == 0 {
                svg.push_str(&format!(
                    r#"<polyline class="sg-topo-edge sg-topo-{cls}" fill="none" points="{},{} {},{}" data-edge-kind="hub_node" data-liveness="{cls}"/>"#,
                    fmt(*x),
                    fmt(bus_y),
                    fmt(*x),
                    fmt(y - NODE_R),
                ));
            } else {
                // Route through the gutter to the right of the column so the drop never
                // crosses nodes or labels in earlier rows.
                let gutter = x + GRID_CELL_W / 2.0;
                svg.push_str(&format!(
                    r#"<polyline class="sg-topo-edge sg-topo-{cls}" fill="none" points="{},{} {},{} {},{} {},{}" data-edge-kind="hub_node" data-liveness="{cls}"/>"#,
                    fmt(gutter),
                    fmt(bus_y),
                    fmt(gutter),
                    fmt(*y),
                    fmt(gutter),
                    fmt(*y),
                    fmt(x + NODE_R),
                    fmt(*y),
                ));
            }
            continue;
        }
        let dx = x - CX;
        let dy = y - cy;
        let dist = (dx * dx + dy * dy).sqrt().max(1.0);
        let (ux, uy) = (dx / dist, dy / dist);
        svg.push_str(&format!(
            r#"<line class="sg-topo-edge sg-topo-{cls}" x1="{}" y1="{}" x2="{}" y2="{}" data-edge-kind="hub_node" data-liveness="{cls}"/>"#,
            fmt(CX + ux * HUB_R),
            fmt(cy + uy * HUB_R),
            fmt(x - ux * NODE_R),
            fmt(y - uy * NODE_R),
        ));
    }

    // Remote hubs.
    for (r, (x, y)) in graph.remote_hubs.iter().zip(remote_positions.iter()) {
        let cls = state_class(remote_hub_liveness(&r.status));
        svg.push_str(&format!(
            r#"<g class="sg-topo-remote" data-remote-hub="{}"><title>{}: {} ({})</title><rect class="sg-topo-remote-box sg-topo-fill-{cls}" x="{}" y="{}" width="150" height="32" rx="6"/><text class="sg-topo-remote-label" x="{}" y="{}" text-anchor="middle">{}</text><text class="sg-topo-sub" x="{}" y="{}" text-anchor="middle">{} · {}</text></g>"#,
            escape_html(&r.id),
            escape_html(remote_kind),
            escape_html(&r.name),
            escape_html(&r.status),
            fmt(x - 75.0),
            fmt(y - 16.0),
            fmt(*x),
            fmt(y + 4.0),
            escape_html(&shorten(&r.name, 20)),
            fmt(*x),
            fmt(y + 30.0),
            escape_html(remote_kind),
            escape_html(&r.cluster_role),
        ));
    }

    // Central local Hub.
    svg.push_str(&format!(
        r#"<g class="sg-topo-hub" data-hub="{}"><title>{}: {} ({})</title><circle class="sg-topo-hub-ring" cx="{}" cy="{}" r="{}"/><circle class="sg-topo-hub-core" cx="{}" cy="{}" r="{}"/><text class="sg-topo-hub-label" x="{}" y="{}" text-anchor="middle">{}</text><text class="sg-topo-hub-sub" x="{}" y="{}" text-anchor="middle">{}</text></g>"#,
        escape_html(&graph.hub.id),
        escape_html(hub_kind),
        escape_html(&graph.hub.display_name),
        escape_html(&graph.hub.management_subnet),
        fmt(CX),
        fmt(cy),
        fmt(HUB_R),
        fmt(CX),
        fmt(cy),
        fmt(HUB_R - 6.0),
        fmt(CX),
        fmt(cy - 2.0),
        escape_html(&shorten(&graph.hub.display_name, 14)),
        fmt(CX),
        fmt(cy + 14.0),
        escape_html(&shorten(&graph.hub.management_subnet, 18)),
    ));

    // Managed nodes.
    for (node, (x, y)) in graph.nodes.iter().zip(positions.iter()) {
        let cls = state_class(node.liveness_state);
        let below = grid || *y >= cy - 0.5;
        let (name_y, ip_y, lan_y) = if below {
            (y + NODE_R + 15.0, y + NODE_R + 29.0, y + NODE_R + 42.0)
        } else {
            (y - NODE_R - 31.0, y - NODE_R - 17.0, y - NODE_R - 4.0)
        };
        let lans = lan_summary(locale, &node.lan_cidrs);
        svg.push_str(&format!(
            r#"<g class="sg-topo-node" data-node="{}" data-liveness="{cls}"><title>{} ({}) · {} · {} · {}</title><circle class="sg-topo-node-dot sg-topo-fill-{cls}" cx="{}" cy="{}" r="{}"/><text class="sg-topo-node-type" x="{}" y="{}" text-anchor="middle">{}</text><text class="sg-topo-label" x="{}" y="{}" text-anchor="middle">{}</text><text class="sg-topo-sub" x="{}" y="{}" text-anchor="middle">{}</text><text class="sg-topo-sub" x="{}" y="{}" text-anchor="middle">{}</text></g>"#,
            escape_html(&node.id),
            escape_html(&node.name),
            escape_html(&node.node_type),
            escape_html(state_label(locale, node.liveness_state)),
            escape_html(&node.overlay_ip),
            escape_html(&lans),
            fmt(*x),
            fmt(*y),
            fmt(NODE_R),
            fmt(*x),
            fmt(y + 4.0),
            node.peer_id,
            fmt(*x),
            fmt(name_y),
            escape_html(&shorten(&node.name, 20)),
            fmt(*x),
            fmt(ip_y),
            escape_html(&node.overlay_ip),
            fmt(*x),
            fmt(lan_y),
            escape_html(&shorten(&lans, 28)),
        ));
    }

    if n == 0 {
        svg.push_str(&format!(
            r#"<text class="sg-topo-empty" x="{}" y="{}" text-anchor="middle" data-topology-empty="true">{}</text>"#,
            fmt(CX),
            fmt(cy + outer_r + 40.0),
            escape_html(empty_msg),
        ));
    }

    // Legend.
    svg.push_str(&format!(
        r#"<g class="sg-topo-legend"><text class="sg-topo-legend-title" x="24" y="{}">{}</text>"#,
        fmt(legend_y),
        escape_html(legend_lbl),
    ));
    let mut lx = 90.0;
    for s in [
        LivenessState::Online,
        LivenessState::Degraded,
        LivenessState::Offline,
        LivenessState::Unknown,
    ] {
        let cls = state_class(s);
        svg.push_str(&format!(
            r#"<line class="sg-topo-edge sg-topo-{cls}" x1="{}" y1="{}" x2="{}" y2="{}"/><circle class="sg-topo-node-dot sg-topo-fill-{cls}" cx="{}" cy="{}" r="6"/><text class="sg-topo-legend-text" x="{}" y="{}">{}</text>"#,
            fmt(lx),
            fmt(legend_y - 4.0),
            fmt(lx + 26.0),
            fmt(legend_y - 4.0),
            fmt(lx + 13.0),
            fmt(legend_y - 4.0),
            fmt(lx + 34.0),
            fmt(legend_y),
            escape_html(state_label(locale, s)),
        ));
        lx += 120.0;
    }
    svg.push_str(&format!(
        r#"<line class="sg-topo-edge sg-topo-cluster sg-topo-unknown" x1="{}" y1="{}" x2="{}" y2="{}"/><text class="sg-topo-legend-text" x="{}" y="{}">{}</text></g>"#,
        fmt(lx),
        fmt(legend_y - 4.0),
        fmt(lx + 26.0),
        fmt(legend_y - 4.0),
        fmt(lx + 34.0),
        fmt(legend_y),
        escape_html(cluster_lbl),
    ));

    svg.push_str("</svg>");
    svg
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
    fn many_nodes_use_multiple_rings() {
        let nodes = (3..30)
            .map(|i| node(i, &format!("n{i}"), LivenessState::Online, &[]))
            .collect();
        let svg = render_topology_svg(&graph(nodes, vec![]), Locale::En);
        assert_eq!(svg.matches(r#"class="sg-topo-node""#).count(), 27);
        assert!(!svg.contains("NaN"));
    }
}
