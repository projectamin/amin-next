//! `Amin::Filter::Map::Topology` and the SVG/DOT map render targets.

use std::collections::{BTreeMap, BTreeSet};

use amin_sax::{Attributes, SaxError};

use crate::util::{attr_list, fwd_chars, fwd_end, fwd_start, ClarkAttrs};
use crate::ui::{MapEdge, MapGraph, MapNode, MapRegion, MapRender, UiRender};
use crate::{filter_handler, Filter, FilterArgs, Log, Node, AMIN_NS};
use std::rc::Rc;

/// The map namespace.
pub const MAP_NS: &str = "http://projectamin.org/ns/map/1";
const SVG_NS: &str = "http://www.w3.org/2000/svg";
const FONT_SANS: &str = "ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif";
const FONT_MONO: &str = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";

const NODE_W: f64 = 196.0;
const NODE_H: f64 = 74.0;
const GAP_X: f64 = 26.0;
const GAP_Y: f64 = 24.0;
const COLS: usize = 3;
const MARGIN: f64 = 36.0;
const REGION_PAD: f64 = 22.0;
const HEADER: f64 = 36.0;
const REGION_GAP: f64 = 30.0;

fn clark(e: &ClarkAttrs, name: &str) -> String {
    e.get(name).to_string()
}

fn status_color(s: &str) -> &'static str {
    match s {
        "success" => "#22c55e",
        "failed" | "error" => "#ef4444",
        "pending" => "#f59e0b",
        "unknown" => "#64748b",
        _ => "#f59e0b",
    }
}

struct Topo {
    handler: Option<Node>,
    log: Option<Rc<dyn Log>>,
    render: Option<Rc<dyn std::any::Any>>,
    nodes: BTreeMap<String, MapNode>,
    edges: Vec<MapEdge>,
    regions: Vec<MapRegion>,
    active_server_id: Option<String>,
    depth: usize,
    link_depth: usize,
    emitted: bool,
}

impl Topo {
    fn reset(&mut self) {
        self.nodes.clear();
        self.edges.clear();
        self.regions.clear();
        self.active_server_id = None;
        self.depth = 0;
        self.link_depth = 0;
        self.emitted = false;
    }

    fn emit_node(&self, node: &MapNode, phase: &str) -> Result<(), SaxError> {
        let mut pairs: Vec<(&str, &str)> = vec![
            ("id", node.id.as_str()),
            ("status", node.status.as_str()),
            ("phase", phase),
        ];
        if !node.flavor.is_empty() {
            pairs.push(("flavor", node.flavor.as_str()));
        }
        let list = attr_list(MAP_NS, "map", &pairs);
        fwd_start(&self.handler, MAP_NS, "node", "map:node", &list)?;
        fwd_end(&self.handler, MAP_NS, "node", "map:node")
    }

    fn emit_link(&self, link: &MapEdge) -> Result<(), SaxError> {
        let mut pairs: Vec<(&str, &str)> = vec![
            ("a", link.a.as_str()),
            ("b", link.b.as_str()),
            ("cost", link.cost.as_str()),
        ];
        if !link.color.is_empty() {
            pairs.push(("color", link.color.as_str()));
        }
        let list = attr_list(MAP_NS, "map", &pairs);
        fwd_start(&self.handler, MAP_NS, "link", "map:link", &list)?;
        fwd_end(&self.handler, MAP_NS, "link", "map:link")
    }

    fn emit_graph(&mut self) -> Result<(), SaxError> {
        if self.emitted {
            return Ok(());
        }
        self.emitted = true;
        let Some(render) = &self.render else {
            return Ok(());
        };
        if self.regions.is_empty() && self.nodes.is_empty() && self.edges.is_empty() {
            return Ok(());
        }
        if self.handler.is_none() {
            return Ok(());
        }
        let graph = MapGraph {
            regions: self.regions.clone(),
            nodes: self.nodes.values().cloned().collect(),
            edges: self.edges.clone(),
        };
        if let Some(shared) = render.downcast_ref::<crate::ui::SharedRender>() {
            if let Some(map) = shared.borrow_mut().as_map() {
                map.emit_graph(&graph, &self.handler);
            }
        }
        Ok(())
    }
}

impl Filter for Topo {
    filter_handler!();

    fn start_document(&mut self) -> Result<(), SaxError> {
        self.reset();
        if let Some(h) = &self.handler {
            return h.borrow_mut().start_document();
        }
        Ok(())
    }

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        self.depth += 1;
        let a = ClarkAttrs::from(atts);
        if uri == MAP_NS {
            if local_name == "region" {
                let id = clark(&a, "id");
                self.regions.push(MapRegion {
                    id: id.clone(),
                    accent: clark(&a, "accent"),
                    bg: clark(&a, "bg"),
                    nodes: Vec::new(),
                });
            } else if local_name == "server" {
                let id = clark(&a, "id");
                let region = self.regions.last().map(|r| r.id.clone());
                let node = MapNode {
                    id: id.clone(),
                    status: "pending".to_string(),
                    flavor: clark(&a, "flavor"),
                    location: clark(&a, "location"),
                    region: region.unwrap_or_default(),
                };
                self.nodes.insert(id.clone(), node.clone());
                if let Some(last) = self.regions.last_mut() {
                    last.nodes.push(id);
                }
                fwd_start(&self.handler, uri, local_name, q_name, atts)?;
                self.emit_node(&node, "decl")?;
                return Ok(());
            } else if local_name == "link" {
                let nested = self.link_depth;
                self.link_depth += 1;
                if nested == 0 {
                    let cost_raw = clark(&a, "cost");
                    let link = MapEdge {
                        a: clark(&a, "a"),
                        b: clark(&a, "b"),
                        cost: if cost_raw.is_empty() {
                            "1".to_string()
                        } else {
                            cost_raw
                        },
                        color: clark(&a, "color"),
                    };
                    self.edges.push(link.clone());
                    fwd_start(&self.handler, uri, local_name, q_name, atts)?;
                    self.emit_link(&link)?;
                    return Ok(());
                }
            }
        }
        if local_name == "status" && uri.contains("projectamin") {
            let kind = clark(&a, "kind");
            if let Some(id) = self.active_server_id.clone() {
                if let Some(node) = self.nodes.get_mut(&id) {
                    if !kind.is_empty() {
                        node.status = kind;
                    }
                    let node = node.clone();
                    self.emit_node(&node, "result")?;
                }
            }
        }
        if local_name == "command" && uri.contains("projectamin") && clark(&a, "name") == "connect" {
            let target = clark(&a, "target");
            self.active_server_id = if target.is_empty() { None } else { Some(target) };
        }
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        if uri == MAP_NS && local_name == "link" && self.link_depth > 0 {
            self.link_depth -= 1;
        }
        let root = self.depth == 1;
        if root {
            self.emit_graph()?;
        }
        if self.depth > 0 {
            self.depth -= 1;
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        fwd_chars(&self.handler, ch)
    }

    fn end_document(&mut self) -> Result<(), SaxError> {
        self.emit_graph()?;
        if let Some(h) = &self.handler {
            return h.borrow_mut().end_document();
        }
        Ok(())
    }
}

// ── layout ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct LRegion {
    id: String,
    accent: String,
    bg: String,
    ids: Vec<String>,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
}

#[derive(Debug, Clone)]
struct Pos {
    x: f64,
    y: f64,
    w: f64,
    h: f64,
    cx: f64,
    cy: f64,
}

fn regions_of(g: &MapGraph) -> Vec<LRegion> {
    let by_id: BTreeMap<&str, &MapNode> = g.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut out = Vec::new();
    let mut claimed: BTreeSet<String> = BTreeSet::new();
    for r in &g.regions {
        let ids: Vec<String> = r
            .nodes
            .iter()
            .filter(|id| by_id.contains_key(id.as_str()))
            .cloned()
            .collect();
        for id in &ids {
            claimed.insert(id.clone());
        }
        out.push(LRegion {
            id: r.id.clone(),
            accent: if r.accent.is_empty() {
                "#00b4d8".to_string()
            } else {
                r.accent.clone()
            },
            bg: if r.bg.is_empty() {
                "#0a0f1c".to_string()
            } else {
                r.bg.clone()
            },
            ids,
            x: 0.0,
            y: 0.0,
            w: 0.0,
            h: 0.0,
        });
    }
    let orphan: Vec<String> = by_id
        .keys()
        .filter(|id| !claimed.contains(**id))
        .map(|id| (*id).to_string())
        .collect();
    if !orphan.is_empty() {
        out.push(LRegion {
            id: "unassigned".to_string(),
            accent: "#64748b".to_string(),
            bg: "#0a0f1c".to_string(),
            ids: orphan,
            x: 0.0,
            y: 0.0,
            w: 0.0,
            h: 0.0,
        });
    }
    out
}

fn layout(g: &MapGraph) -> (Vec<LRegion>, BTreeMap<String, Pos>, f64, f64) {
    let mut regions = regions_of(g);
    let mut pos: BTreeMap<String, Pos> = BTreeMap::new();
    let mut y = MARGIN;
    let mut max_w = 0.0;
    for r in &mut regions {
        let n = r.ids.len();
        let cols = if n == 0 {
            1
        } else if n < COLS {
            n
        } else {
            COLS
        };
        let rows = if n == 0 { 0 } else { n.div_ceil(COLS) };
        let w = 2.0 * REGION_PAD + (cols as f64) * NODE_W + ((cols - 1) as f64) * GAP_X;
        let h = HEADER
            + 2.0 * REGION_PAD
            + (rows as f64) * NODE_H
            + if rows > 1 {
                ((rows - 1) as f64) * GAP_Y
            } else {
                0.0
            };
        r.x = MARGIN;
        r.y = y;
        r.w = w;
        r.h = h;
        for i in 0..n {
            let row = i / COLS;
            let col = i % COLS;
            let x = r.x + REGION_PAD + (col as f64) * (NODE_W + GAP_X);
            let ny = r.y + HEADER + REGION_PAD + (row as f64) * (NODE_H + GAP_Y);
            pos.insert(
                r.ids[i].clone(),
                Pos {
                    x,
                    y: ny,
                    w: NODE_W,
                    h: NODE_H,
                    cx: x + NODE_W / 2.0,
                    cy: ny + NODE_H / 2.0,
                },
            );
        }
        if w > max_w {
            max_w = w;
        }
        y += h + REGION_GAP;
    }
    let width = max_w + 2.0 * MARGIN;
    let height = (if y > MARGIN { y - REGION_GAP } else { MARGIN }) + MARGIN;
    (regions, pos, width, height)
}

fn axis_span(p0: f64, d: f64, lo: f64, hi: f64) -> Option<(f64, f64)> {
    if d == 0.0 {
        return if p0 >= lo && p0 <= hi {
            Some((0.0, 1.0))
        } else {
            None
        };
    }
    let (mut t1, mut t2) = ((lo - p0) / d, (hi - p0) / d);
    if t1 > t2 {
        std::mem::swap(&mut t1, &mut t2);
    }
    if t1 < 0.0 {
        t1 = 0.0;
    }
    if t2 > 1.0 {
        t2 = 1.0;
    }
    if t2 <= t1 {
        None
    } else {
        Some((t1, t2))
    }
}

fn edge_label_point(pos: &BTreeMap<String, Pos>, a: &str, b: &str) -> (f64, f64) {
    let (Some(pa), Some(pb)) = (pos.get(a), pos.get(b)) else {
        return (0.0, 0.0);
    };
    let (x0, y0) = (pa.cx, pa.cy);
    let (dx, dy) = (pb.cx - x0, pb.cy - y0);
    let mut blocked: Vec<(f64, f64)> = Vec::new();
    for p in pos.values() {
        let (Some((xl, xh)), Some((yl, yh))) = (
            axis_span(x0, dx, p.x, p.x + p.w),
            axis_span(y0, dy, p.y, p.y + p.h),
        ) else {
            continue;
        };
        let lo = xl.max(yl);
        let hi = xh.min(yh);
        if hi > lo {
            blocked.push((lo, hi));
        }
    }
    blocked.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    let (mut blo, mut bhi, mut blen) = (0.0, 0.0, 0.0);
    let mut cursor = 0.0;
    for (lo, hi) in blocked {
        if lo > cursor && lo - cursor > blen + 1e-9 {
            blo = cursor;
            bhi = lo;
            blen = lo - cursor;
        }
        if hi > cursor {
            cursor = hi;
        }
    }
    if cursor < 1.0 && 1.0 - cursor > blen {
        blo = cursor;
        bhi = 1.0;
    }
    let t = if blen != 0.0 {
        (blo + bhi) / 2.0
    } else {
        0.5
    };
    (x0 + dx * t, y0 + dy * t)
}

// ── targets ───────────────────────────────────────────────────────────────

enum MapKind {
    Dot,
    Svg,
}

struct MapTarget {
    kind: MapKind,
}

impl MapTarget {
    fn stream(handler: &Option<Node>, channel: &str, text: &str) -> Result<(), SaxError> {
        let list = attr_list(AMIN_NS, "amin", &[("channel", channel)]);
        fwd_start(handler, AMIN_NS, "stream", "amin:stream", &list)?;
        fwd_chars(handler, text)?;
        fwd_end(handler, AMIN_NS, "stream", "amin:stream")
    }

    fn dot_esc(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for c in s.chars() {
            if c == '\\' || c == '"' {
                out.push('\\');
            }
            out.push(c);
        }
        out
    }

    fn num(v: f64) -> String {
        if v.fract() == 0.0 {
            format!("{}", v as i64)
        } else {
            let s = format!("{v}");
            s
        }
    }

    fn svg_open(
        handler: &Option<Node>,
        name: &str,
        attrs: &[(&str, String)],
    ) -> Result<(), SaxError> {
        let pairs: Vec<(&str, &str)> = attrs.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let list = attr_list("", "", &pairs);
        fwd_start(handler, SVG_NS, name, name, &list)
    }

    fn svg_close(handler: &Option<Node>, name: &str) -> Result<(), SaxError> {
        fwd_end(handler, SVG_NS, name, name)
    }

    fn svg_leaf(
        handler: &Option<Node>,
        name: &str,
        attrs: &[(&str, String)],
    ) -> Result<(), SaxError> {
        Self::svg_open(handler, name, attrs)?;
        Self::svg_close(handler, name)
    }

    fn svg_text_el(
        handler: &Option<Node>,
        name: &str,
        attrs: &[(&str, String)],
        text: &str,
    ) -> Result<(), SaxError> {
        Self::svg_open(handler, name, attrs)?;
        fwd_chars(handler, text)?;
        Self::svg_close(handler, name)
    }

    fn emit_dot(&self, g: &MapGraph, handler: &Option<Node>) {
        let (regions, _, _, _) = layout(g);
        let by_id: BTreeMap<&str, &MapNode> = g.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let mut out = String::new();
        out.push_str("digraph amin_topology {\n");
        out.push_str(
            "  graph [rankdir=LR, bgcolor=\"#05080f\", fontname=\"Helvetica\"];\n",
        );
        out.push_str(
            "  node [shape=box, style=\"rounded,filled\", fontname=\"Helvetica\", fontcolor=\"#e8f0ff\", fillcolor=\"#111a2e\"];\n",
        );
        for r in &regions {
            let mut cid = format!("cluster_{}", r.id);
            cid = cid
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            out.push_str(&format!("  subgraph {cid} {{\n"));
            out.push_str(&format!("    label=\"{}\";\n", Self::dot_esc(&r.id)));
            out.push_str(&format!("    color=\"{}\";\n", Self::dot_esc(&r.accent)));
            out.push_str(&format!(
                "    fontcolor=\"{}\";\n",
                Self::dot_esc(&r.accent)
            ));
            for id in &r.ids {
                let Some(n) = by_id.get(id.as_str()) else {
                    continue;
                };
                let mut label = Self::dot_esc(id);
                if !n.flavor.is_empty() {
                    label.push_str("\\n");
                    label.push_str(&Self::dot_esc(&n.flavor));
                }
                if !n.location.is_empty() {
                    label.push_str("\\n");
                    label.push_str(&Self::dot_esc(&n.location));
                }
                out.push_str(&format!(
                    "    \"{}\" [label=\"{}\", color=\"{}\"];\n",
                    Self::dot_esc(id),
                    label,
                    Self::dot_esc(status_color(&n.status))
                ));
            }
            out.push_str("  }\n");
        }
        for e in &g.edges {
            if e.a.is_empty() || e.b.is_empty() {
                continue;
            }
            let color = if e.color.is_empty() {
                "#334155"
            } else {
                &e.color
            };
            out.push_str(&format!(
                "  \"{}\" -> \"{}\" [label=\"{}\", color=\"{}\"];\n",
                Self::dot_esc(&e.a),
                Self::dot_esc(&e.b),
                Self::dot_esc(&e.cost),
                Self::dot_esc(color)
            ));
        }
        out.push_str("}\n");
        let _ = Self::stream(handler, "map-dot", &out);
    }

    fn emit_svg(&self, g: &MapGraph, handler: &Option<Node>) -> Result<(), SaxError> {
        let (regions, pos, w, ht) = layout(g);
        let by_id: BTreeMap<&str, &MapNode> = g.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let w_s = Self::num(w);
        let ht_s = Self::num(ht);
        let root_attrs = vec![
            ("xmlns", SVG_NS.to_string()),
            ("width", w_s.clone()),
            ("height", ht_s.clone()),
            ("viewBox", format!("0 0 {w_s} {ht_s}")),
            ("role", "img".to_string()),
        ];
        Self::svg_open(handler, "svg", &root_attrs)?;
        Self::svg_text_el(handler, "title", &[], "Amin fabric topology")?;
        Self::svg_leaf(
            handler,
            "rect",
            &[
                ("x", "0".to_string()),
                ("y", "0".to_string()),
                ("width", w_s.clone()),
                ("height", ht_s.clone()),
                ("fill", "#05080f".to_string()),
            ],
        )?;

        Self::svg_open(handler, "g", &[("class", "edges".to_string())])?;
        for e in &g.edges {
            let (Some(pa), Some(pb)) = (pos.get(&e.a), pos.get(&e.b)) else {
                continue;
            };
            let stroke = if e.color.is_empty() {
                "#334155"
            } else {
                &e.color
            };
            Self::svg_leaf(
                handler,
                "line",
                &[
                    ("x1", Self::num(pa.cx)),
                    ("y1", Self::num(pa.cy)),
                    ("x2", Self::num(pb.cx)),
                    ("y2", Self::num(pb.cy)),
                    ("stroke", stroke.to_string()),
                    ("stroke-width", "2".to_string()),
                    ("stroke-opacity", "0.7".to_string()),
                ],
            )?;
        }
        Self::svg_close(handler, "g")?;

        Self::svg_open(handler, "g", &[("class", "edge-labels".to_string())])?;
        for e in &g.edges {
            if !pos.contains_key(&e.a) || !pos.contains_key(&e.b) {
                continue;
            }
            if e.cost.is_empty() {
                continue;
            }
            let (lx, ly) = edge_label_point(&pos, &e.a, &e.b);
            let fill = if e.color.is_empty() {
                "#64748b"
            } else {
                &e.color
            };
            Self::svg_text_el(
                handler,
                "text",
                &[
                    ("x", Self::num(lx)),
                    ("y", Self::num(ly + 4.0)),
                    ("text-anchor", "middle".to_string()),
                    ("fill", fill.to_string()),
                    ("stroke", "#05080f".to_string()),
                    ("stroke-width", "3".to_string()),
                    ("paint-order", "stroke".to_string()),
                    ("font-family", FONT_MONO.to_string()),
                    ("font-size", "11".to_string()),
                ],
                &e.cost,
            )?;
        }
        Self::svg_close(handler, "g")?;

        for r in &regions {
            Self::svg_open(
                handler,
                "g",
                &[
                    ("class", "region".to_string()),
                    ("data-id", r.id.clone()),
                ],
            )?;
            Self::svg_leaf(
                handler,
                "rect",
                &[
                    ("x", Self::num(r.x)),
                    ("y", Self::num(r.y)),
                    ("width", Self::num(r.w)),
                    ("height", Self::num(r.h)),
                    ("rx", "14".to_string()),
                    ("fill", r.bg.clone()),
                    ("fill-opacity", "0.85".to_string()),
                    ("stroke", r.accent.clone()),
                    ("stroke-width", "1.5".to_string()),
                ],
            )?;
            Self::svg_text_el(
                handler,
                "text",
                &[
                    ("x", Self::num(r.x + REGION_PAD)),
                    ("y", Self::num(r.y + 24.0)),
                    ("fill", r.accent.clone()),
                    ("font-family", FONT_MONO.to_string()),
                    ("font-size", "12".to_string()),
                    ("letter-spacing", "1.2".to_string()),
                ],
                &r.id.to_uppercase(),
            )?;
            for id in &r.ids {
                let (Some(pp), Some(n)) = (pos.get(id), by_id.get(id.as_str())) else {
                    continue;
                };
                let status = if n.status.is_empty() {
                    "pending"
                } else {
                    n.status.as_str()
                };
                let sc = status_color(status);
                let class = format!("node status-{status}");
                let x = pp.x;
                let py = pp.y;
                let pw = pp.w;
                let ph = pp.h;
                Self::svg_open(
                    handler,
                    "g",
                    &[("class", class), ("data-id", id.clone())],
                )?;
                Self::svg_leaf(
                    handler,
                    "rect",
                    &[
                        ("x", Self::num(x)),
                        ("y", Self::num(py)),
                        ("width", Self::num(pw)),
                        ("height", Self::num(ph)),
                        ("rx", "10".to_string()),
                        ("fill", "#111a2e".to_string()),
                        ("stroke", sc.to_string()),
                        ("stroke-width", "2".to_string()),
                    ],
                )?;
                Self::svg_leaf(
                    handler,
                    "circle",
                    &[
                        ("cx", Self::num(x + pw - 18.0)),
                        ("cy", Self::num(py + 18.0)),
                        ("r", "5".to_string()),
                        ("fill", sc.to_string()),
                    ],
                )?;
                Self::svg_text_el(
                    handler,
                    "text",
                    &[
                        ("x", Self::num(x + 14.0)),
                        ("y", Self::num(py + 28.0)),
                        ("fill", "#e8f0ff".to_string()),
                        ("font-family", FONT_MONO.to_string()),
                        ("font-size", "13".to_string()),
                        ("font-weight", "600".to_string()),
                    ],
                    id,
                )?;
                if !n.flavor.is_empty() {
                    Self::svg_text_el(
                        handler,
                        "text",
                        &[
                            ("x", Self::num(x + 14.0)),
                            ("y", Self::num(py + 48.0)),
                            ("fill", "#8ba3c7".to_string()),
                            ("font-family", FONT_MONO.to_string()),
                            ("font-size", "11".to_string()),
                        ],
                        &n.flavor,
                    )?;
                }
                if !n.location.is_empty() {
                    Self::svg_text_el(
                        handler,
                        "text",
                        &[
                            ("x", Self::num(x + 14.0)),
                            ("y", Self::num(py + 64.0)),
                            ("fill", "#5f7699".to_string()),
                            ("font-family", FONT_MONO.to_string()),
                            ("font-size", "10".to_string()),
                        ],
                        &n.location,
                    )?;
                }
                Self::svg_close(handler, "g")?;
            }
            Self::svg_close(handler, "g")?;
        }
        Self::svg_close(handler, "svg")
    }
}

impl MapRender for MapTarget {
    fn emit_graph(&mut self, graph: &MapGraph, handler: &Option<Node>) {
        match self.kind {
            MapKind::Dot => self.emit_dot(graph, handler),
            MapKind::Svg => {
                let _ = self.emit_svg(graph, handler);
            }
        }
    }
}

impl UiRender for MapTarget {
    fn channel(&self) -> &str {
        ""
    }
    fn open(&mut self, _kind: &str, _attrs: &ClarkAttrs, _handler: &Option<Node>) {}
    fn text(&mut self, _text: &str) {}
    fn close(&mut self, _kind: &str, _handler: &Option<Node>) {}
    fn top_kind(&self) -> Option<String> {
        None
    }
    fn as_map(&mut self) -> Option<&mut dyn MapRender> {
        Some(self)
    }
}

/// Build a built-in map target for a map dialect.
#[must_use]
pub fn builtin_target(ui_os: &str, class: Option<&str>) -> Option<Box<dyn UiRender>> {
    match ui_os {
        "dot" => Some(Box::new(MapTarget { kind: MapKind::Dot })),
        "svg" => Some(Box::new(MapTarget { kind: MapKind::Svg })),
        _ => class.and_then(|c| {
            if c.ends_with("DOT") {
                Some(Box::new(MapTarget { kind: MapKind::Dot }) as Box<dyn UiRender>)
            } else if c.ends_with("SVG") {
                Some(Box::new(MapTarget { kind: MapKind::Svg }))
            } else {
                None
            }
        }),
    }
}

/// The map topology filter.
pub struct TopologyFilter {
    inner: Topo,
}

impl TopologyFilter {
    /// Construct from chain args.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            inner: Topo {
                handler: args.handler.clone(),
                log: args.log.clone(),
                render: args.render.clone(),
                nodes: BTreeMap::new(),
                edges: Vec::new(),
                regions: Vec::new(),
                active_server_id: None,
                depth: 0,
                link_depth: 0,
                emitted: false,
            },
        }
    }
}

impl Filter for TopologyFilter {
    fn handler(&self) -> Option<Node> {
        self.inner.handler.clone()
    }

    fn start_document(&mut self) -> Result<(), SaxError> {
        self.inner.start_document()
    }
    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        self.inner.start_element(uri, local_name, q_name, atts)
    }
    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        self.inner.end_element(uri, local_name, q_name)
    }
    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        self.inner.characters(ch)
    }
    fn end_document(&mut self) -> Result<(), SaxError> {
        self.inner.end_document()
    }
}

/// Register the map topology filter.
pub fn register(reg: &mut crate::Registry) {
    reg.register(
        "Amin::Filter::Map::Topology",
        None,
        Box::new(|a| Box::new(TopologyFilter::new(&a))),
    );
}
