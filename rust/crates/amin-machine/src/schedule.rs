//! `Amin::Schedule::Placement` — placement scoring, redundancy clamping,
//! remote spawn capture/dispatch/reinject and the fail-closed no-peer path.
//!
//! This is the Rust peer of the Perl `Amin::Schedule::Placement` filter. The
//! Perl filter discovers peers through `Amin::Discovery::Mesh` (a shared-memory
//! snapshot or test mock) and dispatches remote spawns through
//! `Amin::Mesh::Transport`. The Rust crate has no mesh dependency, so this
//! module exposes a clean seam for both:
//!
//! * [`MeshSnapshot`], [`Peer`] and the thread-local
//!   [`set_mesh_snapshot`] / [`set_local_peer_override`] hooks supply peers in
//!   memory (the peer of `Amin::Discovery::Mesh->mock_peer_state`); without a
//!   hook the default shm snapshot (`$AMIN_MESH_STATE` or
//!   `/dev/shm/amin/mesh_state_v1`) is read using the exact Perl wire layout.
//!   An absent/empty snapshot means "no remote peers": the local host is the
//!   only candidate, matching the Perl default.
//! * [`Transport`] + [`SpawnHandle`] are the peer of
//!   `Amin::Mesh::Transport::InProcess`; [`set_transport`] installs a shared
//!   transport for observable dispatch/cancel counts, and
//!   [`InProcessTransport`] is the built-in deterministic in-process transport.
//!
//! Placement is additive: the source `<amin:spawn>` / `<amin:exec>` /
//! `<ai:request>` attributes pass through untouched, a synthetic
//! `<amin:placement ...>` sibling is emitted before the element, and a
//! remote winner's stream is reinjected into the downstream SAX chain. A
//! placement with no eligible peer emits the synthetic placement and an
//! `<amin:result><amin:status rc="-6144" exit_kind="placement" .../>` and
//! suppresses the entire workload subtree (fail closed — never dispatched).

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use amin_sax::{Attribute, AttributeList, Attributes, ContentHandler, SaxError};

use crate::util::{attr_list, fwd_chars, fwd_end, fwd_start};
use crate::{fabric, filter_handler, sandbox, Filter, FilterArgs, Node, Registry, SharedScope, AMIN_NS};

/// AI document namespace (`ai:`).
const AI_NS: &str = "http://projectamin.org/ns/ai/1";

/// No peer is eligible for the placement request (Perl `RC_NO_ELIGIBLE_PEER`).
pub const RC_NO_ELIGIBLE_PEER: i32 = -6144;
/// Every dispatched remote peer timed out without an `exit_kind="ok"` status.
pub const RC_ALL_TIMEOUT: i32 = -6145;
/// Reserved remote-invalid status code (Perl `RC_REMOTE_INVALID`).
pub const RC_REMOTE_INVALID: i32 = -6146;
/// Score penalty for a tier mismatch — also the ineligibility threshold.
pub const TIER_MISMATCH: i64 = 100_000;
/// Score penalty for a zone mismatch.
pub const ZONE_MISMATCH: i64 = 500;
/// Score penalty for no hot-ref overlap (reserved by the base scorer).
pub const HOT_REF_NO_OVERLAP: i64 = 250;
/// Score multiplier for a peer's load percentage.
pub const LOAD_SCALE: i64 = 5;
/// Score at or above which a peer is ineligible.
pub const INELIGIBLE: i64 = 100_000;
/// Minimum free SSD working set required by a peer, in GB.
pub const WORKING_SET_SSD_GB: i64 = 1;
/// Default redundancy ceiling when no verified token scope caps it.
pub const DEFAULT_MAX_RED: i64 = 255;
/// Local-peer preference subtracted from a local peer's score.
pub const LOCAL_PREFERENCE: i64 = 1_000;
/// AI tier: no accelerator capability.
pub const AI_TIER_NONE: i64 = 0;
/// AI tier: CPU inference.
pub const AI_TIER_CPU: i64 = 1;
/// AI tier: GPU inference.
pub const AI_TIER_GPU: i64 = 2;
/// AI tier: embedding accelerator.
pub const AI_TIER_EMBED: i64 = 3;
/// Score weight per AI tier step.
pub const AI_TIER_WEIGHT: i64 = 10_000;
/// Score scale for free VRAM headroom.
pub const AI_VRAM_SCALE: i64 = 1;

/// One mesh placement candidate (the Rust peer of the Perl peer record hash).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Raw node id (32 bytes in production; hex-encoded in placement attrs).
    pub node_id: Vec<u8>,
    /// Node tier (`metal-96c`, `metal-32c`, `ai-gpu`, ...).
    pub tier: String,
    /// Placement zone (`us-east-1`, `global`, ...).
    pub zone: String,
    /// Current CPU/load percentage.
    pub load_pct: i64,
    /// Free memory in MB.
    pub free_mem_mb: i64,
    /// Free SSD capacity in GB.
    pub free_ssd_gb: i64,
    /// Hot cache/checkpoint refs advertised by the peer.
    pub hot_refs: Vec<Vec<u8>>,
    /// Free AI accelerator VRAM in MB.
    pub free_vram_mb: i64,
    /// Accelerator kind code (`0` = none, `1` = cuda, ...).
    pub accelerator: i64,
    /// AI capability tier (`0` = none, `1` = CPU, `2` = GPU, `3` = embed).
    pub ai_tier: i64,
}

impl Default for Peer {
    fn default() -> Self {
        Self {
            node_id: Vec::new(),
            tier: "shared".to_string(),
            zone: "global".to_string(),
            load_pct: 0,
            free_mem_mb: 0,
            free_ssd_gb: 0,
            hot_refs: Vec::new(),
            free_vram_mb: 0,
            accelerator: 0,
            ai_tier: 0,
        }
    }
}

/// A mesh snapshot: the local node id plus its discovered remote peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshSnapshot {
    /// Local node id (32 raw bytes; zero-filled when unknown).
    pub local_node_id: Vec<u8>,
    /// Discovered remote peers.
    pub peers: Vec<Peer>,
}

impl Default for MeshSnapshot {
    fn default() -> Self {
        Self {
            local_node_id: vec![0u8; 32],
            peers: Vec::new(),
        }
    }
}

/// Context passed to a [`Transport`] on remote dispatch (the Perl
/// `_build_context` `{ sandbox, net, zcap }` hash plus optional test knobs).
#[derive(Debug, Clone, Default)]
pub struct DispatchContext {
    /// Active sandbox scope attributes.
    pub sandbox: BTreeMap<String, String>,
    /// Active fabric/net scope attributes.
    pub net: BTreeMap<String, String>,
    /// Verified ZCap scope attributes (empty when no token was verified).
    pub zcap: BTreeMap<String, String>,
    /// Optional per-peer simulated delay in milliseconds.
    pub simulated_delay_ms: BTreeMap<Vec<u8>, u64>,
    /// Optional per-peer marker appended to the rendered `out` stream.
    pub extra_mark: BTreeMap<Vec<u8>, String>,
    /// Optional per-peer exit code (`0` = `ok`, non-zero = `nonzero`).
    pub exit_rc: BTreeMap<Vec<u8>, i32>,
}

/// One in-flight remote spawn handle (the peer of `SpawnHandle`).
pub trait SpawnHandle {
    /// Poll up to `max` bytes of the peer stream.
    ///
    /// `None` means EOF or cancelled; `Some(empty)` means no data is ready yet.
    fn poll_stream(&self, max: usize) -> Option<Vec<u8>>;
    /// Cancel the remote spawn (idempotent).
    fn cancel(&self);
}

/// Remote spawn transport (the peer of `Amin::Mesh::Transport`).
pub trait Transport {
    /// Dispatch a captured spawn stream to `peer_ids` and return one handle per
    /// peer. `bsax_bytes` is the canonical XML capture; `context` carries the
    /// active sandbox/net/zcap scope.
    fn dispatch_spawn_remote(
        &self,
        peer_ids: &[Vec<u8>],
        bsax_bytes: &[u8],
        context: &DispatchContext,
    ) -> Vec<Box<dyn SpawnHandle>>;

    /// Called once for each handle cancelled by first-winner / timeout cleanup.
    fn note_cancel(&self) {}
}

thread_local! {
    static MESH_OVERRIDE: RefCell<Option<MeshSnapshot>> = RefCell::new(None);
    static LOCAL_PEER_OVERRIDE: RefCell<Option<Peer>> = RefCell::new(None);
    static TRANSPORT_OVERRIDE: RefCell<Option<Rc<dyn Transport>>> = RefCell::new(None);
}

/// Install an explicit in-memory mesh snapshot for the current thread (the
/// peer of `Amin::Discovery::Mesh->mock_peer_state`). `None` clears the
/// override so the default shm snapshot is read again.
pub fn set_mesh_snapshot(snapshot: Option<MeshSnapshot>) {
    MESH_OVERRIDE.with(|cell| *cell.borrow_mut() = snapshot);
}

/// Clear the explicit mesh snapshot override.
pub fn clear_mesh_snapshot() {
    set_mesh_snapshot(None);
}

/// Resolve the current mesh snapshot: thread-local override, then the mesh
/// state file from the environment, then the default shm path. Absent or
/// malformed state is an empty snapshot.
#[must_use]
pub fn current_mesh_snapshot() -> MeshSnapshot {
    mesh_snapshot_for_path(None)
}

fn mesh_snapshot_for_path(path_override: Option<&str>) -> MeshSnapshot {
    let mock = MESH_OVERRIDE.with(|cell| cell.borrow().clone());
    if let Some(m) = mock {
        return normalize_snapshot(m);
    }
    let path = path_override
        .map(str::to_string)
        .or_else(|| std::env::var("AMIN_MESH_STATE").ok().filter(|v| !v.is_empty()))
        .or_else(|| std::env::var("AMIN_MESH_STATE_PATH").ok().filter(|v| !v.is_empty()))
        .or_else(|| std::env::var("AMIN_MESH_PATH").ok().filter(|v| !v.is_empty()))
        .or_else(|| std::env::var("AMIN_MESH_SHM").ok().filter(|v| !v.is_empty()))
        .unwrap_or_else(|| "/dev/shm/amin/mesh_state_v1".to_string());
    read_mesh_snapshot(&path)
        .map(normalize_snapshot)
        .unwrap_or_default()
}

/// Install an explicit mesh snapshot with `local_node_id` and `peers`.
pub fn set_mesh_peers(local_node_id: impl Into<Vec<u8>>, peers: Vec<Peer>) {
    set_mesh_snapshot(Some(MeshSnapshot {
        local_node_id: local_node_id.into(),
        peers,
    }));
}

/// Override the local peer record used by scoring (`None` restores the default
/// local peer built from the request attributes).
pub fn set_local_peer_override(peer: Option<Peer>) {
    LOCAL_PEER_OVERRIDE.with(|cell| *cell.borrow_mut() = peer);
}

/// Install a shared remote transport for the current thread (the peer of the
/// Perl test hook that replaces `_lazy_transport` with a shared
/// `InProcess` transport). `None` restores the per-filter default transport.
pub fn set_transport(transport: Option<Rc<dyn Transport>>) {
    TRANSPORT_OVERRIDE.with(|cell| *cell.borrow_mut() = transport);
}

/// Read and validate a shared-memory mesh snapshot file using the Perl
/// `Amin::Discovery::Mesh` wire layout. Returns `None` when absent, short,
/// malformed or generation-inconsistent (fail closed, never partial data).
#[must_use]
pub fn read_mesh_snapshot<P: AsRef<Path>>(path: P) -> Option<MeshSnapshot> {
    let path = path.as_ref();
    for _ in 0..3 {
        let bytes = std::fs::read(path).ok()?;
        if let Some(snap) = parse_mesh_bytes(&bytes) {
            return Some(snap);
        }
    }
    None
}

const MESH_MAGIC: u64 = u64::from_be_bytes(*b"AMIN_MSH");
const MESH_VERSION: u16 = 1;
const MESH_HEADER_LEN: usize = 64;
const MESH_STRIDE: usize = 256;
const MESH_MAX_PEERS: usize = 64;

fn parse_mesh_bytes(buf: &[u8]) -> Option<MeshSnapshot> {
    if buf.len() < MESH_HEADER_LEN {
        return None;
    }
    let magic = u64::from_be_bytes(buf[0..8].try_into().ok()?);
    if magic != MESH_MAGIC {
        return None;
    }
    let version = u16::from_le_bytes(buf[8..10].try_into().ok()?);
    if version != MESH_VERSION {
        return None;
    }
    let peer_count = u16::from_le_bytes(buf[10..12].try_into().ok()?) as usize;
    if peer_count > MESH_MAX_PEERS {
        return None;
    }
    let local_node_id = buf[12..44].to_vec();
    let header_gen = u64::from_be_bytes(buf[56..64].try_into().ok()?);
    let mut peers = Vec::with_capacity(peer_count);
    let mut off = MESH_HEADER_LEN;
    for _ in 0..peer_count {
        if buf.len() < off + MESH_STRIDE {
            return None;
        }
        let p = &buf[off..off + MESH_STRIDE];
        let node_id = p[0..32].to_vec();
        let tlen = u16::from_le_bytes(p[32..34].try_into().ok()?) as usize;
        let tier_len = tlen.min(24);
        let tier = String::from_utf8_lossy(&p[34..34 + tier_len]).into_owned();
        let zlen = u16::from_le_bytes(p[58..60].try_into().ok()?) as usize;
        let zone_len = zlen.min(24);
        let zone = String::from_utf8_lossy(&p[60..60 + zone_len]).into_owned();
        let load_pct = i64::from(p[84]);
        let free_mem_mb = i64::from(u32::from_le_bytes(p[85..89].try_into().ok()?));
        let free_ssd_gb = i64::from(u32::from_le_bytes(p[89..93].try_into().ok()?));
        let mut hot_refs = Vec::with_capacity(4);
        for i in 0..4 {
            let start = 93 + i * 32;
            hot_refs.push(p[start..start + 32].to_vec());
        }
        let free_vram_mb = i64::from(u32::from_le_bytes(p[221..225].try_into().ok()?));
        let accelerator = i64::from(p[225]);
        let ai_tier = i64::from(p[226]);
        let peer_gen = u64::from_be_bytes(p[248..256].try_into().ok()?);
        if peer_gen != header_gen {
            return None;
        }
        peers.push(Peer {
            node_id,
            tier,
            zone,
            load_pct,
            free_mem_mb,
            free_ssd_gb,
            hot_refs,
            free_vram_mb,
            accelerator,
            ai_tier,
        });
        off += MESH_STRIDE;
    }
    Some(MeshSnapshot {
        local_node_id,
        peers,
    })
}

/// The built-in in-process transport (peer of
/// `Amin::Mesh::Transport::InProcess`): dispatches each peer as a deterministic
/// synthetic remote result stream and exposes dispatch/cancel counters.
#[derive(Debug, Default)]
pub struct InProcessTransport {
    dispatch_count: Cell<usize>,
    cancel_count: Cell<usize>,
    last_dispatched: RefCell<Vec<Vec<u8>>>,
}

impl InProcessTransport {
    /// A fresh in-process transport with zeroed counters.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Total number of peer dispatches attempted.
    #[must_use]
    pub fn dispatch_count(&self) -> usize {
        self.dispatch_count.get()
    }

    /// Total number of handle cancels observed.
    #[must_use]
    pub fn cancel_count(&self) -> usize {
        self.cancel_count.get()
    }

    /// Peer ids of the most recent dispatch.
    #[must_use]
    pub fn last_dispatched(&self) -> Vec<Vec<u8>> {
        self.last_dispatched.borrow().clone()
    }

    /// Dispatch remote spawns, returning one handle per peer.
    #[must_use]
    pub fn dispatch_spawn_remote(
        &self,
        peer_ids: &[Vec<u8>],
        bsax_bytes: &[u8],
        context: &DispatchContext,
    ) -> Vec<Box<dyn SpawnHandle>> {
        self.dispatch_handles(peer_ids, bsax_bytes, context)
    }

    fn dispatch_handles(
        &self,
        peer_ids: &[Vec<u8>],
        bsax_bytes: &[u8],
        context: &DispatchContext,
    ) -> Vec<Box<dyn SpawnHandle>> {
        self.dispatch_count
            .set(self.dispatch_count.get() + peer_ids.len());
        *self.last_dispatched.borrow_mut() = peer_ids.to_vec();
        let mut handles: Vec<Box<dyn SpawnHandle>> = Vec::with_capacity(peer_ids.len());
        for peer_id in peer_ids {
            let delay = context
                .simulated_delay_ms
                .get(peer_id)
                .copied()
                .unwrap_or(0);
            let ready_at = Instant::now() + Duration::from_millis(delay);
            let output = remote_result_xml(peer_id, bsax_bytes, context);
            handles.push(Box::new(InProcessHandle {
                output: RefCell::new(Some(output)),
                cancelled: Cell::new(false),
                ready_at,
            }));
        }
        handles
    }
}

impl Transport for InProcessTransport {
    fn dispatch_spawn_remote(
        &self,
        peer_ids: &[Vec<u8>],
        bsax_bytes: &[u8],
        context: &DispatchContext,
    ) -> Vec<Box<dyn SpawnHandle>> {
        self.dispatch_handles(peer_ids, bsax_bytes, context)
    }

    fn note_cancel(&self) {
        self.cancel_count.set(self.cancel_count.get() + 1);
    }
}

struct InProcessHandle {
    output: RefCell<Option<Vec<u8>>>,
    cancelled: Cell<bool>,
    ready_at: Instant,
}

impl SpawnHandle for InProcessHandle {
    fn poll_stream(&self, _max: usize) -> Option<Vec<u8>> {
        if self.cancelled.get() {
            return None;
        }
        if Instant::now() < self.ready_at {
            return Some(Vec::new());
        }
        self.output.borrow_mut().take()
    }

    fn cancel(&self) {
        self.cancelled.set(true);
    }
}

fn remote_result_xml(
    peer_id: &[u8],
    bsax_bytes: &[u8],
    context: &DispatchContext,
) -> Vec<u8> {
    let rc = context.exit_rc.get(peer_id).copied().unwrap_or(0);
    let kind = if rc == 0 { "ok" } else { "nonzero" };
    let extra = context
        .extra_mark
        .get(peer_id)
        .cloned()
        .unwrap_or_default();
    let peer_attr = safe_peer_attr(peer_id);
    let bsax_text = String::from_utf8_lossy(bsax_bytes);

    let mut w = CanonicalWriter::new();
    w.start_document();
    w.start_element(
        "amin",
        "root",
        &[OutAttr {
            prefix: "xmlns".to_string(),
            local: "amin".to_string(),
            value: AMIN_NS.to_string(),
        }],
    );
    let result_attrs = amin_out(&[
        ("kind", "running"),
        ("id", "s"),
        ("peer", peer_attr.as_str()),
    ]);
    w.start_element("amin", "result", &result_attrs);
    w.start_element("amin", "stream", &amin_out(&[("channel", "pid")]));
    w.characters("4242");
    w.end_element();
    w.start_element("amin", "stream", &amin_out(&[("channel", "spawn")]));
    w.characters(&bsax_text);
    w.end_element();
    w.start_element("amin", "stream", &amin_out(&[("channel", "out")]));
    let out = format!("hello {extra}");
    w.characters(&out);
    w.end_element();
    let rc_s = rc.to_string();
    w.start_element(
        "amin",
        "status",
        &amin_out(&[("rc", rc_s.as_str()), ("exit_kind", kind)]),
    );
    w.end_element();
    w.end_element();
    w.end_element();
    w.buf.into_bytes()
}

fn safe_peer_attr(peer_id: &[u8]) -> String {
    if !peer_id.is_empty()
        && peer_id
            .iter()
            .any(|b| !(0x20..=0x7E).contains(b))
    {
        hex(peer_id)
    } else {
        String::from_utf8_lossy(peer_id).into_owned()
    }
}

struct OutAttr {
    prefix: String,
    local: String,
    value: String,
}

fn amin_out(pairs: &[(&str, &str)]) -> Vec<OutAttr> {
    pairs
        .iter()
        .map(|(k, v)| OutAttr {
            prefix: "amin".to_string(),
            local: (*k).to_string(),
            value: (*v).to_string(),
        })
        .collect()
}

fn attrs_out(atts: &dyn Attributes) -> Vec<OutAttr> {
    let mut out = Vec::with_capacity(atts.length());
    for i in 0..atts.length() {
        let qn = atts.q_name(i);
        let prefix = qn
            .split_once(':')
            .map_or(String::new(), |(p, _)| p.to_string());
        let local = atts.local_name(i).to_string();
        if local.is_empty() {
            continue;
        }
        out.push(OutAttr {
            prefix,
            local,
            value: atts.value(i).to_string(),
        });
    }
    out
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '&' => out.push_str("&amp;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// Canonical XML writer matching `Amin::Handler::Writer` with `indent => 0`
/// (sorted qualified attributes, depth-less layout, stream text raw-escaped).
struct CanonicalWriter {
    buf: String,
    depth: usize,
    stack: Vec<String>,
}

impl CanonicalWriter {
    fn new() -> Self {
        Self {
            buf: String::new(),
            depth: 0,
            stack: Vec::new(),
        }
    }

    fn start_document(&mut self) {
        self.buf.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    }

    fn start_element(&mut self, prefix: &str, local: &str, attrs: &[OutAttr]) {
        let name = if prefix.is_empty() {
            local.to_string()
        } else {
            format!("{prefix}:{local}")
        };
        self.buf.push('<');
        self.buf.push_str(&name);
        let mut rendered: Vec<(String, String)> = attrs
            .iter()
            .filter(|a| !a.local.is_empty())
            .map(|a| {
                let an = if a.prefix.is_empty() {
                    a.local.clone()
                } else {
                    format!("{}:{}", a.prefix, a.local)
                };
                (an, a.value.clone())
            })
            .collect();
        rendered.sort_by(|a, b| a.0.cmp(&b.0));
        for (an, av) in rendered {
            self.buf.push(' ');
            self.buf.push_str(&an);
            self.buf.push_str("=\"");
            self.buf.push_str(&xml_escape(&av));
            self.buf.push('"');
        }
        self.buf.push_str(">\n");
        self.depth += 1;
        self.stack.push(name);
    }

    fn end_element(&mut self) {
        self.depth = self.depth.saturating_sub(1);
        let name = self.stack.pop().unwrap_or_default();
        self.buf.push_str("</");
        self.buf.push_str(&name);
        self.buf.push_str(">\n");
    }

    fn characters(&mut self, data: &str) {
        if data.is_empty() {
            return;
        }
        if let Some(top) = self.stack.last() {
            if top.ends_with(":stream") {
                self.buf.push_str(&xml_escape(data));
                return;
            }
        }
        let mut lines: Vec<&str> = data.split('\n').collect();
        while lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        for line in lines {
            self.buf.push_str(&xml_escape(line));
            self.buf.push('\n');
        }
    }
}

/// Extract all attributes by local name, retaining empty values (Perl
/// `_extract_attrs`).
fn extract_attrs(atts: &dyn Attributes) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for i in 0..atts.length() {
        let ln = atts.local_name(i);
        if !ln.is_empty() {
            out.insert(ln.to_string(), atts.value(i).to_string());
        }
    }
    out
}

fn attr_or<'a>(attrs: &'a BTreeMap<String, String>, key: &str, default: &'a str) -> &'a str {
    attrs.get(key).map_or(default, String::as_str)
}

fn lc_attr(attrs: &BTreeMap<String, String>, key: &str, default: &str) -> String {
    attr_or(attrs, key, default).to_lowercase()
}

/// Perl-ish numeric parse: leading whitespace/sign/decimal prefix, `0` when
/// non-numeric.
fn perl_num(s: &str) -> f64 {
    let t = s.trim_start();
    let b = t.as_bytes();
    let mut i = 0;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let digits_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    }
    if i > digits_start {
        if let Ok(v) = t[..i].parse::<f64>() {
            return v;
        }
    }
    0.0
}

fn perl_int(s: &str) -> i64 {
    perl_num(s).trunc() as i64
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn any_overlap(a: &[Vec<u8>], b: &[Vec<u8>]) -> bool {
    for x in a {
        if b.iter().any(|y| y == x) {
            return true;
        }
    }
    false
}

enum Pick {
    Local,
    Remote(Peer),
}

struct PickResult {
    winner: Option<Pick>,
    score: i64,
    topn: Vec<Peer>,
    local_id: Vec<u8>,
}

impl PickResult {
    fn none(local_id: Vec<u8>) -> Self {
        Self {
            winner: None,
            score: INELIGIBLE,
            topn: Vec::new(),
            local_id,
        }
    }
}

struct Capture {
    root_ln: String,
    peers: Vec<Peer>,
    writer: CanonicalWriter,
}

/// The `Amin::Schedule::Placement` filter.
pub struct PlacementFilter {
    handler: Option<Node>,
    scope: SharedScope,
    mesh: Option<MeshSnapshot>,
    local_peer_override: Option<Peer>,
    transport: Option<Rc<dyn Transport>>,
    mesh_state_path: Option<String>,
    placement_seq: u64,
    suppress_subtree_d: usize,
    cap: Option<Capture>,
}

/// Convenience alias for [`PlacementFilter`].
pub type Placement = PlacementFilter;

impl PlacementFilter {
    /// Construct the placement filter from its chain arguments.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        let mesh_state_path = args
            .cfg
            .get("mesh_state")
            .or_else(|| args.cfg.get("mesh_state_path"))
            .or_else(|| args.cfg.get("mesh_path"))
            .or_else(|| args.cfg.get("shm_path"))
            .filter(|v| !v.is_empty())
            .cloned();
        Self {
            handler: args.handler.clone(),
            scope: args.scope.clone(),
            mesh: None,
            local_peer_override: None,
            transport: None,
            mesh_state_path,
            placement_seq: 0,
            suppress_subtree_d: 0,
            cap: None,
        }
    }

    /// Use an explicit mesh snapshot for this filter instance.
    #[must_use]
    pub fn with_mesh_snapshot(mut self, snapshot: MeshSnapshot) -> Self {
        self.mesh = Some(snapshot);
        self
    }

    /// Use an explicit local peer override for this filter instance.
    #[must_use]
    pub fn with_local_peer(mut self, peer: Peer) -> Self {
        self.local_peer_override = Some(peer);
        self
    }

    /// Use an explicit remote transport for this filter instance.
    #[must_use]
    pub fn with_transport(mut self, transport: Rc<dyn Transport>) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Set or clear this instance's explicit mesh snapshot.
    pub fn set_mesh_snapshot(&mut self, snapshot: Option<MeshSnapshot>) {
        self.mesh = snapshot;
    }

    /// Set or clear this instance's local peer override.
    pub fn set_local_peer_override(&mut self, peer: Option<Peer>) {
        self.local_peer_override = peer;
    }

    /// Set or clear this instance's transport.
    pub fn set_transport(&mut self, transport: Option<Rc<dyn Transport>>) {
        self.transport = transport;
    }

    fn resolve_mesh(&self) -> MeshSnapshot {
        if let Some(m) = &self.mesh {
            return normalize_snapshot(m.clone());
        }
        mesh_snapshot_for_path(self.mesh_state_path.as_deref())
    }

    fn resolve_local_peer_override(&self) -> Option<Peer> {
        if let Some(p) = &self.local_peer_override {
            return Some(p.clone());
        }
        LOCAL_PEER_OVERRIDE.with(|cell| cell.borrow().clone())
    }

    fn resolve_transport(&self) -> Rc<dyn Transport> {
        if let Some(t) = &self.transport {
            return t.clone();
        }
        let global = TRANSPORT_OVERRIDE.with(|cell| cell.borrow().clone());
        if let Some(t) = global {
            return t;
        }
        Rc::new(InProcessTransport::new())
    }

    fn build_local_peer(&self, attrs: &BTreeMap<String, String>, local_id: Vec<u8>) -> Peer {
        if let Some(p) = self.resolve_local_peer_override() {
            return p;
        }
        Peer {
            node_id: local_id,
            tier: attr_or(attrs, "tier", "shared").to_string(),
            zone: attr_or(attrs, "zone", "global").to_string(),
            load_pct: 50,
            free_mem_mb: 1_000_000,
            free_ssd_gb: 1_000_000,
            hot_refs: Vec::new(),
            free_vram_mb: 0,
            accelerator: 0,
            ai_tier: 0,
        }
    }

    fn candidates(&self, attrs: &BTreeMap<String, String>) -> (Vec<Peer>, Vec<u8>) {
        let mesh = self.resolve_mesh();
        let local_id = if mesh.local_node_id.is_empty() {
            vec![0u8; 32]
        } else {
            mesh.local_node_id
        };
        let local_peer = self.build_local_peer(attrs, local_id.clone());
        let mut all = Vec::with_capacity(1 + mesh.peers.len());
        all.push(local_peer);
        all.extend(mesh.peers);
        (all, local_id)
    }

    fn score_one(&self, attrs: &BTreeMap<String, String>, peer: &Peer) -> i64 {
        let req_tier = lc_attr(attrs, "tier", "shared");
        let req_zone = lc_attr(attrs, "zone", "global");
        let mem_need = sandbox::current_scope_attrs()
            .and_then(|sb| sb.get("memory_max").cloned())
            .map_or(0, |v| (perl_num(&v) / 1_048_576.0).trunc() as i64);
        let ssd_need = WORKING_SET_SSD_GB;
        let pt = peer.tier.to_lowercase();
        let pz = peer.zone.to_lowercase();
        let mut score = 0i64;
        if req_tier != "shared" && pt != req_tier {
            score += TIER_MISMATCH;
        }
        if req_zone != "global" && pz != req_zone {
            score += ZONE_MISMATCH;
        }
        score += LOAD_SCALE * peer.load_pct;
        let req_hot: Vec<Vec<u8>> = Vec::new();
        if !req_hot.is_empty() && !any_overlap(&req_hot, &peer.hot_refs) {
            score += HOT_REF_NO_OVERLAP;
        }
        if (mem_need > 0 && peer.free_mem_mb < mem_need) || peer.free_ssd_gb < ssd_need {
            score += INELIGIBLE;
        }
        score
    }

    fn score_ai(&self, attrs: &BTreeMap<String, String>, peer: &Peer, is_local: bool) -> i64 {
        let req_zone = lc_attr(attrs, "zone", "global");
        let ai_tier = peer.ai_tier;
        let vram = peer.free_vram_mb;
        let load = peer.load_pct;
        let pz = peer.zone.to_lowercase();
        let mut score = 0i64;
        if ai_tier <= AI_TIER_NONE && !is_local {
            return INELIGIBLE;
        }
        score += (AI_TIER_EMBED - ai_tier) * AI_TIER_WEIGHT;
        if vram > 0 {
            score -= (vram / 1000) * AI_VRAM_SCALE;
        }
        score += LOAD_SCALE * load;
        if req_zone != "global" && pz != req_zone {
            score += ZONE_MISMATCH;
        }
        score
    }

    fn score_and_pick(&self, attrs: &BTreeMap<String, String>, ai: bool) -> PickResult {
        let (all, local_id) = self.candidates(attrs);
        if all.is_empty() {
            return PickResult::none(local_id);
        }
        let mut scored: Vec<(i64, Peer)> = all
            .into_iter()
            .map(|peer| {
                let is_local_peer = peer.node_id == local_id;
                let mut s = if ai {
                    self.score_ai(attrs, &peer, is_local_peer)
                } else {
                    self.score_one(attrs, &peer)
                };
                if is_local_peer && s < INELIGIBLE {
                    s -= LOCAL_PREFERENCE;
                }
                (s, peer)
            })
            .collect();
        scored.sort_by(|a, b| a.0.cmp(&b.0));
        if scored.is_empty() || scored[0].0 >= INELIGIBLE {
            return PickResult::none(local_id);
        }
        let best_score = scored[0].0;
        let winner_peer = scored[0].1.clone();
        let is_local = winner_peer.node_id == local_id;
        let mut topn: Vec<Peer> = scored
            .into_iter()
            .filter(|(score, _)| *score < INELIGIBLE)
            .map(|(_, peer)| peer)
            .collect();
        if !is_local {
            topn.retain(|p| p.node_id != local_id);
        }
        let winner = if is_local {
            Pick::Local
        } else {
            Pick::Remote(winner_peer)
        };
        PickResult {
            winner: Some(winner),
            score: best_score,
            topn,
            local_id,
        }
    }

    fn redundancy_count(&self, attrs: &BTreeMap<String, String>, eligible_count: usize) -> usize {
        let spawn_red = match attrs.get("redundancy") {
            Some(v) => perl_int(v),
            None => 1,
        };
        let spawn_red = if spawn_red < 1 { 1 } else { spawn_red };
        let mut zcap_max = DEFAULT_MAX_RED;
        let scope = self.scope.borrow();
        if scope.seq > 0 || scope.max_redundancy > 0 {
            zcap_max = i64::from(scope.max_redundancy);
            if zcap_max < 1 {
                zcap_max = 1;
            }
        }
        drop(scope);
        let mut red = if spawn_red < zcap_max {
            spawn_red
        } else {
            zcap_max
        };
        if (eligible_count as i64) < red {
            red = eligible_count as i64;
        }
        if red < 1 {
            red = 1;
        }
        red as usize
    }

    fn emit_placement(&self, pairs: &[(&str, String)]) -> Result<(), SaxError> {
        emit_amin_pairs(&self.handler, "placement", pairs)
    }

    fn emit_result_status(&self, meta: &[(&str, String)]) -> Result<(), SaxError> {
        let kind = meta
            .iter()
            .find(|(k, _)| *k == "kind")
            .map_or("error", |(_, v)| v.as_str());
        let result_pairs = [("kind", kind.to_string()), ("rc", String::new())];
        let result_list = sorted_attr_list(&result_pairs);
        fwd_start(
            &self.handler,
            AMIN_NS,
            "result",
            "amin:result",
            &result_list,
        )?;
        let status_list = sorted_attr_list(meta);
        fwd_start(
            &self.handler,
            AMIN_NS,
            "status",
            "amin:status",
            &status_list,
        )?;
        fwd_end(&self.handler, AMIN_NS, "status", "amin:status")?;
        fwd_end(&self.handler, AMIN_NS, "result", "amin:result")
    }

    fn build_context(&self) -> DispatchContext {
        let sandbox = sandbox::current_scope_attrs().unwrap_or_default();
        let net = fabric::current_scope_attrs().unwrap_or_default();
        let mut zcap = BTreeMap::new();
        {
            let scope = self.scope.borrow();
            if scope.seq > 0 || !scope.tenant_id.is_empty() || scope.max_redundancy > 0 {
                zcap.insert(
                    "max_redundancy".to_string(),
                    scope.max_redundancy.to_string(),
                );
                zcap.insert("tenant_id".to_string(), scope.tenant_id.clone());
                zcap.insert("tiers".to_string(), scope.tiers.join(","));
                zcap.insert("zones".to_string(), scope.zones.join(","));
                zcap.insert("netpolicies".to_string(), scope.netpolicies.join(","));
                zcap.insert("memory_tier".to_string(), scope.memory_tier.to_string());
                zcap.insert("vpc_quota".to_string(), scope.vpc_quota.to_string());
                zcap.insert("permissions".to_string(), scope.permissions.join(","));
            }
        }
        DispatchContext {
            sandbox,
            net,
            zcap,
            ..DispatchContext::default()
        }
    }
}

fn normalize_snapshot(mut s: MeshSnapshot) -> MeshSnapshot {
    if s.local_node_id.is_empty() {
        s.local_node_id = vec![0u8; 32];
    }
    s
}

fn sorted_attr_list(pairs: &[(&str, String)]) -> AttributeList {
    let mut sorted: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    attr_list(AMIN_NS, "amin", &sorted)
}

fn emit_amin_pairs(
    handler: &Option<Node>,
    local: &str,
    pairs: &[(&str, String)],
) -> Result<(), SaxError> {
    let list = sorted_attr_list(pairs);
    let qname = format!("amin:{local}");
    fwd_start(handler, AMIN_NS, local, &qname, &list)?;
    fwd_end(handler, AMIN_NS, local, &qname)
}

fn contains_ok_status(bytes: &[u8]) -> bool {
    let s = String::from_utf8_lossy(bytes);
    let text = s.as_ref();
    let mut idx = 0usize;
    while idx < text.len() {
        let Some(rel) = text[idx..].find('<') else {
            break;
        };
        let start = idx + rel + 1;
        if start >= text.len() {
            break;
        }
        let remainder = &text[start..];
        let candidate = remainder.strip_prefix("amin:").unwrap_or(remainder);
        if let Some(tail) = candidate.strip_prefix("status") {
            if let Some(gt) = tail.find('>') {
                if tail[..gt].contains("exit_kind=\"ok\"") {
                    return true;
                }
            }
        }
        idx = start;
    }
    false
}

fn first_winner_poll(
    handles: &[Box<dyn SpawnHandle>],
    transport: &dyn Transport,
) -> Option<Vec<u8>> {
    if handles.is_empty() {
        return None;
    }
    let mut seen = vec![false; handles.len()];
    let mut buf: Vec<Vec<u8>> = vec![Vec::new(); handles.len()];
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() <= deadline {
        let mut some = false;
        let mut all_seen = true;
        for hi in 0..handles.len() {
            if seen[hi] {
                continue;
            }
            all_seen = false;
            match handles[hi].poll_stream(4096) {
                Some(b) if !b.is_empty() => {
                    buf[hi].extend_from_slice(&b);
                    some = true;
                    if contains_ok_status(&buf[hi]) {
                        let winner = buf[hi].clone();
                        for (lj, handle) in handles.iter().enumerate() {
                            if lj == hi {
                                continue;
                            }
                            handle.cancel();
                            transport.note_cancel();
                        }
                        return Some(winner);
                    }
                }
                Some(_) => {}
                None => {
                    seen[hi] = true;
                }
            }
        }
        if all_seen {
            break;
        }
        if !some {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    for handle in handles {
        handle.cancel();
        transport.note_cancel();
    }
    None
}

struct Reinject {
    handler: Option<Node>,
    depth: usize,
}

impl Reinject {
    fn forward_start(
        &self,
        uri: &str,
        local: &str,
        qname: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        let Some(h) = &self.handler else {
            return Ok(());
        };
        let elem_prefix_present = qname.split_once(':').is_some();
        let elem_needs_norm = uri == AMIN_NS && !elem_prefix_present;
        if !elem_needs_norm {
            return h
                .borrow_mut()
                .start_element(uri, local, qname, atts);
        }
        let elem_qname = if !local.is_empty() {
            format!("amin:{local}")
        } else {
            qname.to_string()
        };
        let mut list = AttributeList::with_capacity(atts.length());
        for i in 0..atts.length() {
            let a_uri = atts.uri(i);
            let a_local = atts.local_name(i);
            let a_qname_raw = atts.q_name(i);
            let (prefix, a_qname) = if a_uri == AMIN_NS
                && a_qname_raw.split_once(':').is_none()
            {
                let name = if !a_local.is_empty() {
                    format!("amin:{a_local}")
                } else if !a_qname_raw.is_empty() {
                    format!("amin:{a_qname_raw}")
                } else {
                    a_qname_raw.to_string()
                };
                ("amin".to_string(), name)
            } else {
                (
                    a_qname_raw
                        .split_once(':')
                        .map_or(String::new(), |(p, _)| p.to_string()),
                    a_qname_raw.to_string(),
                )
            };
            list.push(Attribute {
                prefix,
                local_name: a_local.to_string(),
                namespace_uri: a_uri.to_string(),
                q_name: a_qname,
                value: atts.value(i).to_string(),
            });
        }
        h.borrow_mut()
            .start_element(uri, local, &elem_qname, &list)
    }

    fn forward_end(&self, uri: &str, local: &str, qname: &str) -> Result<(), SaxError> {
        let Some(h) = &self.handler else {
            return Ok(());
        };
        let elem_qname = if uri == AMIN_NS && qname.split_once(':').is_none() {
            if !local.is_empty() {
                format!("amin:{local}")
            } else {
                qname.to_string()
            }
        } else {
            qname.to_string()
        };
        h.borrow_mut()
            .end_element(uri, local, &elem_qname)
    }
}

impl ContentHandler for Reinject {
    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        let emit = self.depth != 0;
        self.depth += 1;
        if emit {
            return self.forward_start(uri, local_name, q_name, atts);
        }
        Ok(())
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        self.depth = self.depth.saturating_sub(1);
        if self.depth != 0 {
            return self.forward_end(uri, local_name, q_name);
        }
        Ok(())
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        if self.depth <= 1 {
            return Ok(());
        }
        if let Some(h) = &self.handler {
            return h.borrow_mut().characters(ch);
        }
        Ok(())
    }

    fn ignorable_whitespace(&mut self, ch: &str) -> Result<(), SaxError> {
        if self.depth <= 1 {
            return Ok(());
        }
        if let Some(h) = &self.handler {
            return h.borrow_mut().ignorable_whitespace(ch);
        }
        Ok(())
    }
}

impl PlacementFilter {
    fn spawn_capture_begin(
        &mut self,
        prefix: &str,
        local_name: &str,
        atts: &[OutAttr],
        peers: Vec<Peer>,
    ) {
        let mut writer = CanonicalWriter::new();
        writer.start_element(prefix, local_name, atts);
        self.cap = Some(Capture {
            root_ln: local_name.to_string(),
            peers,
            writer,
        });
    }

    fn spawn_capture_end(&mut self) -> Result<(), SaxError> {
        let Some(cap) = self.cap.take() else {
            return Ok(());
        };
        let peer_ids: Vec<Vec<u8>> = cap.peers.iter().map(|p| p.node_id.clone()).collect();
        let bytes = cap.writer.buf.into_bytes();
        let context = self.build_context();
        let transport = self.resolve_transport();
        let handles = transport.dispatch_spawn_remote(&peer_ids, &bytes, &context);
        let winner = first_winner_poll(&handles, transport.as_ref());
        if let Some(winner_bytes) = winner {
            self.reinject_stream_bytes_as_sax(&winner_bytes)?;
        } else {
            self.emit_result_status(&[
                ("rc", format!("{:+}", RC_ALL_TIMEOUT)),
                ("exit_kind", "placement".to_string()),
                ("msg", "dispatch_all_timeout".to_string()),
            ])?;
        }
        Ok(())
    }

    fn reinject_stream_bytes_as_sax(&self, bytes: &[u8]) -> Result<(), SaxError> {
        if bytes.is_empty() {
            return Ok(());
        }
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Ok(());
        };
        let mut reinj = Reinject {
            handler: self.handler.clone(),
            depth: 0,
        };
        let _ = amin_sax::parse(text, &mut reinj);
        Ok(())
    }

    fn handle_run_target(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
        is_ai: bool,
    ) -> Result<(), SaxError> {
        let attrs = extract_attrs(atts);
        let pick = self.score_and_pick(&attrs, is_ai);
        let clamped = self.redundancy_count(&attrs, pick.topn.len());
        let mut topn = pick.topn;
        if topn.len() > clamped {
            topn.truncate(clamped);
        }
        let Some(winner) = pick.winner else {
            // Fail closed: synthetic placement + status, then swallow the
            // whole workload subtree so no bytes ever reach a shell/peer.
            self.emit_placement(&[
                ("decision", "no_eligible".to_string()),
                ("peer", "none".to_string()),
                ("score", INELIGIBLE.to_string()),
            ])?;
            self.emit_result_status(&[
                ("rc", format!("{:+}", RC_NO_ELIGIBLE_PEER)),
                ("exit_kind", "placement".to_string()),
                ("msg", "no eligible peer".to_string()),
            ])?;
            self.suppress_subtree_d = 1;
            return Ok(());
        };
        self.placement_seq += 1;
        let seq = self.placement_seq;
        match winner {
            Pick::Local => {
                self.emit_placement(&[
                    ("decision", "local".to_string()),
                    ("peer", "local".to_string()),
                    ("node_id", hex(&pick.local_id)),
                    ("score", pick.score.to_string()),
                    ("seq", seq.to_string()),
                ])?;
                fwd_start(&self.handler, uri, local_name, q_name, atts)
            }
            Pick::Remote(peer) => {
                let peer_hex = hex(&peer.node_id);
                self.emit_placement(&[
                    ("decision", "remote".to_string()),
                    ("peer", peer_hex.clone()),
                    ("winner", peer_hex),
                    ("score", pick.score.to_string()),
                    ("seq", seq.to_string()),
                    ("clamped_redundancy", topn.len().to_string()),
                ])?;
                let (prefix, local) = split_qname(q_name, local_name);
                let out = attrs_out(atts);
                self.spawn_capture_begin(&prefix, &local, &out, topn);
                Ok(())
            }
        }
    }
}

fn split_qname(q_name: &str, local_name: &str) -> (String, String) {
    let local = if local_name.is_empty() {
        q_name
            .split_once(':')
            .map_or(q_name, |(_, l)| l)
            .to_string()
    } else {
        local_name.to_string()
    };
    let prefix = q_name
        .split_once(':')
        .map_or(String::new(), |(p, _)| p.to_string());
    (prefix, local)
}

impl Filter for PlacementFilter {
    filter_handler!();

    fn start_document(&mut self) -> Result<(), SaxError> {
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
        let is_run_target = uri == AMIN_NS && matches!(local_name, "spawn" | "exec");
        let is_ai_request = uri == AI_NS && local_name == "request";
        if self.suppress_subtree_d > 0 {
            self.suppress_subtree_d += 1;
            return Ok(());
        }
        if is_run_target || is_ai_request {
            return self.handle_run_target(
                uri,
                local_name,
                q_name,
                atts,
                is_ai_request,
            );
        }
        if let Some(cap) = self.cap.as_mut() {
            let (prefix, local) = split_qname(q_name, local_name);
            let out = attrs_out(atts);
            cap.writer.start_element(&prefix, &local, &out);
            return Ok(());
        }
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        if self.suppress_subtree_d > 0 {
            return Ok(());
        }
        if let Some(cap) = self.cap.as_mut() {
            cap.writer.characters(ch);
            return Ok(());
        }
        fwd_chars(&self.handler, ch)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        if self.suppress_subtree_d > 0 {
            self.suppress_subtree_d -= 1;
            return Ok(());
        }
        if self.cap.is_some() {
            if let Some(cap) = self.cap.as_mut() {
                cap.writer.end_element();
            }
            let close_root = self.cap.as_ref().is_some_and(|cap| {
                let target = (uri == AMIN_NS && matches!(local_name, "spawn" | "exec"))
                    || (uri == AI_NS && local_name == "request");
                target && local_name == cap.root_ln
            });
            if close_root {
                return self.spawn_capture_end();
            }
            return Ok(());
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }

    fn end_document(&mut self) -> Result<(), SaxError> {
        if let Some(h) = &self.handler {
            return h.borrow_mut().end_document();
        }
        Ok(())
    }
}

/// Register the placement filter.
pub fn register(reg: &mut Registry) {
    reg.register(
        "Amin::Schedule::Placement",
        None,
        Box::new(|a| Box::new(PlacementFilter::new(&a))),
    );
}
