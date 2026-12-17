//! `Amin::Sandbox` — alternating `<amin:sandbox>` scope capture and the
//! authority checks the command filters consult before spawning.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use amin_sax::{Attributes, SaxError};

use crate::util::local_map;
use crate::{filter_handler, Filter, FilterArgs, Log, Node, AMIN_NS};

#[derive(Default)]
struct State {
    seq: u64,
    scopes: BTreeMap<u64, BTreeMap<String, String>>,
    stack: Vec<u64>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

/// Attributes of the innermost open sandbox scope, if any.
#[must_use]
pub fn current_scope_attrs() -> Option<BTreeMap<String, String>> {
    STATE.with(|s| {
        let s = s.borrow();
        let id = *s.stack.last()?;
        s.scopes.get(&id).cloned()
    })
}

/// Id of the innermost open sandbox scope, if any.
#[must_use]
pub fn current_scope_id() -> Option<u64> {
    STATE.with(|s| s.borrow().stack.last().copied())
}

/// Begin a scope from a live SAX attribute view.
pub fn begin_scope(atts: &dyn Attributes) -> u64 {
    begin_scope_map(local_map(atts))
}

/// Begin a scope from a local-name map.
pub fn begin_scope_map(attrs: BTreeMap<String, String>) -> u64 {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.seq += 1;
        let id = s.seq;
        s.scopes.insert(id, attrs);
        s.stack.push(id);
        id
    })
}

/// End `id` (or the top scope) if it is the innermost open scope.
pub fn end_scope(id: Option<u64>) -> bool {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        let Some(&top) = s.stack.last() else {
            return false;
        };
        let want = id.unwrap_or(top);
        if top == want {
            s.scopes.remove(&top);
            s.stack.pop();
            true
        } else {
            false
        }
    })
}

/// Reset all scope state (tests / new document).
pub fn reset() {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.seq = 0;
        s.scopes.clear();
        s.stack.clear();
    });
}

/// Split a colon-separated landlock list.
#[must_use]
pub fn prefix_list(scope: &BTreeMap<String, String>, mode: &str) -> Vec<String> {
    let field = if mode == "rw" {
        "landlock_rw"
    } else {
        "landlock_ro"
    };
    scope
        .get(field)
        .map(|v| {
            v.split(':')
                .filter(|p| !p.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Whether `path` is allowed by the scope's landlock prefixes.
#[must_use]
pub fn fs_allowed_path(
    path: &str,
    scope: &BTreeMap<String, String>,
    mode: &str,
) -> bool {
    if path.is_empty() {
        return false;
    }
    let ro_empty = scope.get("landlock_ro").map_or(true, String::is_empty);
    let rw_empty = scope.get("landlock_rw").map_or(true, String::is_empty);
    if ro_empty && rw_empty {
        return true;
    }
    let normalized = if path.starts_with('/') {
        format!("/{}", path.trim_start_matches('/'))
    } else {
        path.to_string()
    };
    let mut check: Vec<String> = Vec::new();
    match mode {
        "rw" => check.extend(prefix_list(scope, "rw")),
        _ => {
            check.extend(prefix_list(scope, "ro"));
            check.extend(prefix_list(scope, "rw"));
        }
    }
    for p in check {
        let prefix = p.trim_end_matches('/');
        if normalized == prefix || normalized.starts_with(&format!("{prefix}/")) {
            return true;
        }
    }
    false
}

/// Dirname as the Perl filter computes it.
#[must_use]
pub fn dirname(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let Some(pos) = path.rfind('/') else {
        return "/".to_string();
    };
    if pos + 1 == path.len() {
        return "/".to_string();
    }
    let prefix = &path[..pos];
    if prefix.is_empty() {
        "/".to_string()
    } else {
        prefix.to_string()
    }
}

/// Check an argv/dir against the current sandbox scope. Inert with no scope.
#[must_use]
pub fn check_command(argv: &[String], dir: Option<&str>) -> (bool, Option<String>) {
    let Some(scope) = current_scope_attrs() else {
        return (true, None);
    };
    if let Some(d) = dir {
        if !d.is_empty() && !fs_allowed_path(d, &scope, "any") {
            return (false, Some(format!("dir={d} not in landlock allowlist")));
        }
    }
    for tok in argv {
        if tok.is_empty() || !tok.starts_with('/') {
            continue;
        }
        let d = dirname(tok);
        if !fs_allowed_path(&d, &scope, "ro") {
            return (
                false,
                Some(format!(
                    "argv token path '{tok}' (dirname '{d}') not in landlock ro/rw prefixes"
                )),
            );
        }
    }
    (true, None)
}

/// Stable sandbox name for a scope (`sb-` + first 16 hex of SHA-256).
#[must_use]
pub fn sb_name_for_scope(scope: &BTreeMap<String, String>) -> Option<String> {
    use sha2::{Digest, Sha256};
    if scope.is_empty() {
        return None;
    }
    let mut canon = String::new();
    for (i, (k, v)) in scope.iter().enumerate() {
        if i > 0 {
            canon.push('\0');
        }
        canon.push_str(k);
        canon.push('\0');
        canon.push_str(v);
    }
    let digest = Sha256::digest(canon.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    Some(format!("sb-{}", &hex[..16]))
}

/// Extra manifest fields carried in from the spawn site.
#[derive(Debug, Clone, Default)]
pub struct SandboxExtra {
    /// Child environment.
    pub env: Option<BTreeMap<String, String>>,
    /// Working directory.
    pub cwd: Option<String>,
    /// Fabric network context.
    pub net: Option<BTreeMap<String, String>>,
}

/// Build the sandbox manifest JSON object for a scope and argv.
#[must_use]
pub fn build_manifest(
    scope: &BTreeMap<String, String>,
    argv: &[String],
    extra: &SandboxExtra,
) -> serde_json::Value {
    use serde_json::{json, Map, Value};
    let cgroup_keys: Vec<String> = ["cpu_max", "memory_max", "memory_high", "pids_max", "io_max"]
        .into_iter()
        .filter(|k| scope.get(*k).is_some_and(|v| !v.is_empty()))
        .map(str::to_string)
        .collect();
    let mut m = Map::new();
    if !cgroup_keys.is_empty() {
        let sub: BTreeMap<String, String> = cgroup_keys
            .iter()
            .map(|k| (k.clone(), scope[k].clone()))
            .collect();
        if let Some(name) = sb_name_for_scope(&sub) {
            m.insert("sb_name".into(), Value::String(name));
        }
    }
    for k in [
        "cpu_max",
        "memory_max",
        "memory_high",
        "pids_max",
        "io_max",
        "seccomp_bpf_base64",
    ] {
        let Some(v) = scope.get(k).filter(|v| !v.is_empty()) else {
            continue;
        };
        if k == "pids_max" && v.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(n) = v.parse::<u64>() {
                m.insert(k.into(), json!(n));
                continue;
            }
        }
        m.insert(k.into(), Value::String(v.clone()));
    }
    let ro: Vec<Value> = scope
        .get("landlock_ro")
        .map(|v| {
            v.split(':')
                .filter(|s| !s.is_empty())
                .map(|s| Value::String(s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let rw: Vec<Value> = scope
        .get("landlock_rw")
        .map(|v| {
            v.split(':')
                .filter(|s| !s.is_empty())
                .map(|s| Value::String(s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    m.insert("landlock_ro".into(), Value::Array(ro));
    m.insert("landlock_rw".into(), Value::Array(rw));
    m.insert(
        "argv".into(),
        Value::Array(argv.iter().cloned().map(Value::String).collect()),
    );
    if let Some(env) = &extra.env {
        m.insert(
            "env".into(),
            Value::Object(
                env.iter()
                    .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                    .collect(),
            ),
        );
    }
    if let Some(cwd) = &extra.cwd {
        if !cwd.is_empty() {
            m.insert("cwd".into(), Value::String(cwd.clone()));
        }
    }
    if let Some(net) = &extra.net {
        let mut nm = Map::new();
        for k in [
            "mode",
            "vpc",
            "subnet",
            "gateway",
            "eth0_ip",
            "veth_host",
            "shared_netns_path",
        ] {
            if let Some(v) = net.get(k).filter(|v| !v.is_empty()) {
                nm.insert(k.into(), Value::String(v.clone()));
            }
        }
        if !nm.is_empty() {
            m.insert("net".into(), Value::Object(nm));
        }
    }
    Value::Object(m)
}

/// Encode a manifest as `<u32 LE length><canonical JSON>`.
pub fn encode_sandbox_stdin(manifest: &serde_json::Value) -> Result<Vec<u8>, String> {
    let json = serde_json::to_string(manifest).map_err(|e| e.to_string())?;
    if json.len() > 1_000_000 {
        return Err(format!(
            "sandbox manifest JSON too large ({} bytes, max 1MB)",
            json.len()
        ));
    }
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(json.as_bytes());
    Ok(out)
}

/// The `<amin:sandbox>` scope filter.
pub struct SandboxFilter {
    handler: Option<Node>,
    log: Option<Rc<dyn Log>>,
    scope_id: Option<u64>,
    cap: bool,
}

impl SandboxFilter {
    /// Construct from chain arguments.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            log: args.log.clone(),
            scope_id: None,
            cap: false,
        }
    }
}

impl Filter for SandboxFilter {
    filter_handler!();

    fn start_document(&mut self) -> Result<(), SaxError> {
        self.scope_id = None;
        self.cap = false;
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
        if uri == AMIN_NS && local_name == "sandbox" {
            let id = begin_scope(atts);
            self.scope_id = Some(id);
            self.cap = true;
        }
        if let Some(h) = &self.handler {
            return h.borrow_mut().start_element(uri, local_name, q_name, atts);
        }
        Ok(())
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        if uri == AMIN_NS && local_name == "sandbox" && self.cap {
            let id = self.scope_id.take();
            end_scope(id);
            self.cap = false;
        }
        if let Some(h) = &self.handler {
            return h.borrow_mut().end_element(uri, local_name, q_name);
        }
        Ok(())
    }
}

/// Register Sandbox plus shared helpers for the command fleet.
pub fn register(reg: &mut crate::Registry) {
    reg.register(
        "Amin::Sandbox",
        None,
        Box::new(|a| Box::new(SandboxFilter::new(&a))),
    );
}

/// Stash the current scope for a spawn (the Rust peer of `stash_for_spawn`).
#[must_use]
pub fn stash_for_spawn(_spawn_id: Option<&str>) -> Option<BTreeMap<String, String>> {
    current_scope_attrs()
}

/// Attribute helper exposed for command integration.
#[must_use]
pub fn spawn_attr_override<'a>(root_attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    root_attrs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// Look up a command-specific root attribute name across an attribute slice.
#[must_use]
pub fn command_attr(root_attrs: &[(String, String)], name: &str) -> Option<String> {
    first_attr_from_slice(root_attrs, name)
}

fn first_attr_from_slice(attrs: &[(String, String)], name: &str) -> Option<String> {
    attrs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.clone())
}
