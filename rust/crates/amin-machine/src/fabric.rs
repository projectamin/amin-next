//! `Amin::Net::Fabric` — network scope capture and the synthetic
//! `amin:net` / `amin:lb` / `amin:netpolicy` delta events.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use amin_sax::{Attributes, SaxError};

use crate::util::{attr_list, fwd_chars, fwd_end, fwd_start, local_map};
use crate::{filter_handler, Filter, FilterArgs, Log, Node, AMIN_NS};

#[derive(Default)]
struct State {
    seq: u64,
    scopes: BTreeMap<u64, BTreeMap<String, String>>,
    ip_alloc: BTreeMap<u64, u64>,
    stack: Vec<u64>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

/// Attributes of the innermost open fabric scope.
#[must_use]
pub fn current_scope_attrs() -> Option<BTreeMap<String, String>> {
    STATE.with(|s| {
        let s = s.borrow();
        let id = *s.stack.last()?;
        s.scopes.get(&id).cloned()
    })
}

/// Id of the innermost open fabric scope.
#[must_use]
pub fn current_scope_id() -> Option<u64> {
    STATE.with(|s| s.borrow().stack.last().copied())
}

/// Begin a scope from a live attribute view.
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
        s.ip_alloc.insert(id, 1);
        s.stack.push(id);
        id
    })
}

/// End `id` (or top) if it is the innermost open scope.
pub fn end_scope(id: Option<u64>) -> bool {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        let Some(&top) = s.stack.last() else {
            return false;
        };
        let want = id.unwrap_or(top);
        if top == want {
            s.scopes.remove(&top);
            s.ip_alloc.remove(&top);
            s.stack.pop();
            true
        } else {
            false
        }
    })
}

/// Reset all fabric state (tests / new document).
pub fn reset() {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.seq = 0;
        s.scopes.clear();
        s.ip_alloc.clear();
        s.stack.clear();
    });
}

/// Allocate the next host IP in `scope_id` (starts at `.2`).
#[must_use]
pub fn next_allocated_ip(scope_id: Option<u64>) -> Option<String> {
    let id = scope_id.or_else(current_scope_id)?;
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        let n = *s.ip_alloc.get(&id).unwrap_or(&1);
        s.ip_alloc.insert(id, n + 1);
        let subnet = s
            .scopes
            .get(&id)
            .and_then(|a| a.get("subnet"))
            .map_or("10.0.0.0/24", String::as_str);
        let base = subnet
            .split('.')
            .take(3)
            .collect::<Vec<_>>()
            .join(".");
        let base = if base.matches('.').count() == 2 && !base.is_empty() {
            base
        } else {
            "10.0.0".to_string()
        };
        Some(format!("{base}.{}", n + 1))
    })
}

fn subnet_base(subnet: &str) -> Option<String> {
    let mut parts = subnet.split('.');
    let a = parts.next()?.parse::<u32>().ok()?;
    let b = parts.next()?.parse::<u32>().ok()?;
    let c = parts.next()?.parse::<u32>().ok()?;
    let _ = parts.next()?;
    Some(format!("{a}.{b}.{c}"))
}

fn pseudo_random() -> u64 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut h = RandomState::new().build_hasher();
    h.write_u64(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64),
    );
    h.finish()
}

/// Build the network manifest for a scope (nil for host mode / empty scope).
#[must_use]
pub fn manifest_for_net(
    scope: Option<&BTreeMap<String, String>>,
    scope_id: Option<u64>,
) -> Option<BTreeMap<String, String>> {
    let scope = match scope {
        Some(s) if !s.is_empty() => s,
        _ => {
            let current = current_scope_attrs()?;
            if current.is_empty() {
                return None;
            }
            return manifest_for_net(Some(&current), scope_id);
        }
    };
    let mode = scope
        .get("mode")
        .map_or("isolated", String::as_str)
        .to_ascii_lowercase();
    if mode == "host" {
        return None;
    }
    let subnet = scope
        .get("subnet")
        .cloned()
        .unwrap_or_else(|| "10.0.0.0/24".to_string());
    let gateway = scope.get("gateway").cloned().unwrap_or_else(|| {
        let base = subnet_base(&subnet).unwrap_or_else(|| "10.0.0".to_string());
        format!("{base}.1")
    });
    let sid = scope_id.or_else(current_scope_id).unwrap_or(0);
    let eth0_ip = next_allocated_ip(Some(sid)).unwrap_or_default();
    let veth_seq = sid % 1000;
    let cnt = pseudo_random() % 9999;
    let mut out = BTreeMap::new();
    out.insert("mode".into(), mode);
    out.insert(
        "vpc".into(),
        scope.get("vpc").cloned().unwrap_or_default(),
    );
    out.insert("subnet".into(), subnet);
    out.insert("gateway".into(), gateway);
    out.insert("eth0_ip".into(), eth0_ip);
    out.insert("veth_host".into(), format!("vf{veth_seq:03}-{cnt:04}"));
    if let Some(p) = scope.get("shared_netns_path").filter(|v| !v.is_empty()) {
        out.insert("shared_netns_path".into(), p.clone());
    }
    Some(out)
}

fn extract(atts: &dyn Attributes) -> BTreeMap<String, String> {
    local_map(atts)
}

fn emit_delta(
    handler: &Option<Node>,
    local: &str,
    op: &str,
    extra: &[(&str, String)],
) -> Result<(), SaxError> {
    let mut pairs: Vec<(&str, String)> = extra.to_vec();
    pairs.push(("op", op.to_string()));
    pairs.sort_by(|a, b| a.0.cmp(b.0));
    let refs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let list = attr_list(AMIN_NS, "amin", &refs);
    let qname = format!("amin:{local}");
    fwd_start(handler, AMIN_NS, local, &qname, &list)?;
    fwd_end(handler, AMIN_NS, local, &qname)
}

/// The Fabric filter.
pub struct FabricFilter {
    handler: Option<Node>,
    log: Option<Rc<dyn Log>>,
    scope_id: Option<u64>,
    cap: bool,
}

impl FabricFilter {
    /// Construct from chain args.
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

impl Filter for FabricFilter {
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
        if uri == AMIN_NS && matches!(local_name, "net" | "lb" | "netpolicy") {
            let attrs = extract(atts);
            if local_name == "net" {
                let id = begin_scope(atts);
                self.scope_id = Some(id);
                self.cap = true;
                let a = extract(atts);
                emit_delta(
                    &self.handler,
                    "net",
                    "open_scope",
                    &[
                        ("vpc", a.get("vpc").cloned().unwrap_or_default()),
                        (
                            "subnet",
                            a.get("subnet").cloned().unwrap_or_default(),
                        ),
                        (
                            "mode",
                            a.get("mode")
                                .cloned()
                                .unwrap_or_else(|| "isolated".to_string()),
                        ),
                        ("scope_id", id.to_string()),
                    ],
                )?;
            } else if local_name == "lb" {
                emit_delta(
                    &self.handler,
                    "lb",
                    "init",
                    &[
                        ("vip", attrs.get("vip").cloned().unwrap_or_default()),
                        (
                            "backends",
                            attrs.get("backends").cloned().unwrap_or_default(),
                        ),
                        (
                            "policy",
                            attrs.get("policy").cloned().unwrap_or_default(),
                        ),
                        ("hc", attrs.get("hc").cloned().unwrap_or_default()),
                    ],
                )?;
                if let Some(drain) = attrs.get("backend_drain").filter(|v| !v.is_empty()) {
                    emit_delta(
                        &self.handler,
                        "lb",
                        "drain_backend",
                        &[("backend_drain", drain.clone())],
                    )?;
                }
            } else if local_name == "netpolicy" {
                emit_delta(
                    &self.handler,
                    "netpolicy",
                    "add_rule",
                    &[
                        ("from", attrs.get("from").cloned().unwrap_or_default()),
                        ("to", attrs.get("to").cloned().unwrap_or_default()),
                        (
                            "allow",
                            attrs.get("allow").cloned().unwrap_or_default(),
                        ),
                    ],
                )?;
            }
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
        if uri == AMIN_NS && local_name == "net" && self.cap {
            let id = self.scope_id.take();
            let attrs = current_scope_attrs().unwrap_or_default();
            let sid = id.unwrap_or(0);
            emit_delta(
                &self.handler,
                "net",
                "close_scope",
                &[
                    ("scope_id", sid.to_string()),
                    ("vpc", attrs.get("vpc").cloned().unwrap_or_default()),
                    (
                        "mode",
                        attrs
                            .get("mode")
                            .cloned()
                            .unwrap_or_else(|| "isolated".to_string()),
                    ),
                ],
            )?;
            end_scope(id);
            self.cap = false;
        }
        if let Some(h) = &self.handler {
            return h.borrow_mut().end_element(uri, local_name, q_name);
        }
        Ok(())
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        fwd_chars(&self.handler, ch)
    }
}

/// Register the Fabric filter.
pub fn register(reg: &mut crate::Registry) {
    reg.register(
        "Amin::Net::Fabric",
        None,
        Box::new(|a| Box::new(FabricFilter::new(&a))),
    );
}
