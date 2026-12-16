//! Grant-driven authority gates (Rust peer of `Amin::Filter::Authority` and its
//! `egress` / `ui` domain subclasses).
//!
//! A gate decides each effectful element as it arrives against the request
//! grant (or, when `ZCap` has verified a token, the token's signed permissions,
//! which are authoritative). A refusal drops that subtree, emits an
//! `<amin:result><amin:status rc="…" exit_kind="out_of_grant" …/></amin:result>`
//! in its place, and seals the rest of the stream; only the elements already
//! forwarded are closed so the output still terminates cleanly.

use std::collections::BTreeSet;
use std::rc::Rc;

use amin_sax::{Attribute, AttributeList, Attributes, SaxError};

use crate::{filter_handler, Filter, FilterArgs, Log, Node, SharedScope, AMIN_NS, UI_NS};

const AI_NS: &str = "http://projectamin.org/ns/ai/1";
const UCC_NS: &str = "http://projectamin.org/ns/ucc/1";
const SEC_NS: &str = "http://projectamin.org/ns/sec/1";
const BC_NS: &str = "http://projectamin.org/ns/bc/";
const PROXY_NS: &str = "http://projectamin.org/ns/proxy/1";

/// Which authority domain a gate enforces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Domain {
    /// Effects the machine itself will take.
    Egress,
    /// Actionable presentation the consumer will act on.
    Ui,
}

impl Domain {
    fn label(self) -> &'static str {
        match self {
            Self::Egress => "egress",
            Self::Ui => "ui",
        }
    }

    fn rc(self) -> i32 {
        match self {
            Self::Egress => -5121,
            Self::Ui => -5201,
        }
    }
}

/// How a capability's qualifier compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QualMode {
    Exact,
    Scheme,
    Host,
    Local,
    None,
}

/// One effectful element kind: its capability and the attribute name(s) that
/// identify what it acts on (empty = no qualifier attribute).
#[derive(Debug, Clone, Copy)]
struct Effect {
    cap: &'static str,
    attrs: &'static [&'static str],
    mode: QualMode,
}

fn effect(domain: Domain, uri: &str, ln: &str) -> Option<Effect> {
    let e = |cap, attrs: &'static [&'static str], mode| Some(Effect { cap, attrs, mode });
    match domain {
        Domain::Egress => {
            if uri == AMIN_NS {
                match ln {
                    "command" => e("command", &["name"], QualMode::Exact),
                    "exec" => e("exec", &["name"], QualMode::Exact),
                    "spawn" => e("spawn", &["id", "spawn_id", "name"], QualMode::Exact),
                    "signal" => e("signal", &["target", "id", "spawn_id", "pid"], QualMode::Exact),
                    "sandbox" => e("sandbox", &[], QualMode::None),
                    "net" | "lb" | "netpolicy" => e("net", &["vpc"], QualMode::Exact),
                    "request" => e("proxy", &["host"], QualMode::Host),
                    "vol" => e("vol", &[], QualMode::None),
                    "mount" => e("mount", &[], QualMode::None),
                    "migrate" => e("migrate", &[], QualMode::None),
                    "secret" => e("secret", &[], QualMode::None),
                    "autoscale" => e("autoscale", &[], QualMode::None),
                    "rc" => e("rc", &[], QualMode::None),
                    "bitcache" => e("storage", &[], QualMode::Local),
                    _ => None,
                }
            } else if uri == PROXY_NS && ln == "backend" {
                e("proxy", &["host"], QualMode::Host)
            } else if uri == AI_NS {
                match ln {
                    "request" | "chat" | "music" | "models" | "embed" | "query" => {
                        e("ai", &[], QualMode::Local)
                    }
                    _ => None,
                }
            } else if uri == UCC_NS {
                match ln {
                    "transaction" | "sale" | "instrument" | "lc" => {
                        e("ucc", &[], QualMode::Local)
                    }
                    _ => None,
                }
            } else if uri == SEC_NS {
                match ln {
                    "sealed" | "bundle" | "prekey" | "seal" => e("sec", &[], QualMode::Local),
                    _ => None,
                }
            } else if uri == BC_NS && ln == "object" {
                e("storage", &[], QualMode::Local)
            } else {
                None
            }
        }
        Domain::Ui => {
            if uri != UI_NS {
                return None;
            }
            match ln {
                "swap" => e("swap", &["for"], QualMode::Exact),
                "navigate" => e("navigate", &["to"], QualMode::Scheme),
                "form" => e("form", &["action"], QualMode::Exact),
                "image" => e("fetch", &["title"], QualMode::Scheme),
                "asyncimage" => e("fetch", &["url"], QualMode::Scheme),
                "audio" => e("fetch", &["src", "title"], QualMode::Scheme),
                _ => None,
            }
        }
    }
}

/// Every capability known to any authority domain (the shared grant grammar).
fn known_capability(cap: &str) -> bool {
    matches!(
        cap,
        "command"
            | "exec"
            | "spawn"
            | "signal"
            | "sandbox"
            | "net"
            | "proxy"
            | "vol"
            | "mount"
            | "migrate"
            | "secret"
            | "autoscale"
            | "rc"
            | "ai"
            | "ucc"
            | "sec"
            | "storage"
            | "swap"
            | "navigate"
            | "form"
            | "fetch"
    )
}

/// The grant-driven authority gate.
pub struct AuthorityGate {
    handler: Option<Node>,
    log: Option<Rc<dyn Log>>,
    domain: Domain,
    grant: Option<String>,
    scope: SharedScope,
    terms: Option<BTreeSet<String>>,
    terms_ready: bool,
    terms_seq: usize,
    skip: usize,
    sealed: bool,
    sink: usize,
    depth: usize,
}

impl AuthorityGate {
    /// Build a gate for `domain` from its construction args.
    #[must_use]
    pub fn new(domain: Domain, args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            log: args.log.clone(),
            domain,
            grant: args.grant.clone(),
            scope: args.scope.clone(),
            terms: None,
            terms_ready: false,
            terms_seq: 0,
            skip: 0,
            sealed: false,
            sink: 0,
            depth: 0,
        }
    }

    /// The grant parsed into terms, or `None` when no grant was declared
    /// (filter inert). A verified token's permissions replace the host grant.
    fn ensure_terms(&mut self) {
        let seq = self.scope.borrow().seq;
        if self.terms_ready && self.terms_seq == seq {
            return;
        }
        self.terms_ready = true;
        self.terms_seq = seq;
        let tokens: Vec<String> = if seq > 0 {
            self.scope.borrow().permissions.clone()
        } else {
            match &self.grant {
                None => {
                    self.terms = None;
                    return;
                }
                Some(g) => g
                    .split(|c: char| c.is_whitespace() || c == ',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect(),
            }
        };
        let domain = self.domain;
        let mut terms = BTreeSet::new();
        for tok in tokens {
            if tok.is_empty() {
                continue;
            }
            if tok == "*" {
                terms.insert("*".to_string());
                continue;
            }
            let (cap, qual) = match tok.split_once(':') {
                Some((c, q)) => (c, Some(q)),
                None => (tok.as_str(), None),
            };
            let Some(eff) = mode_for(domain, cap) else {
                if known_capability(cap) {
                    continue;
                }
                if let Some(log) = &self.log {
                    log.error(&format!(
                        "[{}/authority] unknown capability '{}' ignored (fail-closed)",
                        domain.label(),
                        tok
                    ));
                }
                continue;
            };
            match qual {
                Some("") => {
                    if let Some(log) = &self.log {
                        log.error(&format!(
                            "[{}/authority] capability '{}' has an empty qualifier — ignored (fail-closed)",
                            domain.label(),
                            tok
                        ));
                    }
                }
                Some(q) => {
                    terms.insert(format!("{cap}:{}", norm(eff, q)));
                }
                None => {
                    terms.insert(cap.to_string());
                }
            }
        }
        self.terms = Some(terms);
    }

    fn allowed(&self, cap: &str, qual: Option<&str>) -> bool {
        let Some(terms) = &self.terms else {
            return true;
        };
        if terms.contains("*") || terms.contains(cap) {
            return true;
        }
        if let Some(q) = qual {
            if !q.is_empty() && terms.contains(&format!("{cap}:{q}")) {
                return true;
            }
        }
        false
    }

    fn qualifier(
        &self,
        eff: Effect,
        atts: &dyn Attributes,
        ln: &str,
    ) -> Option<String> {
        match eff.mode {
            QualMode::None => None,
            QualMode::Local => Some(ln.to_string()),
            mode => {
                for name in eff.attrs {
                    if let Some(v) = first_nonempty(atts, name) {
                        return qvalue(mode, &v);
                    }
                }
                None
            }
        }
    }

    fn forward<F>(&self, f: F) -> Result<(), SaxError>
    where
        F: FnOnce(&mut dyn Filter) -> Result<(), SaxError>,
    {
        if let Some(h) = &self.handler {
            let mut b = h.borrow_mut();
            f(&mut **b)?;
        }
        Ok(())
    }

    fn emit_status(
        &self,
        rc: i32,
        element: &str,
        capability: &str,
        target: &str,
        msg: &str,
    ) -> Result<(), SaxError> {
        let result = amin_attrs(&[]);
        let status = amin_attrs(&[
            ("capability", capability),
            ("element", element),
            ("exit_kind", "out_of_grant"),
            ("msg", msg),
            ("rc", &format!("{rc:+}")),
            ("target", target),
        ]);
        self.forward(|h| h.start_element(AMIN_NS, "result", "amin:result", &result))?;
        self.forward(|h| h.start_element(AMIN_NS, "status", "amin:status", &status))?;
        self.forward(|h| h.end_element(AMIN_NS, "status", "amin:status"))?;
        self.forward(|h| h.end_element(AMIN_NS, "result", "amin:result"))
    }
}

fn mode_for(domain: Domain, cap: &str) -> Option<QualMode> {
    match domain {
        Domain::Egress => match cap {
            "command" | "exec" | "spawn" | "signal" | "net" => Some(QualMode::Exact),
            "sandbox" | "vol" | "mount" | "migrate" | "secret" | "autoscale" | "rc" => {
                Some(QualMode::None)
            }
            "proxy" => Some(QualMode::Host),
            "ai" | "ucc" | "sec" | "storage" => Some(QualMode::Local),
            _ => None,
        },
        Domain::Ui => match cap {
            "swap" | "form" => Some(QualMode::Exact),
            "navigate" | "fetch" => Some(QualMode::Scheme),
            _ => None,
        },
    }
}

fn norm(mode: QualMode, qual: &str) -> String {
    match mode {
        QualMode::None => String::new(),
        QualMode::Scheme | QualMode::Host => qual.to_ascii_lowercase(),
        _ => qual.to_string(),
    }
}

fn first_nonempty(atts: &dyn Attributes, name: &str) -> Option<String> {
    for i in 0..atts.length() {
        if atts.local_name(i) == name && !atts.value(i).is_empty() {
            return Some(atts.value(i).to_string());
        }
    }
    None
}

fn qvalue(mode: QualMode, v: &str) -> Option<String> {
    match mode {
        QualMode::Exact => Some(v.to_string()),
        QualMode::Host => Some(v.to_ascii_lowercase()),
        QualMode::Scheme => {
            let (scheme, _) = v.split_once(':')?;
            let mut chars = scheme.chars();
            let first = chars.next()?;
            if !first.is_ascii_alphabetic() {
                return None;
            }
            if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')) {
                return None;
            }
            Some(scheme.to_ascii_lowercase())
        }
        _ => Some(v.to_string()),
    }
}

fn display(q_name: &str, ln: &str) -> String {
    match q_name.split_once(':') {
        Some((p, _)) if !p.is_empty() => format!("{p}:{ln}"),
        _ => ln.to_string(),
    }
}

fn amin_attrs(sorted: &[(&str, &str)]) -> AttributeList {
    let mut list = AttributeList::with_capacity(sorted.len());
    for (k, v) in sorted {
        list.push(Attribute {
            prefix: "amin".to_string(),
            local_name: (*k).to_string(),
            namespace_uri: AMIN_NS.to_string(),
            q_name: format!("amin:{k}"),
            value: (*v).to_string(),
        });
    }
    list
}

impl Filter for AuthorityGate {
    filter_handler!();

    fn start_document(&mut self) -> Result<(), SaxError> {
        self.skip = 0;
        self.sealed = false;
        self.sink = 0;
        self.depth = 0;
        self.terms_ready = false;
        self.forward(|h| h.start_document())
    }

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        if self.skip > 0 {
            self.skip += 1;
            return Ok(());
        }
        if self.sealed {
            self.sink += 1;
            return Ok(());
        }
        let ln = local_name;
        if !ln.is_empty() {
            if let Some(eff) = effect(self.domain, uri, ln) {
                self.ensure_terms();
                let qualify = self
                    .terms
                    .as_ref()
                    .is_some_and(|t| !t.contains("*") && !t.contains(eff.cap));
                let qual = if qualify {
                    self.qualifier(eff, atts, ln)
                } else {
                    None
                };
                if !self.allowed(eff.cap, qual.as_deref()) {
                    let disp = display(q_name, ln);
                    let target = qual.clone().unwrap_or_default();
                    let need = if target.is_empty() {
                        eff.cap.to_string()
                    } else {
                        format!("{}:{}", eff.cap, target)
                    };
                    if let Some(log) = &self.log {
                        log.error(&format!(
                            "[{}/authority] <{}> refused: '{}' is not in the grant — subtree dropped",
                            self.domain.label(),
                            disp,
                            need
                        ));
                    }
                    let msg = format!("{disp} is outside the grant (needs {need})");
                    self.emit_status(
                        self.domain.rc(),
                        ln,
                        eff.cap,
                        &target,
                        &msg,
                    )?;
                    self.skip = 1;
                    self.sealed = true;
                    if let Some(log) = &self.log {
                        log.error(&format!(
                            "[halt] run aborted at the first out-of-grant element (<{disp}>); later elements are not processed"
                        ));
                    }
                    return Ok(());
                }
            }
        }
        self.depth += 1;
        self.forward(|h| h.start_element(uri, local_name, q_name, atts))
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        if self.skip > 0 || self.sealed {
            return Ok(());
        }
        self.forward(|h| h.characters(ch))
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        if self.skip > 0 {
            self.skip -= 1;
            return Ok(());
        }
        if self.sink > 0 {
            self.sink -= 1;
            return Ok(());
        }
        if self.sealed {
            if self.depth == 0 {
                return Ok(());
            }
            self.depth -= 1;
            return self.forward(|h| h.end_element(uri, local_name, q_name));
        }
        if self.depth > 0 {
            self.depth -= 1;
        }
        self.forward(|h| h.end_element(uri, local_name, q_name))
    }
}
