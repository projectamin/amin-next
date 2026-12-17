//! # amin-machine — the Amin 3 filter machine (Rust peer of `Amin::Machine::Dispatcher`)
//!
//! Amin's architecture is one idea: a document is a SAX event stream, and every
//! feature is a *filter* composed into a chain by the **machine spec**. The
//! Perl side has done this for years in
//! [`Amin::Machine::Dispatcher`]; this crate is its Rust peer, so a Rust node
//! (embedded/mobile, no Perl) runs the *same* chain from the *same* shared
//! `machine_spec.xml` and stays interoperable with the Perl filters.
//!
//! `amin-proxy` is therefore not a standalone router: it is `amin` with the
//! `Proxy::Route` / `Proxy::RateLimit` filters registered into this machine
//! (proxy-plan §5.1 — "routing is a `begin` filter, not a second router").
//!
//! ## The model, mirrored from Perl
//!
//! * [`MachineSpec`] reads `machine_spec.xml` (path → `$AMIN_MACHINE_SPEC` →
//!   `/etc/amin/machine_spec.xml` → `$HOME/.amin/machine_spec.xml` → embedded)
//!   into a [`Spec`]: the filter declarations, the handler/log/generator
//!   classes and the `ui:` render dialects — parsed with SAX, never a DOM.
//! * [`build_chain`] composes the base graph from what must always be present
//!   (permanent filters, element-agnostic filters) and makes every remaining
//!   element-scoped spec filter a **candidate** of its position, gated by a
//!   [`LazyGate`] that splices it in only as its element flows past.
//! * [`Machine::run`] drives the source document through the chain with
//!   [`amin_sax`] — event by event, no tree, end to end.
//!
//! A filter is a [`Filter`]: an event handler that holds a `handler` link to
//! its downstream and forwards to it by default. Filters Amin carries in Rust
//! are declared to a [`Registry`] (the Rust form of `register`/`%FILTERS`).
//! The default is fail-closed: a spec naming a class this binary does not
//! carry is a boot/run error ([`MachineError::Unregistered`]) rather than a
//! silently skipped filter. Embedders that intentionally run the shared spec
//! with only a subset of filters (such as the proxy) opt out explicitly with
//! [`ChainContext::allow_unregistered`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::any::Any;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use amin_sax::{Attributes, Locator, SaxError};

pub mod authority;
pub mod billing;
pub mod chain;
pub mod command;
pub mod cond;
pub mod content;
pub mod crypto;
pub mod fabric;
pub mod map;
pub mod perl_bridge;
pub mod profile;
pub mod sandbox;
pub mod schedule;
pub mod spec;
pub mod storage;
pub mod ucc;
pub mod ui;
pub mod uri;
pub mod util;
pub mod zcap;
pub mod ai;
mod bsax_front;
mod gate;

pub use chain::{build_chain, ChainContext, LateEnable, Machine};
pub use perl_bridge::PerlFilterBridge;
pub use authority::{AuthorityGate, Domain};
pub use command::{CommandFilter, CommandSpec, Layout, COMMANDS};
pub use spec::{ClassAttrs, MachineSpec, Spec, SpecFilter, UiDialect};
pub use zcap::ZCapFilter;

/// Core Amin namespace (the `amin:` prefix).
pub const AMIN_NS: &str = "http://projectamin.org/ns/2026/";
/// The canonical `ui:` IR namespace.
pub const UI_NS: &str = "http://projectamin.org/ns/ui/1";

/// Shared request scope (the Rust peer of the Perl `$scope` hash).
///
/// `ZCap` publishes a verified token's signed permissions here; the authority
/// gates read them as authoritative over the host `grant` whenever `seq > 0`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestScope {
    /// Monotonic count of verified tokens for this request (0 = none verified).
    pub seq: usize,
    /// Verified token version (1 or 2).
    pub version: u8,
    /// The signed permission list from the verified token.
    pub permissions: Vec<String>,
    /// Verified tenant id.
    pub tenant_id: String,
    /// Maximum spawn redundancy permitted by the token.
    pub max_redundancy: u8,
    /// Maximum concurrent VPCs permitted by the token.
    pub vpc_quota: u32,
    /// Memory tier ceiling index.
    pub memory_tier: u8,
    /// Permitted placement tiers.
    pub tiers: Vec<String>,
    /// Permitted placement zones.
    pub zones: Vec<String>,
    /// Permitted VPC / netpolicy names.
    pub netpolicies: Vec<String>,
}

/// Shared handle to a request's [`RequestScope`].
pub type SharedScope = Rc<RefCell<RequestScope>>;

/// One node in a composed filter chain: a filter behind shared interior
/// mutability, so a [`LazyGate`](gate::LazyGate) can splice a candidate in
/// mid-stream and un-splice it when its element closes.
pub type Node = Rc<RefCell<Box<dyn Filter>>>;

/// Wrap a filter as a chain [`Node`].
#[must_use]
pub fn node<F: Filter + 'static>(filter: F) -> Node {
    Rc::new(RefCell::new(Box::new(filter)))
}

/// The machine's log seam (≈ `Amin::Log::Standard`).
///
/// Only the surface the chain uses is modelled: a warning sink for filters
/// that deny a request, and the fail-fast latch. Once [`Log::halted`] is true,
/// [`Machine::run`] forwards every later event straight to the base handler —
/// no further filter or command executes (the 3.0 shape of amin-legacy's swap
/// to `Handler::Empty`).
pub trait Log {
    /// Record an informational message.
    fn info(&self, _msg: &str) {}
    /// Record a successful command.
    fn success(&self, _msg: &str) {}
    /// Record a warning.
    fn warn(&self, _msg: &str) {}
    /// Record an error.
    fn error(&self, _msg: &str) {}
    /// Latch a failed command so the machine drains the rest of the run.
    fn halt(&self, _msg: &str) {}
    /// Whether the run has been aborted by a failed command.
    fn halted(&self) -> bool {
        false
    }
}

/// The construction context handed to a filter factory — the Rust form of the
/// keyword arguments `_build_chain` passes every filter (`Handler`, `Log`,
/// `Mode`, `Name`, `Element`, `Render`, `Proxy`) plus the spec's own declared
/// attributes as `cfg` (Perl's `_filter_cfg`).
pub struct FilterArgs {
    /// The downstream node this filter forwards to.
    pub handler: Option<Node>,
    /// The machine's log, if any.
    pub log: Option<Rc<dyn Log>>,
    /// The run mode (`render` / `run`).
    pub mode: String,
    /// The class-declared verb (`Name`); `None` for element-only filters.
    pub name: Option<String>,
    /// The element this filter binds to.
    pub element: Option<String>,
    /// The shared `ui:` render context, when a dialect serves the target.
    pub render: Option<Rc<dyn Any>>,
    /// The injected compiled context (for the proxy, the compiled profile).
    pub proxy: Option<Rc<dyn Any>>,
    /// The single request grant shared by the authority domains.
    pub grant: Option<String>,
    /// A transport-presented ZCap token.
    pub zcap_token: Option<String>,
    /// The shared request scope (verified-token permissions).
    pub scope: SharedScope,
    /// Raw ML-DSA-87 verification keys trusted as ZCap anchors.
    pub trust_anchors: Vec<Vec<u8>>,
    /// Every non-structural attribute declared on the `<filter>`, verbatim.
    pub cfg: BTreeMap<String, String>,
}

/// A filter factory: builds one filter from its [`FilterArgs`].
pub type Constructor = Box<dyn Fn(FilterArgs) -> Box<dyn Filter>>;

/// One registry entry: the class's declared verb (≈ `sub name`) and its
/// factory.
struct Entry {
    verb: Option<String>,
    ctor: Constructor,
}

/// The set of filter classes this binary carries (the Rust form of
/// `Amin::Machine::Dispatcher::register` / `%FILTERS`).
///
/// A spec names a class; [`build_chain`] validates in strict mode that the
/// registry carries every declared class and fails closed otherwise. The
/// declared `verb` is the class's `sub name`: `None` means it has none
/// (element-only binding), `Some("")` means it matches any `name` attribute,
/// `Some("x")` means it matches only `name="x"`. This is how the machine knows
/// a filter's verb without symbol-table reflection.
#[derive(Default)]
pub struct Registry {
    entries: BTreeMap<String, Entry>,
}

impl Registry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The command fleet plus anything registered afterwards.
    #[must_use]
    pub fn with_commands() -> Self {
        let mut reg = Self::new();
        reg.register_commands();
        reg
    }

    /// Every filter class this crate carries (commands, authorities, core
    /// scopes, UI targets and every self-contained filter).
    #[must_use]
    pub fn with_all() -> Self {
        let mut reg = Self::new();
        reg.register_all();
        reg
    }

    /// Register every concrete `Amin::Command::*` filter class.
    pub fn register_commands(&mut self) {
        command::register(self);
    }

    /// Register every filter class this crate carries.
    pub fn register_all(&mut self) {
        self.register_commands();
        self.register(
            "Amin::Auth::ZCap",
            None,
            Box::new(|a| Box::new(ZCapFilter::new(&a))),
        );
        self.register(
            "Amin::Auth::Egress",
            None,
            Box::new(|a| Box::new(AuthorityGate::new(Domain::Egress, &a))),
        );
        self.register(
            "Amin::Filter::UI::Authority",
            None,
            Box::new(|a| Box::new(AuthorityGate::new(Domain::Ui, &a))),
        );
        sandbox::register(self);
        fabric::register(self);
        cond::register(self);
        profile::register(self);
        ui::register(self);
        map::register(self);
        billing::register(self);
        storage::register(self);
        crypto::register(self);
        ucc::register(self);
        content::register(self);
        schedule::register(self);
        ai::register(self);
    }

    /// Declare a filter class. `verb` mirrors the Perl class's `sub name`.
    pub fn register(&mut self, class: impl Into<String>, verb: Option<&str>, ctor: Constructor) {
        self.entries.insert(
            class.into(),
            Entry {
                verb: verb.map(str::to_string),
                ctor,
            },
        );
    }

    /// Declare a filter class backed by its Perl implementation through the
    /// opt-in bridge (`perl-lib/Amin/Machine/perl-filter-bridge.pl`).
    ///
    /// This is how a Rust-default machine selects individual Perl filters:
    /// register every native class as usual, then call this for the chosen
    /// class (it replaces a native registration of the same name). `verb`
    /// mirrors the Perl class's `sub name` — `None` for element-only filters,
    /// `Some("")` for commands matching any `name`, `Some("x")` for one verb.
    pub fn register_perl_bridge(&mut self, class: impl Into<String>, verb: Option<&str>) {
        let class_name = class.into();
        let class_for_ctor = class_name.clone();
        self.register(
            class_name,
            verb,
            Box::new(move |a: FilterArgs| Box::new(PerlFilterBridge::new(class_for_ctor.clone(), &a))),
        );
    }

    /// Whether `class` is carried by this binary.
    #[must_use]
    pub fn has(&self, class: &str) -> bool {
        self.entries.contains_key(class)
    }

    /// The declared verb of `class`, or `None` when it has no `sub name`.
    #[must_use]
    pub fn verb(&self, class: &str) -> Option<String> {
        self.entries.get(class).and_then(|e| e.verb.clone())
    }

    /// The factory for `class`, if it is registered.
    #[must_use]
    pub fn constructor(&self, class: &str) -> Option<&Constructor> {
        self.entries.get(class).map(|e| &e.ctor)
    }

    /// Every registered class name, in sorted order.
    pub fn classes(&self) -> impl Iterator<Item = &String> {
        self.entries.keys()
    }

    /// Fail-closed spec validation: every filter class the spec declares must
    /// be carried by this binary. A missing class is a boot/run error rather
    /// than a silently skipped filter.
    pub fn validate(&self, spec: &Spec) -> Result<(), MachineError> {
        for f in &spec.filters {
            if !self.has(&f.class) {
                return Err(MachineError::Unregistered(f.class.clone()));
            }
        }
        Ok(())
    }
}

/// A machine filter (≈ a `XML::SAX::Base` subclass in the Perl chain).
///
/// Every event defaults to forwarding to [`Filter::handler`], so a filter that
/// only cares about one event implements exactly that one — the same shape as
/// `XML::SAX::Base` and `org.xml.sax.helpers.DefaultHandler`.
///
/// The method set is exactly the events [`amin_sax`] emits. Perl's
/// `processing_command` / `comment` do not exist here (the Rust reader does
/// not emit them); `processing_instruction` is deliberately absent — the
/// machine logs it and never forwards it into the chain (an escape hatch, not
/// part of the Amin contract).
pub trait Filter {
    /// The downstream node this filter forwards to (`None` = terminal).
    fn handler(&self) -> Option<Node>;

    /// Receive the document locator.
    fn set_document_locator(&mut self, locator: Rc<Locator>) -> Result<(), SaxError> {
        forward(self.handler(), |n| n.set_document_locator(locator))
    }

    /// Fired once before any element.
    fn start_document(&mut self) -> Result<(), SaxError> {
        forward(self.handler(), |n| n.start_document())
    }

    /// Fired once after the root element closes.
    fn end_document(&mut self) -> Result<(), SaxError> {
        forward(self.handler(), |n| n.end_document())
    }

    /// Fired before the element that declares `prefix`.
    fn start_prefix_mapping(&mut self, prefix: &str, uri: &str) -> Result<(), SaxError> {
        forward(self.handler(), |n| n.start_prefix_mapping(prefix, uri))
    }

    /// Fired after the element that declared `prefix` closes.
    fn end_prefix_mapping(&mut self, prefix: &str) -> Result<(), SaxError> {
        forward(self.handler(), |n| n.end_prefix_mapping(prefix))
    }

    /// Fired for every element start.
    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        forward(self.handler(), |n| {
            n.start_element(uri, local_name, q_name, atts)
        })
    }

    /// Fired for every element close.
    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        forward(self.handler(), |n| n.end_element(uri, local_name, q_name))
    }

    /// Fired for non-empty character data.
    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        forward(self.handler(), |n| n.characters(ch))
    }

    /// Fired for whitespace known to be ignorable (never by this reader).
    fn ignorable_whitespace(&mut self, ch: &str) -> Result<(), SaxError> {
        forward(self.handler(), |n| n.ignorable_whitespace(ch))
    }
}

/// Implement [`Filter::handler`] for a struct whose `handler` field is a
/// `Option<Node>` — the two lines every filter would otherwise repeat.
#[macro_export]
macro_rules! filter_handler {
    () => {
        fn handler(&self) -> Option<$crate::Node> {
            self.handler.clone()
        }
    };
}

/// Forward one event to `next`, or no-op at the terminal.
fn forward(
    next: Option<Node>,
    f: impl FnOnce(&mut dyn Filter) -> Result<(), SaxError>,
) -> Result<(), SaxError> {
    if let Some(n) = next {
        let mut borrowed = n.borrow_mut();
        f(&mut **borrowed)?;
    }
    Ok(())
}

/// A spec filter's declared attributes ARE its configuration. The chain binds
/// the structural keys itself (position picks the region; element/name/target/
/// namespace/priority/window drive matching), so everything else declared on
/// the `<filter>` is handed to the factory — the Rust port of Perl's
/// `_filter_cfg` (proxy-plan §10.2).
#[must_use]
pub fn filter_cfg(meta: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    const STRUCTURAL: [&str; 7] = [
        "position",
        "element",
        "target",
        "name",
        "namespace",
        "priority",
        "window",
    ];
    meta.iter()
        .filter(|(k, _)| !STRUCTURAL.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// The binding collision behind [`MachineError::Ambiguous`]: two candidates
/// bound the same `element` / `namespace` / `verb` / `target` at one priority.
#[derive(Debug)]
pub struct AmbiguousBinding {
    /// The bound element local name.
    pub element: String,
    /// The bound namespace (`*` when unbound).
    pub namespace: String,
    /// The bound verb (`*` when unbound).
    pub verb: String,
    /// The bound target (`*` when unbound).
    pub target: String,
    /// The shared priority.
    pub priority: i64,
    /// The first class bound to the key.
    pub first: String,
    /// The second class bound to the key.
    pub second: String,
}

/// A structural fault in the machine spec, or a fatal parse error.
#[derive(Debug, thiserror::Error)]
pub enum MachineError {
    /// Two element-scoped candidates bind the same thing at the same priority:
    /// a hard error, never a silent last-one-wins (see `LazyGate`). Boxed so a
    /// chain constructor's `Result` stays small on the happy path.
    #[error(
        "Amin: ambiguous element filters bound to <{}> (namespace={} verb={} target={}) \
         at equal priority {}: {} vs {}",
        .0.element, .0.namespace, .0.verb, .0.target, .0.priority, .0.first, .0.second
    )]
    Ambiguous(Box<AmbiguousBinding>),
    /// A spec filter class is not registered in this binary (strict mode).
    #[error(
        "Amin: filter class {0} is declared in the machine spec but not registered in this binary"
    )]
    Unregistered(String),
    /// The source document (or a spec) was not well-formed XML.
    #[error(transparent)]
    Sax(#[from] SaxError),
}

/// Re-export so downstream crates can name the set without a path to
/// `BTreeSet`.
pub type ClassSet = BTreeSet<String>;
