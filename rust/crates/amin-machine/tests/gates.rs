use std::cell::RefCell;
use std::rc::Rc;

use amin_machine::{
    build_chain, node, AuthorityGate, ChainContext, Domain, Filter, FilterArgs, Log,
    MachineError, Node, Registry, RequestScope, SharedScope, Spec, SpecFilter, ZCapFilter,
    AMIN_NS, UI_NS,
};
use amin_sax::{Attributes, ContentHandler, SaxError};
use bitcache::{base64_encode, Keypair, ZcapGrant};

const AI_NS: &str = "http://projectamin.org/ns/ai/1";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ev {
    Start {
        uri: String,
        ln: String,
        attrs: Vec<(String, String)>,
    },
    End {
        uri: String,
        ln: String,
    },
    Text(String),
}

impl Ev {
    fn is_start(&self, uri: &str, ln: &str) -> bool {
        matches!(self, Ev::Start { uri: u, ln: l, .. } if u == uri && l == ln)
    }
}

#[derive(Default)]
struct RecLog {
    errors: RefCell<Vec<String>>,
}

impl Log for RecLog {
    fn error(&self, msg: &str) {
        self.errors.borrow_mut().push(msg.to_string());
    }
}

struct Rec {
    events: Rc<RefCell<Vec<Ev>>>,
}

impl Filter for Rec {
    fn handler(&self) -> Option<Node> {
        None
    }

    fn start_document(&mut self) -> Result<(), SaxError> {
        self.events.borrow_mut().clear();
        Ok(())
    }

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        _q: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        let mut attrs = Vec::new();
        for i in 0..atts.length() {
            attrs.push((atts.local_name(i).to_string(), atts.value(i).to_string()));
        }
        attrs.sort();
        self.events.borrow_mut().push(Ev::Start {
            uri: uri.to_string(),
            ln: local_name.to_string(),
            attrs,
        });
        Ok(())
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        self.events.borrow_mut().push(Ev::Text(ch.to_string()));
        Ok(())
    }

    fn end_element(&mut self, uri: &str, local: &str, _q: &str) -> Result<(), SaxError> {
        self.events.borrow_mut().push(Ev::End {
            uri: uri.to_string(),
            ln: local.to_string(),
        });
        Ok(())
    }
}

struct Driver {
    head: Node,
}

impl ContentHandler for Driver {
    fn start_element(
        &mut self,
        uri: &str,
        local: &str,
        q: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        self.head.borrow_mut().start_element(uri, local, q, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        self.head.borrow_mut().characters(ch)
    }

    fn end_element(&mut self, uri: &str, local: &str, q: &str) -> Result<(), SaxError> {
        self.head.borrow_mut().end_element(uri, local, q)
    }
}

fn drive(head: &Node, xml: &str, events: &Rc<RefCell<Vec<Ev>>>) -> Vec<Ev> {
    events.borrow_mut().clear();
    head.borrow_mut().start_document().unwrap();
    let mut d = Driver { head: head.clone() };
    amin_sax::parse(xml, &mut d).unwrap();
    head.borrow_mut().end_document().unwrap();
    events.borrow().clone()
}

fn make_args(
    handler: Node,
    grant: Option<&str>,
    token: Option<&str>,
    anchors: Vec<Vec<u8>>,
    scope: &SharedScope,
    log: Option<Rc<dyn Log>>,
) -> FilterArgs {
    FilterArgs {
        handler: Some(handler),
        log,
        mode: "render".to_string(),
        name: None,
        element: None,
        render: None,
        proxy: None,
        grant: grant.map(str::to_string),
        zcap_token: token.map(str::to_string),
        scope: Rc::clone(scope),
        trust_anchors: anchors,
        cfg: Default::default(),
    }
}

fn collector() -> (Node, Rc<RefCell<Vec<Ev>>>) {
    let events = Rc::new(RefCell::new(Vec::new()));
    (node(Rec { events: Rc::clone(&events) }), events)
}

fn ui_gate(grant: Option<&str>, log: Option<Rc<dyn Log>>) -> (Node, Rc<RefCell<Vec<Ev>>>) {
    let (rec, events) = collector();
    let scope: SharedScope = Rc::new(RefCell::new(RequestScope::default()));
    let args = make_args(rec, grant, None, Vec::new(), &scope, log);
    (node(AuthorityGate::new(Domain::Ui, &args)), events)
}

fn egress_gate(grant: Option<&str>, log: Option<Rc<dyn Log>>) -> (Node, Rc<RefCell<Vec<Ev>>>) {
    let (rec, events) = collector();
    let scope: SharedScope = Rc::new(RefCell::new(RequestScope::default()));
    let args = make_args(rec, grant, None, Vec::new(), &scope, log);
    (
        node(AuthorityGate::new(Domain::Egress, &args)),
        events,
    )
}

fn statuses(events: &[Ev]) -> Vec<Vec<(String, String)>> {
    events
        .iter()
        .filter_map(|e| match e {
            Ev::Start { uri, ln, attrs } if uri == AMIN_NS && ln == "status" => {
                Some(attrs.clone())
            }
            _ => None,
        })
        .collect()
}

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> &'a str {
    attrs
        .iter()
        .find(|(k, _)| k == name)
        .map_or("", |(_, v)| v.as_str())
}

#[test]
fn ui_gate_without_grant_is_inert() {
    let (gate, events) = ui_gate(None, None);
    let xml = format!(
        r#"<r xmlns:ui="{UI_NS}"><ui:swap for="settings-panel" mode="append">paint</ui:swap><ui:navigate to="https://example.test/x"/></r>"#
    );
    let ev = drive(&gate, &xml, &events);
    assert!(ev.iter().any(|e| e.is_start(UI_NS, "swap")));
    assert!(ev.iter().any(|e| e.is_start(UI_NS, "navigate")));
    assert!(ev.iter().any(|e| matches!(e, Ev::Text(t) if t == "paint")));
    assert!(statuses(&ev).is_empty());
}

#[test]
fn ui_gate_empty_grant_seals_and_names_the_refusal() {
    let log = Rc::new(RecLog::default());
    let (gate, events) = ui_gate(Some(""), Some(log.clone()));
    let xml = format!(
        r#"<r xmlns:ui="{UI_NS}"><ui:card>before<ui:swap for="activity-lane">injected</ui:swap><ui:text>after</ui:text></ui:card></r>"#
    );
    let ev = drive(&gate, &xml, &events);
    assert!(ev.iter().any(|e| e.is_start(UI_NS, "card")));
    assert!(!ev.iter().any(|e| e.is_start(UI_NS, "swap")));
    assert!(!ev.iter().any(|e| e.is_start(UI_NS, "text")));
    assert!(ev.iter().any(|e| matches!(e, Ev::Text(t) if t == "before")));
    assert!(!ev.iter().any(|e| matches!(e, Ev::Text(t) if t == "injected" || t == "after")));
    assert!(ev.iter().any(|e| matches!(e, Ev::End { uri, ln } if uri == UI_NS && ln == "card")));
    let st = statuses(&ev);
    assert_eq!(st.len(), 1);
    assert_eq!(attr(&st[0], "rc"), "-5201");
    assert_eq!(attr(&st[0], "exit_kind"), "out_of_grant");
    assert_eq!(attr(&st[0], "element"), "swap");
    assert_eq!(attr(&st[0], "capability"), "swap");
    assert_eq!(attr(&st[0], "target"), "activity-lane");
    assert!(attr(&st[0], "msg").contains("outside the grant (needs swap:activity-lane)"));
    let errs = log.errors.borrow().join("\n");
    assert!(errs.contains("<ui:swap> refused: 'swap:activity-lane' is not in the grant"));
    assert!(errs.contains(
        "[halt] run aborted at the first out-of-grant element (<ui:swap>); later elements are not processed"
    ));
}

#[test]
fn ui_gate_scoped_and_scheme_rules_including_decoys() {
    let (gate, events) = ui_gate(Some("swap:activity-lane navigate:https fetch:https"), None);
    let xml = format!(
        r#"<r xmlns:ui="{UI_NS}">
        <ui:swap for="activity-lane">live</ui:swap>
        <ui:navigate to="https://ok.test/"/>
        <ui:image title="https://img.test/a.png" url="http://evil.test/a.png"/>
        <ui:asyncimage url="http://evil.test/b.png" src="https://ok.test/b.png"/>
        <ui:audio src="https://cdn.test/c.mp3"/>
        </r>"#
    );
    let ev = drive(&gate, &xml, &events);
    assert!(ev.iter().any(|e| e.is_start(UI_NS, "swap")));
    assert!(ev.iter().any(|e| e.is_start(UI_NS, "navigate")));
    assert!(ev.iter().any(|e| e.is_start(UI_NS, "image")));
    assert!(!ev.iter().any(|e| e.is_start(UI_NS, "asyncimage")));
    assert!(!ev.iter().any(|e| e.is_start(UI_NS, "audio")));
    let st = statuses(&ev);
    assert_eq!(st.len(), 1);
    assert_eq!(attr(&st[0], "target"), "http");

    let (decoy, events2) = ui_gate(Some("fetch:https"), None);
    let ev2 = drive(
        &decoy,
        &format!(r#"<r xmlns:ui="{UI_NS}"><ui:image url="https://ok.test/a.png" title="http://evil.test/a.png"/></r>"#),
        &events2,
    );
    assert_eq!(statuses(&ev2).len(), 1);

    let (bare, events3) = ui_gate(Some("form"), None);
    let ev3 = drive(
        &bare,
        &format!(r#"<r xmlns:ui="{UI_NS}"><ui:form action="send"/><ui:form action="other"/></r>"#),
        &events3,
    );
    assert_eq!(statuses(&ev3).len(), 0);
    assert_eq!(ev3.iter().filter(|e| e.is_start(UI_NS, "form")).count(), 2);

    let (ctl, events4) = ui_gate(Some("swap:x"), None);
    let ev4 = drive(
        &ctl,
        &format!(r#"<r xmlns:ui="{UI_NS}"><ui:button title="Go"/><ui:field name="q"/></r>"#),
        &events4,
    );
    assert_eq!(statuses(&ev4).len(), 0);
    assert!(ev4.iter().any(|e| e.is_start(UI_NS, "button")));

    let (all, events5) = ui_gate(Some("*"), None);
    let ev5 = drive(
        &all,
        &format!(r#"<r xmlns:ui="{UI_NS}"><ui:swap for="x"/><ui:audio src="file:///x"/></r>"#),
        &events5,
    );
    assert_eq!(statuses(&ev5).len(), 0);
}

#[test]
fn ui_gate_logs_unknown_capability_and_empty_qualifier() {
    let log = Rc::new(RecLog::default());
    let (gate, events) = ui_gate(Some("swapp swap: swap"), Some(log.clone()));
    let ev = drive(
        &gate,
        &format!(r#"<r xmlns:ui="{UI_NS}"><ui:swap for="x"/></r>"#),
        &events,
    );
    let errs = log.errors.borrow().join("\n");
    assert!(errs.contains("unknown capability 'swapp' ignored (fail-closed)"));
    assert!(errs.contains("capability 'swap:' has an empty qualifier — ignored (fail-closed)"));
    // The unqualified `swap` token still applies; `swap:` must not widen it to
    // every swap target, and the bare `swap` does cover this one.
    assert_eq!(statuses(&ev).len(), 0);
}

#[test]
fn egress_gate_effect_table_and_identities() {
    let (gate, events) = egress_gate(Some(""), None);
    let ev = drive(
        &gate,
        &format!(
            r#"<r xmlns:amin="{AMIN_NS}"><amin:command name="echo">injected</amin:command><amin:param name="text">after</amin:param></r>"#
        ),
        &events,
    );
    assert!(!ev.iter().any(|e| e.is_start(AMIN_NS, "command")));
    let st = statuses(&ev);
    assert_eq!(st.len(), 1);
    assert_eq!(attr(&st[0], "rc"), "-5121");
    assert_eq!(attr(&st[0], "target"), "echo");

    let (gate, events) = egress_gate(Some("command:echo"), None);
    let ev = drive(
        &gate,
        &format!(
            r#"<r xmlns:amin="{AMIN_NS}"><amin:command name="echo">ok</amin:command><amin:command name="bash">nope</amin:command></r>"#
        ),
        &events,
    );
    assert_eq!(ev.iter().filter(|e| e.is_start(AMIN_NS, "command")).count(), 1);
    assert!(!ev.iter().any(|e| matches!(e, Ev::Text(t) if t == "nope")));
    let st = statuses(&ev);
    assert_eq!(st.len(), 1);
    assert_eq!(attr(&st[0], "target"), "bash");

    let (gate, events) = egress_gate(Some("signal:job-7"), None);
    let ev = drive(
        &gate,
        &format!(
            r#"<r xmlns:amin="{AMIN_NS}"><amin:signal target="prod-db" id="job-7"/></r>"#
        ),
        &events,
    );
    assert_eq!(statuses(&ev).len(), 1);
    let ev = drive(
        &gate,
        &format!(r#"<r xmlns:amin="{AMIN_NS}"><amin:signal id="job-7"/></r>"#),
        &events,
    );
    assert_eq!(statuses(&ev).len(), 0);

    let (gate, events) = egress_gate(Some("spawn:worker"), None);
    let ev = drive(
        &gate,
        &format!(
            r#"<r xmlns:amin="{AMIN_NS}"><amin:spawn id="job-7" name="worker"/></r>"#
        ),
        &events,
    );
    assert_eq!(statuses(&ev).len(), 1);

    let (gate, events) = egress_gate(Some("sandbox:strict"), None);
    let ev = drive(
        &gate,
        &format!(r#"<r xmlns:amin="{AMIN_NS}"><amin:sandbox/></r>"#),
        &events,
    );
    assert_eq!(statuses(&ev).len(), 1);

    let (gate, events) = egress_gate(Some("ai:chat"), None);
    let ev = drive(
        &gate,
        &format!(r#"<r xmlns:ai="{AI_NS}"><ai:chat/><ai:music/></r>"#),
        &events,
    );
    assert!(ev.iter().any(|e| e.is_start(AI_NS, "chat")));
    assert!(!ev.iter().any(|e| e.is_start(AI_NS, "music")));
    let st = statuses(&ev);
    assert_eq!(attr(&st[0], "target"), "music");
    assert_eq!(attr(&st[0], "capability"), "ai");

    let log = Rc::new(RecLog::default());
    let (gate, events) = egress_gate(Some("commnd command:echo"), Some(log.clone()));
    let ev = drive(
        &gate,
        &format!(r#"<r xmlns:amin="{AMIN_NS}"><amin:command name="echo"/></r>"#),
        &events,
    );
    assert_eq!(statuses(&ev).len(), 0);
    assert!(log
        .errors
        .borrow()
        .join("\n")
        .contains("unknown capability 'commnd' ignored (fail-closed)"));
}

fn token_pair(v2: bool, permissions: &[&str]) -> (Vec<u8>, String) {
    let seed: Vec<u8> = (1..=32).map(|i| i as u8).collect();
    let kp = Keypair::from_sk_bytes(&seed).unwrap();
    let g = ZcapGrant {
        tiers: vec!["metal-16c".into(), "metal-32c".into()],
        zones: vec!["us-east-1".into()],
        netpolicies: vec!["vpc-a".into()],
        max_redundancy: 2,
        vpc_quota: 1,
        memory_tier: 1,
        tenant_id: "tenant-abcdef0123456789".into(),
        ts: 1_735_689_600,
        permissions: permissions.iter().map(|s| (*s).to_string()).collect(),
    };
    let raw = if v2 {
        bitcache::zcap_token_bytes(&kp, &g).unwrap()
    } else {
        bitcache::zcap_token_bytes_v1(&kp, &g).unwrap()
    };
    let token = base64_encode(&raw);
    (kp.verifying_key_bytes(), token)
}

fn gated_chain(
    grant: Option<&str>,
    request_token: Option<&str>,
    anchors: Vec<Vec<u8>>,
) -> (Node, Rc<RefCell<Vec<Ev>>>, SharedScope, Rc<RecLog>) {
    let (rec, events) = collector();
    let scope: SharedScope = Rc::new(RefCell::new(RequestScope::default()));
    let log = Rc::new(RecLog::default());
    let args = make_args(
        rec,
        grant,
        None,
        Vec::new(),
        &scope,
        Some(log.clone()),
    );
    let ui = node(AuthorityGate::new(Domain::Ui, &args));
    let args = make_args(
        ui,
        grant,
        request_token,
        anchors,
        &scope,
        Some(log.clone()),
    );
    let z = node(ZCapFilter::new(&args));
    (z, events, scope, log)
}

#[test]
fn zcap_token_publishes_authoritative_permissions() {
    let (vk, token) = token_pair(true, &["swap:activity-lane"]);
    // The host grant names settings-panel, but the verified token excludes it.
    let (head, events, scope, _) = gated_chain(
        Some("swap:activity-lane swap:settings-panel"),
        Some(&token),
        vec![vk],
    );
    let xml = format!(
        r#"<r xmlns:ui="{UI_NS}"><ui:swap for="activity-lane">live</ui:swap><ui:swap for="settings-panel">hijack</ui:swap><ui:text>after</ui:text></r>"#
    );
    let ev = drive(&head, &xml, &events);
    assert!(ev.iter().any(|e| e.is_start(UI_NS, "swap")));
    assert_eq!(ev.iter().filter(|e| e.is_start(UI_NS, "swap")).count(), 1);
    assert!(!ev.iter().any(|e| matches!(e, Ev::Text(t) if t == "hijack" || t == "after")));
    let st = statuses(&ev);
    assert_eq!(st.len(), 1);
    assert_eq!(attr(&st[0], "rc"), "-5201");
    assert_eq!(attr(&st[0], "target"), "settings-panel");
    let sc = scope.borrow();
    assert_eq!(sc.seq, 1);
    assert_eq!(sc.version, 2);
    assert_eq!(sc.permissions, vec!["swap:activity-lane".to_string()]);
}

#[test]
fn zcap_v1_token_grants_nothing_even_with_wildcard_host_grant() {
    let (vk, token) = token_pair(false, &["swap:activity-lane"]);
    let (head, events, scope, _) = gated_chain(Some("*"), Some(&token), vec![vk]);
    let xml = format!(
        r#"<r xmlns:ui="{UI_NS}"><ui:swap for="activity-lane">hijack</ui:swap></r>"#
    );
    let ev = drive(&head, &xml, &events);
    assert!(!ev.iter().any(|e| e.is_start(UI_NS, "swap")));
    assert!(!ev.iter().any(|e| matches!(e, Ev::Text(t) if t == "hijack")));
    assert_eq!(attr(&statuses(&ev)[0], "rc"), "-5201");
    assert_eq!(scope.borrow().version, 1);
    assert!(scope.borrow().permissions.is_empty());
}

#[test]
fn zcap_rejections_are_fail_closed_and_reported() {
    let (vk, token) = token_pair(true, &["swap:x"]);
    let (other_vk, _) = token_pair(true, &["swap:x"]);
    let different_seed = Keypair::from_sk_bytes(&[9u8; 32]).unwrap();
    let different_vk = different_seed.verifying_key_bytes();
    assert_ne!(other_vk, different_vk);

    // Wrong anchor → unknown_kid (rc -5122), status once, all elements suppressed.
    let (head, events, scope, _) =
        gated_chain(None, Some(&token), vec![different_vk]);
    let xml = format!(r#"<r xmlns:ui="{UI_NS}"><ui:swap for="x">nope</ui:swap></r>"#);
    let ev = drive(&head, &xml, &events);
    let st = statuses(&ev);
    assert_eq!(st.len(), 1);
    assert_eq!(attr(&st[0], "rc"), "-5122");
    assert_eq!(attr(&st[0], "exit_kind"), "zcap");
    assert!(attr(&st[0], "msg").contains("unknown_kid"));
    assert!(attr(&st[0], "tenant_id").is_empty());
    assert!(!ev.iter().any(|e| e.is_start(UI_NS, "swap")));
    assert_eq!(scope.borrow().seq, 0);

    // Bad signature → bad_sig (rc -5123).
    let mut raw = bitcache::base64_decode(&token).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 1;
    let bad = base64_encode(&raw);
    let (head, events, scope, _) = gated_chain(None, Some(&bad), vec![vk]);
    let ev = drive(&head, &xml, &events);
    let st = statuses(&ev);
    assert_eq!(st.len(), 1);
    assert_eq!(attr(&st[0], "rc"), "-5123");
    assert!(attr(&st[0], "msg").contains("bad_sig"));
    assert_eq!(scope.borrow().seq, 0);

    // No token with an amin scoped element → missing_token_enforce (rc -5124).
    let (head, events, _, _) = gated_chain(None, None, Vec::new());
    let xml = format!(
        r#"<amin:root xmlns:amin="{AMIN_NS}"><amin:exec name="hello"/></amin:root>"#
    );
    let ev = drive(&head, &xml, &events);
    let st = statuses(&ev);
    assert_eq!(st.len(), 1);
    assert_eq!(attr(&st[0], "rc"), "-5124");
    assert_eq!(attr(&st[0], "msg"), "missing_token_enforce");
    assert!(!ev.iter().any(|e| e.is_start(AMIN_NS, "exec")));
}

#[test]
fn zcap_injects_tenant_and_enforces_scope_sets() {
    let (vk, token) = token_pair(true, &["command:echo"]);
    let (head, events, _, _) = gated_chain(None, None, vec![vk]);
    let xml = format!(
        r#"<amin:root xmlns:amin="{AMIN_NS}"><amin:zcap token="{token}"/><amin:exec name="hello" tier="metal-16c" zone="us-east-1" redundancy="2"/><amin:exec name="hello" tier="metal-16c" zone="us-east-1" redundancy="3"/></amin:root>"#
    );
    let ev = drive(&head, &xml, &events);
    // tenant synthetic precedes the forwarded zcap element
    let tenant_idx = ev
        .iter()
        .position(|e| e.is_start(AMIN_NS, "tenant"))
        .expect("synthetic tenant");
    let zcap_idx = ev
        .iter()
        .position(|e| e.is_start(AMIN_NS, "zcap"))
        .expect("forwarded zcap");
    assert!(tenant_idx < zcap_idx);
    if let Ev::Start { attrs, .. } = &ev[tenant_idx] {
        assert_eq!(attr(attrs, "id"), "zcap:tenant-abcde");
        assert_eq!(attr(attrs, "tenant_id"), "tenant-abcdef0123456789");
        assert_eq!(attr(attrs, "scope_id"), "zcap-1");
        assert_eq!(attr(attrs, "vpc_quota"), "1");
        assert_eq!(attr(attrs, "tiers"), "metal-16c,metal-32c");
        assert_eq!(attr(attrs, "zones"), "us-east-1");
    }
    // first exec passes, second exceeds max_redundancy=2 and seals
    let execs: Vec<_> = ev.iter().filter(|e| e.is_start(AMIN_NS, "exec")).collect();
    assert_eq!(execs.len(), 1);
    let st = statuses(&ev);
    assert_eq!(st.len(), 1);
    assert_eq!(attr(&st[0], "rc"), "-5121");
    assert_eq!(attr(&st[0], "exit_kind"), "zcap");
    assert!(attr(&st[0], "msg").contains("redundancy=3 > max_redundancy=2"));
    assert_eq!(attr(&st[0], "tenant_id"), "tenant-abcdef0123456789");
}

#[test]
fn strict_spec_requires_every_declared_filter_registered() {
    let (rec, _events) = collector();
    let spec = Spec {
        filters: vec![SpecFilter {
            class: "Amin::Missing::Filter".to_string(),
            meta: Default::default(),
        }],
        ..Spec::default()
    };
    let reg = Rc::new(Registry::new());
    let ctx = ChainContext::new(Rc::clone(&reg), "run", "tty");
    let err = match build_chain(rec, &ctx, &spec) {
        Ok(_) => panic!("expected an unregistered filter error"),
        Err(e) => e,
    };
    assert!(matches!(err, MachineError::Unregistered(c) if c == "Amin::Missing::Filter"));

    let (rec, _events) = collector();
    let lenient = ChainContext::new(reg, "run", "tty").allow_unregistered();
    assert!(build_chain(rec, &lenient, &spec).is_ok());
}
