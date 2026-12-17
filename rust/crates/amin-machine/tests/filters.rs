use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use amin_machine::billing::CgroupV2Filter;
use amin_machine::content::{register as register_content, BC_NS as CONTENT_BC_NS};
use amin_machine::map::{register as register_map, MAP_NS};
use amin_machine::schedule::{
    InProcessTransport, MeshSnapshot, Peer, PlacementFilter,
};
use amin_machine::ucc::register as register_ucc;
use amin_machine::{
    node, ChainContext, Filter, FilterArgs, Log, Machine, Node, Registry, RequestScope,
    SharedScope, Spec, SpecFilter, UiDialect, AMIN_NS,
};
use amin_sax::{Attributes, ContentHandler, SaxError};

const RAW_SPEC: &str =
    include_str!("../../../../perl-lib/Amin/Machine/machine_spec.xml");
const UCC_NS: &str = "http://projectamin.org/ns/ucc/1";
const SEC_NS: &str = "http://projectamin.org/ns/sec/1";
const BC_NS: &str = "http://projectamin.org/ns/bc/";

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

#[derive(Default)]
struct RecLog {
    infos: RefCell<Vec<String>>,
    errors: RefCell<Vec<String>>,
    halted: Cell<bool>,
}

impl Log for RecLog {
    fn info(&self, msg: &str) {
        self.infos.borrow_mut().push(msg.to_string());
    }
    fn error(&self, msg: &str) {
        self.errors.borrow_mut().push(msg.to_string());
    }
    fn halt(&self, _msg: &str) {
        self.halted.set(true);
    }
    fn halted(&self) -> bool {
        self.halted.get()
    }
}

struct RawFilter {
    class: String,
    attrs: BTreeMap<String, String>,
}

#[derive(Default)]
struct FilterCollector {
    current: Option<RawFilter>,
    filters: Vec<RawFilter>,
}

impl ContentHandler for FilterCollector {
    fn start_element(
        &mut self,
        _uri: &str,
        local: &str,
        _q: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        if local == "filter" {
            let class = atts.value_of_local("class").unwrap_or("").to_string();
            let mut attrs = BTreeMap::new();
            for i in 0..atts.length() {
                let k = atts.local_name(i);
                if k != "class" {
                    attrs.insert(k.to_string(), atts.value(i).to_string());
                }
            }
            self.current = Some(RawFilter { class, attrs });
        }
        Ok(())
    }

    fn end_element(&mut self, _uri: &str, local: &str, _q: &str) -> Result<(), SaxError> {
        if local == "filter" {
            if let Some(cur) = self.current.take() {
                self.filters.push(cur);
            }
        }
        Ok(())
    }
}

fn raw_filters() -> Vec<RawFilter> {
    let mut c = FilterCollector::default();
    amin_sax::parse(RAW_SPEC, &mut c).unwrap();
    c.filters
}

fn spec_for(classes: &[&str]) -> Spec {
    let filters: Vec<SpecFilter> = raw_filters()
        .into_iter()
        .filter(|r| classes.contains(&r.class.as_str()))
        .map(|r| {
            let mut meta = r.attrs;
            meta.remove("name");
            SpecFilter {
                class: r.class,
                meta,
            }
        })
        .collect();
    Spec {
        filters,
        ..Default::default()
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

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> &'a str {
    attrs
        .iter()
        .find(|(k, _)| k == name)
        .map_or("", |(_, v)| v.as_str())
}

fn find_start<'a>(
    ev: &'a [Ev],
    uri: &str,
    ln: &str,
    key: &str,
    value: &str,
) -> Option<&'a [(String, String)]> {
    ev.iter().find_map(|e| match e {
        Ev::Start {
            uri: u,
            ln: l,
            attrs,
        } if u == uri && l == ln && (key.is_empty() || attr(attrs, key) == value) => {
            Some(attrs.as_slice())
        }
        _ => None,
    })
}

fn has_start(ev: &[Ev], uri: &str, ln: &str, key: &str, value: &str) -> bool {
    find_start(ev, uri, ln, key, value).is_some()
}

fn run_spec(spec: Spec, reg_fn: fn(&mut Registry), xml: &str, mode: &str, seq: usize) -> Vec<Ev> {
    let mut reg = Registry::new();
    reg_fn(&mut reg);
    let reg = Rc::new(reg);
    let log = Rc::new(RecLog::default());
    let mut ctx = ChainContext::new(reg, mode, "tty");
    ctx.log = Some(log);
    ctx.strict_spec = true;
    ctx.scope.borrow_mut().seq = seq;
    let machine = Machine::new(spec);
    let events = Rc::new(RefCell::new(Vec::new()));
    let base = node(Rec {
        events: events.clone(),
    });
    machine.run(base, xml, &ctx).unwrap();
    let out = events.borrow().clone();
    out
}

// ── UCC ────────────────────────────────────────────────────────────────────

const UCC_CLASSES: &[&str] = &[
    "Amin::UCC::General",
    "Amin::UCC::Credit",
    "Amin::UCC::Sales",
    "Amin::UCC::Instruments",
    "Amin::UCC::Settlement",
];

fn run_ucc(inner: &str) -> Vec<Ev> {
    let xml = format!(
        r#"<amin:profile xmlns:amin="{AMIN_NS}" xmlns:ucc="{UCC_NS}">{inner}</amin:profile>"#
    );
    run_spec(spec_for(UCC_CLASSES), register_ucc, &xml, "render", 0)
}

#[test]
fn ucc_full_transaction_emits_form_contract_and_settlement() {
    let ev = run_ucc(
        r#"
        <ucc:transaction ucc:governing-law="UCC">
          <ucc:party>seller-co</ucc:party>
          <ucc:party>buyer-co</ucc:party>
          <ucc:subject>widget-lot-42</ucc:subject>
          <ucc:lc ucc:beneficiary="seller-co" ucc:expiry="2026-12-31"
                  ucc:documents="sale,instrument">
            <ucc:sale ucc:amount="1500.00">
              <ucc:goods>widget-42</ucc:goods>
              <ucc:price>1500.00</ucc:price>
              <ucc:delivery>shipment</ucc:delivery>
              <ucc:warranty>merchantability</ucc:warranty>
            </ucc:sale>
          </ucc:lc>
        </ucc:transaction>"#,
    );
    assert!(has_start(&ev, UCC_NS, "event", "kind", "transaction-formed"));
    let tf = find_start(&ev, UCC_NS, "event", "kind", "transaction-formed").unwrap();
    assert_eq!(attr(tf, "article"), "1");
    assert_eq!(attr(tf, "governing_law"), "UCC");
    assert_eq!(attr(tf, "parties"), "2");
    assert_eq!(attr(tf, "subjects"), "1");
    assert!(has_start(&ev, UCC_NS, "event", "kind", "lc-opened"));
    assert!(has_start(&ev, UCC_NS, "event", "kind", "contract-formed"));
    assert!(has_start(&ev, UCC_NS, "event", "kind", "risk-of-loss-passed"));
    assert!(has_start(&ev, UCC_NS, "result", "kind", "accepted"));
    let settle = find_start(&ev, UCC_NS, "settlement", "amount", "1500.00").unwrap();
    assert_eq!(attr(settle, "currency"), "USD");
    assert_eq!(attr(settle, "finality"), "irrevocable");
    assert_eq!(attr(settle, "kind"), "sale");
}

#[test]
fn ucc_malformed_transaction_fails_closed() {
    let ev = run_ucc(
        r#"
        <ucc:transaction ucc:governing-law="UCC">
          <ucc:party>sole-party</ucc:party>
        </ucc:transaction>"#,
    );
    assert!(has_start(&ev, UCC_NS, "result", "kind", "error"));
    let status = find_start(&ev, UCC_NS, "status", "rc", "-4096").unwrap();
    assert_eq!(attr(status, "exit_kind"), "ucc_form");
    assert!(!has_start(&ev, UCC_NS, "event", "kind", "transaction-formed"));
}

#[test]
fn ucc_credit_reports_discrepancy_for_unlisted_document() {
    let ev = run_ucc(
        r#"
        <ucc:transaction ucc:governing-law="UCC">
          <ucc:party>a</ucc:party>
          <ucc:party>b</ucc:party>
          <ucc:subject>x</ucc:subject>
          <ucc:lc ucc:beneficiary="a" ucc:expiry="2026-12-31"
                  ucc:documents="sale">
            <ucc:instrument ucc:kind="note" ucc:maker="a" ucc:payee="b" ucc:amount="10"/>
          </ucc:lc>
        </ucc:transaction>"#,
    );
    assert!(has_start(&ev, UCC_NS, "event", "kind", "lc-discrepancy"));
    let disc = find_start(&ev, UCC_NS, "event", "kind", "lc-discrepancy").unwrap();
    assert_eq!(attr(disc, "document"), "instrument");
    assert_eq!(attr(disc, "reason"), "not-in-conforming-documents");
}

#[test]
fn ucc_sales_rejects_unrecognized_warranty_term() {
    let ev = run_ucc(
        r#"
        <ucc:transaction ucc:governing-law="UCC">
          <ucc:party>a</ucc:party>
          <ucc:party>b</ucc:party>
          <ucc:subject>x</ucc:subject>
          <ucc:sale>
            <ucc:goods>g</ucc:goods>
            <ucc:price>1</ucc:price>
            <ucc:warranty>magic-guarantee</ucc:warranty>
          </ucc:sale>
        </ucc:transaction>"#,
    );
    assert!(has_start(&ev, UCC_NS, "result", "kind", "error"));
    let status = find_start(&ev, UCC_NS, "status", "exit_kind", "ucc_sale_term").unwrap();
    assert_eq!(attr(status, "rc"), "-4224");
    assert!(!has_start(&ev, UCC_NS, "event", "kind", "contract-formed"));
}

#[test]
fn ucc_instrument_without_signature_is_rejected() {
    let ev = run_ucc(
        r#"
        <ucc:transaction ucc:governing-law="UCC">
          <ucc:party>a</ucc:party>
          <ucc:party>b</ucc:party>
          <ucc:subject>x</ucc:subject>
          <ucc:instrument ucc:kind="check" ucc:maker="a" ucc:payee="b"
                          ucc:amount="42.50"/>
        </ucc:transaction>"#,
    );
    let status = find_start(&ev, UCC_NS, "status", "exit_kind", "ucc_bad_sig").unwrap();
    assert_eq!(attr(status, "rc"), "-4353");
    assert!(attr(status, "msg").contains("instrument is unsigned"));
    assert!(!has_start(&ev, UCC_NS, "event", "kind", "signature-verified"));
}

// ── Billing ────────────────────────────────────────────────────────────────

fn make_args(
    handler: Node,
    mode: &str,
    scope: &SharedScope,
    log: Option<Rc<dyn Log>>,
) -> FilterArgs {
    FilterArgs {
        handler: Some(handler),
        log,
        mode: mode.to_string(),
        name: None,
        element: None,
        render: None,
        proxy: None,
        grant: None,
        zcap_token: None,
        scope: Rc::clone(scope),
        trust_anchors: Vec::new(),
        cfg: BTreeMap::new(),
    }
}

#[test]
fn billing_emits_after_status_with_duration_fallback_and_tenant() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let rec = node(Rec {
        events: events.clone(),
    });
    let scope: SharedScope = Rc::new(RefCell::new(RequestScope {
        tenant_id: "t-test-0001".to_string(),
        ..RequestScope::default()
    }));
    let args = make_args(rec, "render", &scope, None);
    let head = node(CgroupV2Filter::new(&args));
    let xml = format!(
        r#"<r xmlns:amin="{AMIN_NS}">
          <amin:result kind="running">
            <amin:stream amin:channel="pid">999999</amin:stream>
          </amin:result>
          <amin:status amin:pid="999999" amin:duration="0.25"/>
        </r>"#
    );
    let ev = drive(&head, &xml, &events);
    let billing = find_start(&ev, AMIN_NS, "billing", "pid", "999999").unwrap();
    assert_eq!(attr(billing, "cpu_ms"), "250");
    assert_eq!(attr(billing, "rss_kb"), "0");
    assert_eq!(attr(billing, "egress_bytes"), "0");
    assert_eq!(attr(billing, "disk_rw_bytes"), "0");
    assert_eq!(attr(billing, "tenant_id"), "t-test-0001");
    let status_end = ev
        .iter()
        .position(|e| matches!(e, Ev::End { uri, ln } if uri == AMIN_NS && ln == "status"))
        .unwrap();
    let billing_at = ev
        .iter()
        .position(|e| matches!(e, Ev::Start { uri, ln, .. } if uri == AMIN_NS && ln == "billing"))
        .unwrap();
    assert!(billing_at > status_end, "billing must follow </status>");
}

#[test]
fn billing_without_pid_stream_emits_nothing() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let rec = node(Rec {
        events: events.clone(),
    });
    let scope: SharedScope = Rc::new(RefCell::new(RequestScope::default()));
    let args = make_args(rec, "render", &scope, None);
    let head = node(CgroupV2Filter::new(&args));
    let xml = format!(
        r#"<r xmlns:amin="{AMIN_NS}">
          <amin:status amin:pid="999999" amin:duration="0.25"/>
        </r>"#
    );
    let ev = drive(&head, &xml, &events);
    assert!(!has_start(&ev, AMIN_NS, "billing", "", ""));
}

// ── Content ────────────────────────────────────────────────────────────────

fn content_spec() -> Spec {
    spec_for(&["Amin::Content::Document"])
}

fn content_run(inner: &str, mode: &str, seq: usize) -> Vec<Ev> {
    let xml = format!(r#"<amin:profile xmlns:amin="{AMIN_NS}">{inner}</amin:profile>"#);
    run_spec(content_spec(), register_content, &xml, mode, seq)
}

fn doc_xml(root: &str, out: &str) -> String {
    format!(
        r#"<amin:document format="xlsx" title="Q3" root="{root}" out="{out}">
          <amin:style id="hdr" bold="1"/>
          <amin:sheet name="Revenue"><amin:row r="1">
            <amin:cell type="string" style="hdr">Region</amin:cell>
            <amin:cell type="number">42</amin:cell>
          </amin:row></amin:sheet>
        </amin:document>"#
    )
}

#[test]
fn content_render_emits_result_and_bc_object_without_writing() {
    let root = std::env::temp_dir().join(format!("amin-content-render-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let ev = content_run(&doc_xml(&root.display().to_string(), "out/q3.xlsx"), "render", 0);
    let res = find_start(&ev, AMIN_NS, "result", "kind", "document").unwrap();
    assert_eq!(attr(res, "format"), "xlsx");
    assert_eq!(
        attr(res, "mime"),
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    );
    let hash = attr(res, "hash").to_string();
    assert_eq!(hash.len(), 64);
    assert_eq!(attr(res, "sheets"), "1");
    assert_eq!(attr(res, "rows"), "1");
    assert_eq!(attr(res, "cells"), "2");
    let obj = find_start(&ev, CONTENT_BC_NS, "object", "kind", "document").unwrap();
    assert_eq!(attr(obj, "hash"), hash);
    assert_eq!(attr(obj, "path"), "out/q3.xlsx");
    // The synthetic <bc:object> carries its own xmlns:bc declaration.
    assert!(obj.iter().any(|(k, v)| k == "bc" && v == BC_NS));
    assert!(!root.join("out/q3.xlsx").exists(), "render must not write");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn content_run_writes_under_root_and_hashes_on_disk() {
    let root = std::env::temp_dir().join(format!("amin-content-run-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let root_s = root.display().to_string();
    let ev = content_run(&doc_xml(&root_s, "out/q3.xlsx"), "run", 1);
    let res = find_start(&ev, AMIN_NS, "result", "kind", "document").unwrap();
    let hash = attr(res, "hash").to_string();
    let disk = root.join("out/q3.xlsx");
    assert!(disk.is_file(), "run must materialise the file");
    let bytes = std::fs::read(&disk).unwrap();
    assert_eq!(blake3::hash(&bytes).to_hex().as_str(), hash);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn content_run_denies_traversal_symlink_escape_and_no_scope() {
    let root = std::env::temp_dir().join(format!("amin-content-deny-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let root_s = root.display().to_string();

    let ev = content_run(&doc_xml(&root_s, "../escaped.xlsx"), "run", 1);
    let res = find_start(&ev, AMIN_NS, "result", "kind", "error").unwrap();
    assert_eq!(attr(res, "exit_kind"), "content_path");
    assert_eq!(attr(res, "rc"), "-6202");
    assert!(!root.parent().unwrap().join("escaped.xlsx").exists());

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc", root.join("link")).unwrap();
        let ev = content_run(&doc_xml(&root_s, "link/amin-escape-test.xlsx"), "run", 1);
        let res = find_start(&ev, AMIN_NS, "result", "kind", "error").unwrap();
        assert_eq!(attr(res, "exit_kind"), "content_path");
        assert!(!std::path::Path::new("/etc/amin-escape-test.xlsx").exists());
    }

    let ev = content_run(&doc_xml(&root_s, "out/nozcap.xlsx"), "run", 0);
    let res = find_start(&ev, AMIN_NS, "result", "kind", "error").unwrap();
    assert_eq!(attr(res, "exit_kind"), "content_denied");
    assert_eq!(attr(res, "rc"), "-6202");
    assert!(!root.join("out/nozcap.xlsx").exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn content_rejects_unsupported_format_and_invalid_workbook() {
    let ev = content_run(
        r#"<amin:document format="pdf"><amin:sheet/></amin:document>"#,
        "render",
        0,
    );
    let err = find_start(&ev, AMIN_NS, "result", "kind", "error").unwrap();
    assert_eq!(attr(err, "exit_kind"), "content_format");
    assert_eq!(attr(err, "rc"), "-6201");

    let ev = content_run(
        r#"<amin:document><amin:sheet><amin:row>
             <amin:cell type="number">not-a-number</amin:cell>
           </amin:row></amin:sheet></amin:document>"#,
        "render",
        0,
    );
    let err = find_start(&ev, AMIN_NS, "result", "kind", "error").unwrap();
    assert_eq!(attr(err, "exit_kind"), "content_build");
    assert_eq!(attr(err, "rc"), "-6204");
    assert!(attr(err, "msg").contains("invalid number"));

    let ev = content_run(
        r#"<amin:document>
             <amin:sheet name="S"/><amin:sheet name="s"/>
           </amin:document>"#,
        "render",
        0,
    );
    let err = find_start(&ev, AMIN_NS, "result", "kind", "error").unwrap();
    assert_eq!(attr(err, "exit_kind"), "content_build");
    assert!(attr(err, "msg").contains("duplicate sheet name"));
}

#[test]
fn content_emits_one_artifact_per_sibling_document() {
    let ev = content_run(
        r#"<amin:document format="xlsx"><amin:sheet name="A">
             <amin:row><amin:cell>1</amin:cell></amin:row>
           </amin:sheet></amin:document>
           <amin:document format="xlsx"><amin:sheet name="B">
             <amin:row><amin:cell>2</amin:cell></amin:row>
           </amin:sheet></amin:document>"#,
        "render",
        0,
    );
    let hashes: Vec<String> = ev
        .iter()
        .filter_map(|e| match e {
            Ev::Start { uri, ln, attrs }
                if uri == AMIN_NS && ln == "result" && attr(attrs, "kind") == "document" =>
            {
                Some(attr(attrs, "hash").to_string())
            }
            _ => None,
        })
        .collect();
    assert_eq!(hashes.len(), 2);
    assert_ne!(hashes[0], hashes[1]);
}

#[test]
fn content_ignores_application_namespaced_document() {
    let app_ns = "https://apps.example.test/ns/doc/1";
    let ev = content_run(
        &format!(
            r#"<app:document xmlns:app="{app_ns}" app:format="acme">
                 <app:sheet name="App"/>
               </app:document>"#
        ),
        "render",
        0,
    );
    assert!(!has_start(&ev, AMIN_NS, "result", "", ""));
    assert!(ev.iter().any(|e| matches!(
        e,
        Ev::Start { uri, ln, .. } if uri == app_ns && ln == "document"
    )));
    let text: String = ev
        .iter()
        .filter_map(|e| match e {
            Ev::Text(t) => Some(t.as_str()),
            _ => None,
        })
        .collect();
    assert!(!text.contains("amin"));
}

// ── Map ────────────────────────────────────────────────────────────────────

fn map_spec() -> Spec {
    let mut spec = spec_for(&["Amin::Filter::Map::Topology"]);
    spec.map_dialects.insert(
        "svg".to_string(),
        UiDialect {
            class: "Amin::Map::Target::SVG".to_string(),
        },
    );
    spec.map_dialects.insert(
        "dot".to_string(),
        UiDialect {
            class: "Amin::Map::Target::DOT".to_string(),
        },
    );
    spec
}

fn map_xml() -> String {
    format!(
        r##"<amin:profile xmlns:amin="{AMIN_NS}" xmlns:map="{MAP_NS}">
          <map:region id="europe-west1" bg="#0a0f1c" accent="#00b4d8">
            <map:server id="prod-edge-01" flavor="c2.metal.24" location="eu-west-1a"/>
            <map:server id="prod-app-01" flavor="c3a.48vcpu" location="eu-west-1a"/>
            <map:link a="prod-edge-01" b="prod-app-01" cost="1" color="#00b4d8"/>
          </map:region>
        </amin:profile>"##
    )
}

fn run_map(map_out: &str) -> Vec<Ev> {
    let mut reg = Registry::new();
    register_map(&mut reg);
    let reg = Rc::new(reg);
    let log = Rc::new(RecLog::default());
    let mut ctx = ChainContext::new(reg, "render", "tty");
    ctx.log = Some(log);
    ctx.map_out = map_out.to_string();
    let machine = Machine::new(map_spec());
    let events = Rc::new(RefCell::new(Vec::new()));
    let base = node(Rec {
        events: events.clone(),
    });
    machine.run(base, &map_xml(), &ctx).unwrap();
    let out = events.borrow().clone();
    out
}

fn texts(ev: &[Ev]) -> String {
    ev.iter()
        .filter_map(|e| match e {
            Ev::Text(t) => Some(t.as_str()),
            _ => None,
        })
        .collect()
}

#[test]
fn map_xml_annotates_nodes_and_links() {
    let ev = run_map("xml");
    assert!(has_start(&ev, MAP_NS, "node", "id", "prod-edge-01"));
    assert!(has_start(&ev, MAP_NS, "node", "id", "prod-app-01"));
    let link = find_start(&ev, MAP_NS, "link", "a", "prod-edge-01").unwrap();
    assert_eq!(attr(link, "b"), "prod-app-01");
    assert_eq!(attr(link, "cost"), "1");
}

#[test]
fn map_dot_emits_digraph_on_map_dot_stream() {
    let ev = run_map("dot");
    let stream = find_start(&ev, AMIN_NS, "stream", "channel", "map-dot").unwrap();
    assert_eq!(attr(stream, "channel"), "map-dot");
    let body = element_text(&ev, AMIN_NS, "stream", "channel", "map-dot");
    assert!(body.starts_with("digraph amin_topology {"));
    assert!(body.contains(r#"subgraph cluster_europe_west1 {"#));
    assert!(body.contains(r#""prod-edge-01" -> "prod-app-01" [label="1""#));
}

#[test]
fn map_svg_emits_standalone_svg_document() {
    let ev = run_map("svg");
    let svg_ns = "http://www.w3.org/2000/svg";
    assert!(has_start(&ev, svg_ns, "svg", "role", "img"));
    assert!(has_start(&ev, svg_ns, "title", "", ""));
    let body = texts(&ev);
    assert!(body.contains("prod-edge-01"));
    assert!(body.contains("prod-app-01"));
}

// ── Schedule placement ─────────────────────────────────────────────────────

fn peer(id: u8, tier: &str, zone: &str, load_pct: i64) -> Peer {
    Peer {
        node_id: vec![id; 32],
        tier: tier.to_string(),
        zone: zone.to_string(),
        load_pct,
        free_mem_mb: 1_000_000,
        free_ssd_gb: 1_000,
        hot_refs: vec![vec![0u8; 32]; 4],
        free_vram_mb: 0,
        accelerator: 0,
        ai_tier: 0,
    }
}

fn placement_args(rec: Node, log: Option<Rc<dyn Log>>) -> FilterArgs {
    let scope: SharedScope = Rc::new(RefCell::new(RequestScope::default()));
    make_args(rec, "run", &scope, log)
}

#[test]
fn placement_local_wins_before_exec_and_preserves_attrs() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let rec = node(Rec {
        events: events.clone(),
    });
    let args = placement_args(rec, None);
    let snapshot = MeshSnapshot {
        local_node_id: vec![0x12; 32],
        peers: vec![
            peer(0xAA, "metal-32c", "local-zone", 50),
            peer(0xBB, "metal-32c", "local-zone", 90),
        ],
    };
    let local = peer(0x12, "metal-32c", "local-zone", 50);
    let filter = PlacementFilter::new(&args)
        .with_mesh_snapshot(snapshot)
        .with_local_peer(local);
    let head = node(filter);
    let xml = format!(
        r#"<r xmlns:amin="{AMIN_NS}" xmlns:amm="{AMIN_NS}">
          <amin:init xmlns:amin="{AMIN_NS}">
            <amin:exec amin:id="sp1" amin:name="prober" amin:tier="metal-32c"
                       amin:zone="local-zone" amin:redundancy="2">
              <amin:argv>/bin/echo</amin:argv>
              <amin:argv>HELLO_LOCAL_WIN_MARKER_XYZ</amin:argv>
            </amin:exec>
          </amin:init>
        </r>"#
    );
    let ev = drive(&head, &xml, &events);
    let placement = find_start(&ev, AMIN_NS, "placement", "decision", "local").unwrap();
    assert_eq!(attr(placement, "peer"), "local");
    assert_eq!(attr(placement, "seq"), "1");
    assert!(!attr(placement, "score").is_empty());
    let p_at = ev
        .iter()
        .position(|e| matches!(e, Ev::Start { uri, ln, .. } if uri == AMIN_NS && ln == "placement"))
        .unwrap();
    let e_at = ev
        .iter()
        .position(|e| matches!(e, Ev::Start { uri, ln, .. } if uri == AMIN_NS && ln == "exec"))
        .unwrap();
    assert!(p_at < e_at, "placement must precede exec");
    assert!(has_start(&ev, AMIN_NS, "exec", "id", "sp1"));
    assert!(texts(&ev).contains("HELLO_LOCAL_WIN_MARKER_XYZ"));
    assert_eq!(
        ev.iter()
            .filter(|e| matches!(e, Ev::Start { uri, ln, .. } if uri == AMIN_NS && ln == "placement"))
            .count(),
        1
    );
}

#[test]
fn placement_fails_closed_when_no_peer_is_eligible() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let rec = node(Rec {
        events: events.clone(),
    });
    let args = placement_args(rec, None);
    let snapshot = MeshSnapshot {
        local_node_id: vec![0x11; 32],
        peers: vec![
            peer(0xAA, "metal-32c", "failclosed-z", 10),
            peer(0xBB, "metal-32c", "failclosed-z", 20),
        ],
    };
    let local = peer(0x11, "metal-32c", "failclosed-z", 50);
    let tr = Rc::new(InProcessTransport::new());
    let filter = PlacementFilter::new(&args)
        .with_mesh_snapshot(snapshot)
        .with_local_peer(local)
        .with_transport(tr.clone());
    let head = node(filter);
    let xml = format!(
        r#"<r xmlns:amin="{AMIN_NS}">
          <amin:init xmlns:amin="{AMIN_NS}">
            <amin:exec amin:id="sp1" amin:name="ineligible" amin:tier="metal-96c"
                       amin:zone="failclosed-z" amin:redundancy="1">
              <amin:argv>/bin/echo</amin:argv>
              <amin:argv>FAIL_CLOSED_MUST_NOT_LEAK_T35_XYZ</amin:argv>
            </amin:exec>
          </amin:init>
        </r>"#
    );
    let ev = drive(&head, &xml, &events);
    assert_eq!(tr.dispatch_count(), 0, "fail-closed must not dispatch");
    assert!(has_start(&ev, AMIN_NS, "placement", "decision", "no_eligible"));
    let status = find_start(&ev, AMIN_NS, "status", "rc", "-6144").unwrap();
    assert_eq!(attr(status, "exit_kind"), "placement");
    assert_eq!(attr(status, "msg"), "no eligible peer");
    assert!(!has_start(&ev, AMIN_NS, "exec", "", ""));
    assert!(!texts(&ev).contains("FAIL_CLOSED_MUST_NOT_LEAK_T35_XYZ"));
}

#[test]
fn placement_remote_wins_and_clamps_redundancy_to_zcap() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let rec = node(Rec {
        events: events.clone(),
    });
    let scope: SharedScope = Rc::new(RefCell::new(RequestScope {
        max_redundancy: 2,
        ..RequestScope::default()
    }));
    let args = make_args(rec, "run", &scope, None);
    let snapshot = MeshSnapshot {
        local_node_id: vec![0x11; 32],
        peers: vec![
            peer(0xAA, "metal-32c", "z1", 10),
            peer(0xBB, "metal-32c", "z1", 20),
            peer(0xCC, "metal-32c", "z1", 30),
        ],
    };
    let local = peer(0x11, "metal-16c", "z1", 50);
    let tr = Rc::new(InProcessTransport::new());
    let filter = PlacementFilter::new(&args)
        .with_mesh_snapshot(snapshot)
        .with_local_peer(local)
        .with_transport(tr.clone());
    let head = node(filter);
    let xml = format!(
        r#"<r xmlns:amin="{AMIN_NS}">
          <amin:exec amin:id="sp2" amin:tier="metal-32c" amin:zone="z1"
                     amin:redundancy="5">
            <amin:argv>/bin/true</amin:argv>
          </amin:exec>
        </r>"#
    );
    let ev = drive(&head, &xml, &events);
    let expected_peer = "aa".repeat(32);
    let placement = find_start(&ev, AMIN_NS, "placement", "decision", "remote").unwrap();
    assert_eq!(attr(placement, "peer"), expected_peer);
    assert_eq!(attr(placement, "winner"), expected_peer);
    assert_eq!(attr(placement, "clamped_redundancy"), "2");
    assert_eq!(tr.dispatch_count(), 2, "zcap max_redundancy clamps fan-out");
    assert_eq!(tr.last_dispatched().len(), 2);
    assert_eq!(tr.last_dispatched()[0], vec![0xAA; 32]);
    assert!(has_start(&ev, AMIN_NS, "result", "kind", "running"));
    assert!(has_start(&ev, AMIN_NS, "status", "exit_kind", "ok"));
    assert!(texts(&ev).contains("hello "));
    // First winner cancels the losing handle.
    assert_eq!(tr.cancel_count(), 1);
}

#[test]
fn in_process_transport_dispatch_and_cancel_contract() {
    let tr = InProcessTransport::new();
    let ctx = amin_machine::schedule::DispatchContext::default();
    let peer_ids = vec![b"peer-a-001".to_vec()];
    let handles = tr.dispatch_spawn_remote(&peer_ids, b"<test bsax bytes here", &ctx);
    assert_eq!(handles.len(), 1);
    assert_eq!(tr.dispatch_count(), 1);
    assert_eq!(tr.last_dispatched(), peer_ids);
    let h = &handles[0];
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut buf = String::new();
    while std::time::Instant::now() <= deadline {
        if let Some(b) = h.poll_stream(8192) {
            if !b.is_empty() {
                buf.push_str(&String::from_utf8_lossy(&b));
                if buf.contains("exit_kind=\"ok\"") {
                    break;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(buf.contains("<amin:result"), "{buf}");
    assert!(buf.contains("kind=\"running\""), "{buf}");
    assert!(buf.contains("exit_kind=\"ok\""), "{buf}");
    assert!(buf.contains("peer=\"peer-a-001\""), "{buf}");

    let handles2 = tr.dispatch_spawn_remote(
        &[b"node-bbb".to_vec(), b"node-ccc".to_vec()],
        b"bsax",
        &ctx,
    );
    assert_eq!(handles2.len(), 2);
    assert_eq!(tr.dispatch_count(), 3);
    handles2[0].cancel();
    handles2[0].cancel();
    assert!(handles2[0].poll_stream(16).is_none());
    handles2[1].cancel();
    assert!(handles2[1].poll_stream(16).is_none());
}

fn element_text(ev: &[Ev], uri: &str, ln: &str, key: &str, value: &str) -> String {
    let mut out = String::new();
    let mut depth = 0usize;
    let mut started = false;
    for e in ev {
        match e {
            Ev::Start {
                uri: u,
                ln: l,
                attrs,
            } => {
                if started {
                    depth += 1;
                } else if u == uri
                    && l == ln
                    && (key.is_empty() || attr(attrs, key) == value)
                {
                    started = true;
                    depth = 1;
                }
            }
            Ev::End { .. } => {
                if started {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
            }
            Ev::Text(t) => {
                if started && depth == 1 {
                    out.push_str(t);
                }
            }
        }
    }
    out
}

fn target_tool(name: &str) -> Option<std::path::PathBuf> {
    let mut dir = std::env::current_exe().ok()?;
    dir.pop();
    if dir.ends_with("deps") {
        dir.pop();
    }
    let p = dir.join(name);
    if p.is_file() {
        Some(p)
    } else {
        None
    }
}

fn run_bin(
    bin: &std::path::Path,
    args: &[&str],
    stdin: Option<&[u8]>,
) -> (i32, String, String) {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn tool");
    if let Some(data) = stdin {
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(data)
            .expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait tool");
    (
        out.status.code().unwrap_or(127),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn crypto_run(
    classes: &[&str],
    cfg: &[(&str, &str)],
    xml: &str,
) -> (Vec<Ev>, Rc<RecLog>) {
    let mut spec = spec_for(classes);
    for f in &mut spec.filters {
        for (k, v) in cfg {
            f.meta.insert((*k).to_string(), (*v).to_string());
        }
    }
    let mut reg = Registry::new();
    amin_machine::crypto::register(&mut reg);
    let reg = Rc::new(reg);
    let log = Rc::new(RecLog::default());
    let mut ctx = ChainContext::new(reg, "render", "tty");
    ctx.log = Some(log.clone());
    let machine = Machine::new(spec);
    let events = Rc::new(RefCell::new(Vec::new()));
    let base = node(Rec {
        events: events.clone(),
    });
    machine.run(base, xml, &ctx).unwrap();
    let out = events.borrow().clone();
    (out, log)
}

// ── Cond::OS / ProfileValidator ────────────────────────────────────────────

fn test_host_tag() -> &'static str {
    if let Ok(env) = std::env::var("AMIN_OSTYPE") {
        match env.as_str() {
            "linux" => return "linux",
            "freebsd" => return "freebsd",
            "openbsd" => return "openbsd",
            "darwin" => return "darwin",
            "ios" => return "ios",
            "illumos" => return "illumos",
            "netbsd" => return "netbsd",
            "android" => return "android",
            _ => {}
        }
    }
    match std::env::consts::OS {
        "macos" => "darwin",
        "ios" => "ios",
        "android" => "android",
        "linux" => "linux",
        "freebsd" => "freebsd",
        "openbsd" => "openbsd",
        "netbsd" => "netbsd",
        "solaris" | "illumos" => "illumos",
        _ => "posix",
    }
}

#[test]
fn cond_os_passes_host_and_posix_drops_other_branches() {
    let host = test_host_tag();
    let non_host = ["linux", "freebsd", "openbsd", "darwin", "illumos", "netbsd"]
        .into_iter()
        .find(|t| *t != host)
        .unwrap();
    let xml = format!(
        r#"<amin:profile xmlns:amin="{AMIN_NS}">
          <amin:posix><child>POSIX_KEPT</child></amin:posix>
          <amin:{host}><child>HOST_KEPT</child></amin:{host}>
          <amin:{non_host}><child>OTHER_DROPPED</child></amin:{non_host}>
          <amin:{host}><amin:{non_host}><child>NESTED_DROPPED</child>
            </amin:{non_host}><kept>OUTER_KEPT</kept></amin:{host}>
        </amin:profile>"#
    );
    let ev = run_spec(
        spec_for(&["Amin::Cond::OS"]),
        amin_machine::cond::register,
        &xml,
        "render",
        0,
    );
    let body = texts(&ev);
    assert!(body.contains("POSIX_KEPT"), "{body}");
    assert!(body.contains("HOST_KEPT"), "{body}");
    assert!(body.contains("OUTER_KEPT"), "{body}");
    assert!(!body.contains("OTHER_DROPPED"), "{body}");
    assert!(!body.contains("NESTED_DROPPED"), "{body}");
    assert!(has_start(&ev, AMIN_NS, "posix", "", ""));
    assert!(has_start(&ev, AMIN_NS, host, "", ""));
    assert!(!has_start(&ev, AMIN_NS, non_host, "", ""));
}

fn stage_xml(orders: &[i64]) -> String {
    orders
        .iter()
        .map(|o| {
            format!(
                r#"<amin:stage amin:order="{o}" amin:name="s{o}"/>"#
            )
        })
        .collect::<Vec<_>>()
        .join("")
}

fn profile_run(inner: &str) -> Vec<Ev> {
    let xml = format!(
        r#"<amin:profile xmlns:amin="{AMIN_NS}" amin:kind="metal-init-profile">{inner}</amin:profile>"#
    );
    run_spec(
        spec_for(&["Amin::Filter::Init::ProfileValidator"]),
        amin_machine::profile::register,
        &xml,
        "render",
        0,
    )
}

#[test]
fn profile_validator_rejects_missing_stage_and_drops_data_plane() {
    let spawn = r#"<amin:spawn amin:name="bad"><amin:command name="echo">
        <amin:value>MUST_NOT_RUN_PROFILE_XYZ</amin:value>
      </amin:command></amin:spawn>"#;
    let ev = profile_run(&format!("{}{spawn}", stage_xml(&[1, 2, 4, 5, 6])));
    let status = find_start(&ev, AMIN_NS, "status", "exit_kind", "init_profile_malformed")
        .expect("malformed status");
    assert_eq!(attr(status, "rc"), "2");
    assert!(attr(status, "detail").contains("missing stages: order=3"));
    assert!(!texts(&ev).contains("MUST_NOT_RUN_PROFILE_XYZ"));
    assert!(!has_start(&ev, AMIN_NS, "spawn", "", ""));
}

#[test]
fn profile_validator_end_document_catches_incomplete_stages() {
    let ev = profile_run(&stage_xml(&[1, 2, 3, 4, 5]));
    let status = find_start(&ev, AMIN_NS, "status", "exit_kind", "init_profile_malformed")
        .expect("end_document malformed status");
    assert_eq!(attr(status, "rc"), "2");
    assert!(attr(status, "detail").contains("missing stages: order=6"));
}

#[test]
fn profile_validator_accepts_complete_stages_and_forwards_spawn() {
    let spawn = r#"<amin:spawn amin:name="ok-shrink">
        <amin:command name="echo"><amin:value>VALID_PROFILE_RUNS_XYZ</amin:value></amin:command>
      </amin:spawn>"#;
    let ev = profile_run(&format!("{}{spawn}", stage_xml(&[1, 2, 3, 4, 5, 6])));
    assert!(!has_start(
        &ev,
        AMIN_NS,
        "status",
        "exit_kind",
        "init_profile_malformed"
    ));
    assert!(has_start(&ev, AMIN_NS, "spawn", "name", "ok-shrink"));
    assert!(texts(&ev).contains("VALID_PROFILE_RUNS_XYZ"));
}

fn perl_filter_runtime_available() -> bool {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let perl_lib = root.join("perl-lib");
    let local_lib = root.join("local/lib/perl5");
    std::process::Command::new("perl")
        .env_remove("PERL5OPT")
        .arg("-I")
        .arg(&perl_lib)
        .arg("-I")
        .arg(&local_lib)
        .args(["-e", "use v5.38; require XML::SAX::Base; require JSON::PP; 1"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
fn perl_bridge_runs_a_selected_perl_filter_class() {
    if !perl_filter_runtime_available() {
        eprintln!("skipping: perl 5.38 + XML::SAX::Base unavailable");
        return;
    }
    let spec = spec_for(&["Amin::Filter::Init::ProfileValidator"]);
    let mut reg = Registry::new();
    amin_machine::profile::register(&mut reg);
    reg.register_perl_bridge("Amin::Filter::Init::ProfileValidator", None);
    let reg = Rc::new(reg);
    let log = Rc::new(RecLog::default());
    let mut ctx = ChainContext::new(reg, "render", "tty");
    ctx.log = Some(log.clone());
    let events = Rc::new(RefCell::new(Vec::new()));
    let base = node(Rec {
        events: events.clone(),
    });
    let spawn = r#"<amin:spawn amin:name="bad"><amin:command name="echo">
        <amin:value>BRIDGE_MUST_NOT_RUN</amin:value>
      </amin:command></amin:spawn>"#;
    let xml = format!(
        r#"<amin:profile xmlns:amin="{AMIN_NS}" amin:kind="metal-init-profile">{}{spawn}</amin:profile>"#,
        stage_xml(&[1, 2, 4, 5, 6])
    );
    Machine::new(spec)
        .run(base, &xml, &ctx)
        .expect("bridge run");
    let ev = events.borrow().clone();
    let status = find_start(&ev, AMIN_NS, "status", "exit_kind", "init_profile_malformed")
        .expect("Perl ProfileValidator must reject the missing stage");
    assert_eq!(attr(status, "rc"), "2");
    assert!(attr(status, "detail").contains("missing stages: order=3"));
    assert!(!texts(&ev).contains("BRIDGE_MUST_NOT_RUN"));
}

#[test]
fn perl_bridge_matches_command_verbs_and_forwards_text() {
    if !perl_filter_runtime_available() {
        eprintln!("skipping: perl 5.38 + XML::SAX::Base unavailable");
        return;
    }
    let spec = spec_for(&["Amin::Command::Echo"]);
    let mut reg = Registry::new();
    reg.register_perl_bridge("Amin::Command::Echo", Some("echo"));
    let reg = Rc::new(reg);
    let log = Rc::new(RecLog::default());
    let mut ctx = ChainContext::new(reg, "render", "tty");
    ctx.log = Some(log);
    let events = Rc::new(RefCell::new(Vec::new()));
    let base = node(Rec {
        events: events.clone(),
    });
    let xml = format!(
        r#"<amin:profile xmlns:amin="{AMIN_NS}"><amin:command name="echo">
            <amin:param name="text">hi there</amin:param>
        </amin:command></amin:profile>"#
    );
    Machine::new(spec)
        .run(base, &xml, &ctx)
        .expect("bridged command run");
    let ev = events.borrow().clone();
    assert!(
        has_start(&ev, AMIN_NS, "stream", "channel", "argv"),
        "bridged Perl command must emit its argv stream: {:?}",
        texts(&ev)
    );
    assert!(
        texts(&ev).contains("echo hi there")
            || texts(&ev).contains("echo")
            || ev.iter().any(|e| matches!(e, Ev::Text(t) if t.contains("hi there"))),
        "bridged command text should reach the output: {:?}",
        texts(&ev)
    );
}

#[test]
fn perl_bridge_fails_closed_when_class_cannot_load() {
    if !perl_filter_runtime_available() {
        eprintln!("skipping: perl 5.38 + XML::SAX::Base unavailable");
        return;
    }
    let class = "Amin::No::SuchFilter";
    let spec = Spec {
        filters: vec![SpecFilter {
            class: class.to_string(),
            meta: BTreeMap::new(),
        }],
        ..Default::default()
    };
    let mut reg = Registry::new();
    reg.register_perl_bridge(class, None);
    let reg = Rc::new(reg);
    let ctx = ChainContext::new(reg, "render", "tty");
    let events = Rc::new(RefCell::new(Vec::new()));
    let base = node(Rec { events });
    let xml = format!(r#"<amin:profile xmlns:amin="{AMIN_NS}"/>"#);
    let err = Machine::new(spec)
        .run(base, &xml, &ctx)
        .expect_err("missing Perl class must fail the run");
    let msg = err.to_string();
    assert!(msg.contains("perl filter bridge"), "{msg}");
    assert!(msg.contains(class), "{msg}");
    assert!(msg.contains("cannot load"), "{msg}");
}

// ── Fabric / Sandbox ───────────────────────────────────────────────────────

#[test]
fn fabric_emits_scope_and_lb_netpolicy_deltas() {
    amin_machine::fabric::reset();
    let events = Rc::new(RefCell::new(Vec::new()));
    let rec = node(Rec {
        events: events.clone(),
    });
    let scope: SharedScope = Rc::new(RefCell::new(RequestScope::default()));
    let args = make_args(rec, "render", &scope, None);
    let head = node(amin_machine::fabric::FabricFilter::new(&args));
    let xml = format!(
        r#"<amin:profile xmlns:amin="{AMIN_NS}">
          <amin:net amin:vpc="prod" amin:subnet="10.23.42.0/24"
                    amin:mode="isolated" amin:gateway="10.23.42.1">
            <amin:spawn amin:id="s1"/>
            <amin:lb amin:vip="10.55.0.100:8080" amin:backends="b-1=10.1:80,b-2=10.2:80"
                      amin:policy="p2c_ewma" amin:hc="GET /health"
                      amin:backend_drain="b-2"/>
            <amin:netpolicy amin:from="vpc=prod,subnet=10.23.42.0/24"
                            amin:to="vpc=mgmt,subnet=10.99.1.0/24" amin:allow="NONE"/>
          </amin:net>
        </amin:profile>"#
    );
    let ev = drive(&head, &xml, &events);
    let open = find_start(&ev, AMIN_NS, "net", "op", "open_scope").unwrap();
    assert_eq!(attr(open, "vpc"), "prod");
    assert_eq!(attr(open, "subnet"), "10.23.42.0/24");
    assert_eq!(attr(open, "mode"), "isolated");
    assert_eq!(attr(open, "scope_id"), "1");
    let close = find_start(&ev, AMIN_NS, "net", "op", "close_scope").unwrap();
    assert_eq!(attr(close, "scope_id"), "1");
    assert_eq!(attr(close, "vpc"), "prod");
    assert_eq!(attr(close, "mode"), "isolated");
    let lb = find_start(&ev, AMIN_NS, "lb", "op", "init").unwrap();
    assert_eq!(attr(lb, "vip"), "10.55.0.100:8080");
    assert_eq!(attr(lb, "policy"), "p2c_ewma");
    assert_eq!(attr(lb, "hc"), "GET /health");
    let drain = find_start(&ev, AMIN_NS, "lb", "op", "drain_backend").unwrap();
    assert_eq!(attr(drain, "backend_drain"), "b-2");
    let np = find_start(&ev, AMIN_NS, "netpolicy", "op", "add_rule").unwrap();
    assert_eq!(attr(np, "from"), "vpc=prod,subnet=10.23.42.0/24");
    assert_eq!(attr(np, "to"), "vpc=mgmt,subnet=10.99.1.0/24");
    assert_eq!(attr(np, "allow"), "NONE");
    // The original elements are forwarded unchanged alongside the deltas.
    assert!(ev.iter().any(|e| matches!(
        e,
        Ev::Start { uri, ln, attrs } if uri == AMIN_NS && ln == "net"
            && attr(attrs, "op").is_empty() && attr(attrs, "vpc") == "prod"
    )));
    assert!(ev.iter().any(|e| matches!(
        e,
        Ev::Start { uri, ln, attrs } if uri == AMIN_NS && ln == "lb"
            && attr(attrs, "op").is_empty() && attr(attrs, "vip") == "10.55.0.100:8080"
    )));
    assert!(has_start(&ev, AMIN_NS, "spawn", "id", "s1"));
    assert!(amin_machine::fabric::current_scope_attrs().is_none());
}

#[test]
fn fabric_manifest_allocates_ips_per_scope() {
    amin_machine::fabric::reset();
    let mut scope = BTreeMap::new();
    scope.insert("mode".to_string(), "isolated".to_string());
    scope.insert("vpc".to_string(), "prod".to_string());
    scope.insert("subnet".to_string(), "10.23.42.0/24".to_string());
    scope.insert("gateway".to_string(), "10.23.42.1".to_string());
    let sid = amin_machine::fabric::begin_scope_map(scope.clone());
    let m1 = amin_machine::fabric::manifest_for_net(Some(&scope), Some(sid)).unwrap();
    let m2 = amin_machine::fabric::manifest_for_net(Some(&scope), Some(sid)).unwrap();
    assert_eq!(m1.get("eth0_ip").map(String::as_str), Some("10.23.42.2"));
    assert_eq!(m2.get("eth0_ip").map(String::as_str), Some("10.23.42.3"));
    assert_eq!(m1.get("gateway").map(String::as_str), Some("10.23.42.1"));
    assert_eq!(m1.get("mode").map(String::as_str), Some("isolated"));
    assert!(m1
        .get("veth_host")
        .map(String::as_str)
        .unwrap_or("")
        .starts_with("vf"));
    amin_machine::fabric::end_scope(Some(sid));
    assert!(amin_machine::fabric::current_scope_attrs().is_none());
    let host = BTreeMap::from([("mode".to_string(), "host".to_string())]);
    assert!(amin_machine::fabric::manifest_for_net(Some(&host), Some(1)).is_none());
}

#[test]
fn sandbox_scope_authority_helpers_and_manifest() {
    amin_machine::sandbox::reset();
    let mut scope = BTreeMap::new();
    scope.insert("landlock_ro".to_string(), "/usr:/etc".to_string());
    scope.insert("landlock_rw".to_string(), "/tmp/work".to_string());
    scope.insert("cpu_max".to_string(), "1.5".to_string());
    scope.insert("pids_max".to_string(), "1024".to_string());
    scope.insert("memory_max".to_string(), "128m".to_string());
    let id = amin_machine::sandbox::begin_scope_map(scope.clone());
    assert!(amin_machine::sandbox::current_scope_attrs().is_some());
    assert_eq!(amin_machine::sandbox::current_scope_id(), Some(id));
    assert!(amin_machine::sandbox::fs_allowed_path("/usr/bin/echo", &scope, "ro"));
    assert!(amin_machine::sandbox::fs_allowed_path("/tmp/work/out", &scope, "rw"));
    assert!(!amin_machine::sandbox::fs_allowed_path("/usr2/bin/echo", &scope, "ro"));
    assert!(!amin_machine::sandbox::fs_allowed_path("/var/log/x", &scope, "any"));
    let ok = amin_machine::sandbox::check_command(
        &["/usr/bin/echo".to_string(), "hi".to_string()],
        Some("/tmp/work"),
    );
    assert_eq!(ok, (true, None));
    let (allowed, msg) = amin_machine::sandbox::check_command(
        &["/opt/bad/bin/x".to_string()],
        None,
    );
    assert!(!allowed);
    assert!(msg.unwrap_or_default().contains("not in landlock ro/rw prefixes"));
    let (allowed, msg) = amin_machine::sandbox::check_command(&[], Some("/var"));
    assert!(!allowed);
    assert!(msg.unwrap_or_default().contains("dir=/var not in landlock allowlist"));

    let mut extra = amin_machine::sandbox::SandboxExtra::default();
    extra.cwd = Some("/tmp/work".to_string());
    extra.env = Some(BTreeMap::from([("A".to_string(), "1".to_string())]));
    extra.net = Some(BTreeMap::from([
        ("mode".to_string(), "isolated".to_string()),
        ("vpc".to_string(), "prod".to_string()),
        ("ignored".to_string(), "x".to_string()),
    ]));
    let manifest = amin_machine::sandbox::build_manifest(
        &scope,
        &["/usr/bin/echo".to_string(), "hi".to_string()],
        &extra,
    );
    assert_eq!(manifest["pids_max"].as_u64(), Some(1024));
    assert_eq!(manifest["cpu_max"].as_str(), Some("1.5"));
    assert_eq!(manifest["memory_max"].as_str(), Some("128m"));
    assert_eq!(manifest["landlock_ro"], serde_json::json!(["/usr", "/etc"]));
    assert_eq!(manifest["landlock_rw"], serde_json::json!(["/tmp/work"]));
    assert_eq!(manifest["argv"], serde_json::json!(["/usr/bin/echo", "hi"]));
    assert_eq!(manifest["cwd"].as_str(), Some("/tmp/work"));
    assert_eq!(manifest["env"]["A"].as_str(), Some("1"));
    assert_eq!(manifest["net"]["vpc"].as_str(), Some("prod"));
    assert!(manifest["net"].get("ignored").is_none());
    assert!(manifest["sb_name"].as_str().unwrap_or("").starts_with("sb-"));

    let encoded = amin_machine::sandbox::encode_sandbox_stdin(&manifest).unwrap();
    let len = u32::from_le_bytes(encoded[..4].try_into().unwrap()) as usize;
    assert_eq!(len, encoded.len() - 4);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&encoded[4..]).unwrap(),
        manifest
    );

    assert!(amin_machine::sandbox::end_scope(Some(id)));
    assert!(amin_machine::sandbox::current_scope_attrs().is_none());
    assert_eq!(
        amin_machine::sandbox::check_command(&["/opt/anything/x".to_string()], Some("/var")),
        (true, None)
    );
}

// ── Registry coverage over the shared machine spec ─────────────────────────

#[test]
fn registry_covers_every_non_proxy_shared_spec_filter() {
    let reg = Registry::with_all();
    for f in raw_filters() {
        if f.class.starts_with("Amin::Proxy::") {
            continue;
        }
        assert!(reg.has(&f.class), "{} is not registered", f.class);
    }
}

fn shared_spec_minus_proxy() -> Spec {
    let filters: Vec<SpecFilter> = raw_filters()
        .into_iter()
        .filter(|r| !r.class.starts_with("Amin::Proxy::"))
        .map(|r| {
            let mut meta = r.attrs;
            meta.remove("name");
            SpecFilter {
                class: r.class,
                meta,
            }
        })
        .collect();
    Spec {
        filters,
        ..Default::default()
    }
}

#[test]
fn full_shared_spec_minus_proxy_builds_a_strict_chain() {
    let spec = shared_spec_minus_proxy();
    let reg = Rc::new(Registry::with_all());
    let ctx = ChainContext::new(reg, "render", "tty");
    let events = Rc::new(RefCell::new(Vec::new()));
    let base = node(Rec {
        events,
    });
    let head = amin_machine::build_chain(base, &ctx, &spec)
        .expect("strict chain over the shared spec must compose");
    // Drop the composed chain.
    let _ = head;
}

#[test]
fn shared_spec_runs_a_profile_end_to_end_without_perl() {
    let spec = shared_spec_minus_proxy();
    let reg = Rc::new(Registry::with_all());
    let log = Rc::new(RecLog::default());
    let mut ctx = ChainContext::new(reg, "render", "tty");
    ctx.log = Some(log.clone());
    let events = Rc::new(RefCell::new(Vec::new()));
    let base = node(Rec {
        events: events.clone(),
    });
    let xml = format!(
        r#"<amin:profile xmlns:amin="{AMIN_NS}" amin:kind="metal-init-profile">
            <amin:stage amin:order="1" amin:name="hwcheck"/>
            <amin:stage amin:order="2" amin:name="fw-update"/>
            <amin:stage amin:order="3" amin:name="storage-init"/>
            <amin:stage amin:order="4" amin:name="mesh-join"/>
            <amin:stage amin:order="5" amin:name="supervisor"/>
            <amin:stage amin:order="6" amin:name="workload-ready"/>
            <amin:command name="echo">
                <amin:param name="text">hello shared spec</amin:param>
            </amin:command>
        </amin:profile>"#
    );
    Machine::new(spec)
        .run(base, &xml, &ctx)
        .expect("shared spec profile must run without Perl");
    let ev = events.borrow().clone();
    assert!(
        find_start(&ev, AMIN_NS, "status", "exit_kind", "init_profile_malformed").is_none(),
        "valid profile must not be rejected"
    );
    assert!(
        find_start(&ev, AMIN_NS, "stream", "channel", "argv").is_some(),
        "the echo command must reach its argv stream"
    );
    assert!(
        ev.iter().any(|e| matches!(e, Ev::Text(t) if t.contains("echo") && t.contains("hello shared spec"))),
        "echo argv should carry the command text: {:?}",
        texts(&ev)
    );
    assert!(
        log.errors.borrow().is_empty(),
        "unexpected errors: {:?}",
        log.errors.borrow()
    );
}

// ── Crypto / Storage toolchain-free failure paths ──────────────────────────

fn pass_through(events: Rc<RefCell<Vec<Ev>>>, log: Rc<RecLog>) -> FilterArgs {
    let rec = node(Rec { events });
    FilterArgs {
        handler: Some(rec),
        log: Some(log),
        mode: "render".to_string(),
        name: None,
        element: None,
        render: None,
        proxy: None,
        grant: None,
        zcap_token: None,
        scope: Rc::new(RefCell::new(RequestScope::default())),
        trust_anchors: Vec::new(),
        cfg: BTreeMap::new(),
    }
}

#[test]
fn crypto_prekey_without_session_is_fail_closed() {
    let xml = format!(
        r#"<amin:profile xmlns:amin="{AMIN_NS}" xmlns:sec="{SEC_NS}">
          <sec:bundle>BUNDLE</sec:bundle>
        </amin:profile>"#
    );
    let reg_events = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::new(RecLog::default());
    let mut reg = Registry::new();
    amin_machine::crypto::register(&mut reg);
    let reg = Rc::new(reg);
    let mut ctx = ChainContext::new(reg, "render", "tty");
    ctx.log = Some(log.clone());
    let machine = Machine::new(spec_for(&["Amin::Filter::Crypto::Prekey"]));
    let base = node(Rec {
        events: reg_events.clone(),
    });
    machine.run(base, &xml, &ctx).unwrap();
    let ev = reg_events.borrow().clone();
    assert!(!has_start(&ev, SEC_NS, "prekey", "", ""));
    assert!(log.errors.borrow().iter().any(|m| m.contains("no session")));
}

#[test]
fn storage_bitcache_hash_object_without_tool_logs_failure() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::new(RecLog::default());
    let mut args = pass_through(events.clone(), log.clone());
    args.cfg.insert(
        "bctool_path".to_string(),
        "/nonexistent/amin-bctool-test".to_string(),
    );
    let head = node(amin_machine::storage::BitcacheFilter::new(&args));
    let hash = "a".repeat(64);
    let xml = format!(
        r#"<r xmlns:bc="{BC_NS}">
          <bc:object bc:hash="{hash}"/>
        </r>"#
    );
    let ev = drive(&head, &xml, &events);
    // The object is forwarded with its hash; hydration failure logs, no stream.
    assert!(has_start(&ev, BC_NS, "object", "hash", &hash));
    assert!(!has_start(&ev, AMIN_NS, "stream", "channel", "bc-object"));
    assert!(log.errors.borrow().iter().any(|m| m.contains("bctool")));
}

#[test]
fn storage_bitcache_put_without_tool_is_dropped() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::new(RecLog::default());
    let mut args = pass_through(events.clone(), log.clone());
    args.cfg.insert(
        "bctool_path".to_string(),
        "/nonexistent/amin-bctool-test".to_string(),
    );
    let head = node(amin_machine::storage::BitcacheFilter::new(&args));
    let xml = format!(
        r#"<r xmlns:bc="{BC_NS}">
          <bc:object>payload</bc:object>
        </r>"#
    );
    let ev = drive(&head, &xml, &events);
    assert!(!has_start(&ev, BC_NS, "object", "", ""));
    assert!(log.errors.borrow().iter().any(|m| m.contains("bctool")));
}

#[test]
fn storage_bitcache_put_then_hydrate_with_tool() {
    let Some(bctool) = target_tool("bctool") else {
        return;
    };
    let dir = std::env::temp_dir().join(format!("amin-bc-rt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let slab = dir.join("test.slab").display().to_string();
    let bctool_s = bctool.display().to_string();

    let events = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::new(RecLog::default());
    let mut args = pass_through(events.clone(), log.clone());
    args.cfg.insert("bctool_path".to_string(), bctool_s.clone());
    args.cfg.insert("slab_path".to_string(), slab.clone());
    let head = node(amin_machine::storage::BitcacheFilter::new(&args));
    let xml = format!(
        r#"<r xmlns:bc="{BC_NS}"><bc:object>hello bitcache</bc:object></r>"#
    );
    let ev = drive(&head, &xml, &events);
    let obj = find_start(&ev, BC_NS, "object", "", "").unwrap();
    let hash = attr(obj, "hash").to_string();
    assert_eq!(hash.len(), 64);
    assert_eq!(attr(obj, "size"), "14");
    assert_eq!(
        hash,
        blake3::hash(b"hello bitcache").to_hex().as_str()
    );
    assert!(log.errors.borrow().is_empty(), "{:?}", log.errors.borrow());

    let events2 = Rc::new(RefCell::new(Vec::new()));
    let log2 = Rc::new(RecLog::default());
    let mut args2 = pass_through(events2.clone(), log2.clone());
    args2.cfg.insert("bctool_path".to_string(), bctool_s);
    args2.cfg.insert("slab_path".to_string(), slab);
    let head2 = node(amin_machine::storage::BitcacheFilter::new(&args2));
    let xml2 = format!(
        r#"<r xmlns:bc="{BC_NS}"><bc:object bc:hash="{hash}"/></r>"#
    );
    let ev2 = drive(&head2, &xml2, &events2);
    assert!(log2.errors.borrow().is_empty(), "{:?}", log2.errors.borrow());
    assert!(has_start(&ev2, BC_NS, "object", "hash", &hash));
    let stream = find_start(&ev2, AMIN_NS, "stream", "channel", "bc-object").unwrap();
    assert_eq!(attr(stream, "channel"), "bc-object");
    assert_eq!(
        element_text(&ev2, AMIN_NS, "stream", "channel", "bc-object"),
        "hello bitcache"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn crypto_pqxdh_ratchet_roundtrip_with_tool() {
    let Some(rctool) = target_tool("rctool") else {
        return;
    };
    let dir = std::env::temp_dir().join(format!("amin-sec-rt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |name: &str| dir.join(name).display().to_string();
    let (bob_sk, bob_prekeys, alice_id_dh) = (p("bob.sk"), p("bob.prekeys"), p("alice.id_dh"));
    let (alice_state, bob_state, bob_bad) = (p("alice.state"), p("bob.state"), p("bob.bad.state"));

    assert_eq!(
        run_bin(&rctool, &["genkey", "--sk", bob_sk.as_str()], None).0,
        0
    );
    let (rc, bundle, err) = run_bin(
        &rctool,
        &[
            "prekey-gen",
            "--sk",
            bob_sk.as_str(),
            "--prekeys",
            bob_prekeys.as_str(),
            "--id",
            "1",
            "--otp",
        ],
        None,
    );
    assert_eq!(rc, 0, "{err}");
    assert!(!bundle.trim().is_empty());
    assert_eq!(
        run_bin(&rctool, &["dh-gen", "--path", alice_id_dh.as_str()], None).0,
        0
    );

    let rctool_s = rctool.display().to_string();

    // A: initiator prekey: sec:bundle -> sec:prekey
    let xml = format!(
        r#"<amin:profile xmlns:amin="{AMIN_NS}" xmlns:sec="{SEC_NS}">
          <sec:bundle sec:session="{s}">{b}</sec:bundle>
        </amin:profile>"#,
        s = xml_escape(&alice_state),
        b = xml_escape(&bundle)
    );
    let (ev, log) = crypto_run(
        &["Amin::Filter::Crypto::Prekey"],
        &[
            ("rctool_path", &rctool_s),
            ("id_dh_path", &alice_id_dh),
        ],
        &xml,
    );
    assert!(log.errors.borrow().is_empty(), "{:?}", log.errors.borrow());
    assert!(!has_start(&ev, SEC_NS, "bundle", "", ""));
    let pk = find_start(&ev, SEC_NS, "prekey", "", "").unwrap();
    assert_eq!(attr(pk, "prekey_id"), "1");
    assert_eq!(attr(pk, "used_one_time_prekey"), "1");
    assert!(!attr(pk, "ephemeral").is_empty());
    let identity_dh = attr(pk, "identity_dh").to_string();
    let ephemeral = attr(pk, "ephemeral").to_string();
    assert_eq!(attr(pk, "session"), alice_state);
    let pq_ct = element_text(&ev, SEC_NS, "prekey", "", "");
    assert!(!pq_ct.is_empty());
    assert!(std::path::Path::new(&alice_state).is_file());

    // B: responder prekey: sec:prekey -> sec:session
    let xml = format!(
        r#"<amin:profile xmlns:amin="{AMIN_NS}" xmlns:sec="{SEC_NS}">
          <sec:prekey sec:session="{s}" sec:identity_dh="{i}" sec:ephemeral="{e}"
                      sec:prekey_id="1" sec:used_one_time_prekey="1">{c}</sec:prekey>
        </amin:profile>"#,
        s = xml_escape(&bob_state),
        i = xml_escape(&identity_dh),
        e = xml_escape(&ephemeral),
        c = xml_escape(&pq_ct)
    );
    let (ev, log) = crypto_run(
        &["Amin::Filter::Crypto::Prekey"],
        &[
            ("rctool_path", &rctool_s),
            ("prekeys_path", &bob_prekeys),
        ],
        &xml,
    );
    assert!(log.errors.borrow().is_empty(), "{:?}", log.errors.borrow());
    assert!(!has_start(&ev, SEC_NS, "prekey", "", ""));
    let sess = find_start(&ev, SEC_NS, "session", "", "").unwrap();
    assert_eq!(attr(sess, "session"), bob_state);
    assert_eq!(element_text(&ev, SEC_NS, "session", "", ""), "");
    assert!(std::path::Path::new(&bob_state).is_file());

    // C: seal plaintext with Alice's session
    let plain = "the quick brown fox jumps over the lazy dog";
    let xml = format!(
        r#"<amin:profile xmlns:amin="{AMIN_NS}" xmlns:sec="{SEC_NS}">
          <sec:seal sec:session="{s}" sec:ad="room:1">{t}</sec:seal>
        </amin:profile>"#,
        s = xml_escape(&alice_state),
        t = xml_escape(plain)
    );
    let (ev, log) = crypto_run(
        &["Amin::Filter::Crypto::RatchetSeal"],
        &[("rctool_path", &rctool_s)],
        &xml,
    );
    assert!(log.errors.borrow().is_empty(), "{:?}", log.errors.borrow());
    assert!(!has_start(&ev, SEC_NS, "seal", "", ""));
    let sealed = find_start(&ev, SEC_NS, "sealed", "", "").unwrap();
    let ratchet = attr(sealed, "ratchet").to_string();
    let prev_count = attr(sealed, "prev_count").to_string();
    let msg_index = attr(sealed, "msg_index").to_string();
    assert!(!ratchet.is_empty());
    assert!(prev_count.bytes().all(|b| b.is_ascii_digit()));
    assert!(msg_index.bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(attr(sealed, "ad"), "room:1");
    let ct = element_text(&ev, SEC_NS, "sealed", "", "");
    assert!(!ct.is_empty());
    assert!(ct.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    assert!(!ct.contains("quick"));

    // D0: tampered ciphertext against a copy of Bob's state fails closed.
    std::fs::copy(&bob_state, &bob_bad).unwrap();
    let mut tampered = ct.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == '0' { '1' } else { '0' });
    let xml = format!(
        r#"<amin:profile xmlns:amin="{AMIN_NS}" xmlns:sec="{SEC_NS}">
          <sec:sealed sec:session="{s}" sec:ratchet="{r}" sec:prev_count="{p}"
                      sec:msg_index="{n}" sec:ad="room:1">{c}</sec:sealed>
        </amin:profile>"#,
        s = xml_escape(&bob_bad),
        r = xml_escape(&ratchet),
        p = xml_escape(&prev_count),
        n = xml_escape(&msg_index),
        c = xml_escape(&tampered)
    );
    let (ev, log) = crypto_run(
        &["Amin::Filter::Crypto::RatchetOpen"],
        &[("rctool_path", &rctool_s)],
        &xml,
    );
    assert!(!has_start(&ev, AMIN_NS, "stream", "channel", "sec-open"));
    assert!(!log.errors.borrow().is_empty());

    // D: open valid ciphertext with Bob's state recovers the plaintext.
    let xml = format!(
        r#"<amin:profile xmlns:amin="{AMIN_NS}" xmlns:sec="{SEC_NS}">
          <sec:sealed sec:session="{s}" sec:ratchet="{r}" sec:prev_count="{p}"
                      sec:msg_index="{n}" sec:ad="room:1">{c}</sec:sealed>
        </amin:profile>"#,
        s = xml_escape(&bob_state),
        r = xml_escape(&ratchet),
        p = xml_escape(&prev_count),
        n = xml_escape(&msg_index),
        c = xml_escape(&ct)
    );
    let (ev, log) = crypto_run(
        &["Amin::Filter::Crypto::RatchetOpen"],
        &[("rctool_path", &rctool_s)],
        &xml,
    );
    assert!(log.errors.borrow().is_empty(), "{:?}", log.errors.borrow());
    assert!(!has_start(&ev, SEC_NS, "sealed", "", ""));
    let stream = find_start(&ev, AMIN_NS, "stream", "channel", "sec-open").unwrap();
    assert_eq!(attr(stream, "channel"), "sec-open");
    assert_eq!(
        element_text(&ev, AMIN_NS, "stream", "channel", "sec-open"),
        plain
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ── AI ─────────────────────────────────────────────────────────────────────

const AI_NS: &str = "http://projectamin.org/ns/ai/1";

fn ai_run(classes: &[&str], mode: &str, xml: &str) -> Vec<Ev> {
    amin_machine::ai::reset_for_tests();
    amin_machine::ai::stub_clear_script();
    amin_machine::ai::set_inference_force_stream(None);
    run_spec(spec_for(classes), amin_machine::ai::register, xml, mode, 0)
}

fn ai_profile(inner: &str) -> String {
    format!(
        r#"<amin:profile xmlns:amin="{AMIN_NS}" xmlns:ai="{AI_NS}">{inner}</amin:profile>"#
    )
}

#[test]
fn ai_model_gate_inference_emits_provenance_and_stub_streams() {
    let xml = ai_profile(
        r#"
        <ai:model id="amin-chat-7b">
          <ai:request>
            <ai:prompt>Hello there</ai:prompt>
          </ai:request>
        </ai:model>"#,
    );
    let ev = ai_run(
        &["Amin::AI::Model", "Amin::AI::Gate", "Amin::AI::Inference"],
        "render",
        &xml,
    );
    let res = find_start(&ev, AI_NS, "result", "model", "amin-chat-7b")
        .expect("ai:result for model");
    assert_eq!(attr(res, "kind"), "");
    assert_eq!(attr(res, "provenance.author_kind"), "ai");
    assert_eq!(attr(res, "provenance.filter_id"), "Amin::AI::Inference");
    assert_eq!(attr(res, "provenance.tier"), "0");
    assert_eq!(attr(res, "tokens_in"), "11");
    assert!(!attr(res, "tokens_out").is_empty());
    let think = element_text(&ev, AI_NS, "stream", "channel", "thinking");
    assert_eq!(think, "infer amin-chat-7b");
    let body = element_text(&ev, AI_NS, "stream", "channel", "response");
    assert!(body.starts_with("[stub:amin-chat-7b]"), "{body}");
    assert!(!has_start(&ev, AI_NS, "result", "kind", "error"));
}

#[test]
fn ai_gate_denies_orphan_request_without_stub() {
    let orphan = ai_profile("<ai:request><ai:prompt>hi</ai:prompt></ai:request>");
    let ev = ai_run(
        &["Amin::AI::Model", "Amin::AI::Gate", "Amin::AI::Inference"],
        "render",
        &orphan,
    );
    let err = find_start(&ev, AI_NS, "result", "exit_kind", "ai_model_denied")
        .expect("gate denial");
    assert_eq!(attr(err, "rc"), "-6145");
    assert_eq!(attr(err, "provenance.filter_id"), "Amin::AI::Gate");
    assert!(!texts(&ev).contains("[stub:"));
}

#[test]
fn ai_model_rejects_injected_hop_attrs_and_mismatched_request_model() {
    let inject = ai_profile(
        r#"
        <ai:model id="amin-chat-7b">
          <ai:request ai:base="http://127.0.0.1:1" ai:key="leak">
            <ai:prompt>hi</ai:prompt>
          </ai:request>
        </ai:model>"#,
    );
    let ev = ai_run(
        &["Amin::AI::Model", "Amin::AI::Gate", "Amin::AI::Inference"],
        "render",
        &inject,
    );
    let err = find_start(&ev, AI_NS, "result", "exit_kind", "ai_model_inject")
        .expect("injection error");
    assert_eq!(attr(err, "rc"), "-6148");
    assert_eq!(attr(err, "provenance.filter_id"), "Amin::AI::Model");
    assert!(!texts(&ev).contains("[stub:"));

    let mismatch = ai_profile(
        r#"
        <ai:model id="amin-chat-7b">
          <ai:request ai:model="amin-embed-384">
            <ai:prompt>hi</ai:prompt>
          </ai:request>
        </ai:model>"#,
    );
    let ev = ai_run(
        &["Amin::AI::Model", "Amin::AI::Gate", "Amin::AI::Inference"],
        "render",
        &mismatch,
    );
    let err = find_start(&ev, AI_NS, "result", "exit_kind", "ai_model_inject")
        .expect("mismatch error");
    assert_eq!(attr(err, "rc"), "-6148");
    assert!(attr(err, "msg").contains("!= enclosing"));
    assert!(!texts(&ev).contains("[stub:"));
}

#[test]
fn ai_provenance_drops_tier0_result_in_prod_but_keeps_render() {
    let classes = &[
        "Amin::AI::Model",
        "Amin::AI::Gate",
        "Amin::AI::Inference",
        "Amin::AI::Provenance",
    ];
    let xml = ai_profile(
        r#"
        <ai:model id="amin-chat-7b">
          <ai:request>
            <ai:prompt>Hello there</ai:prompt>
          </ai:request>
        </ai:model>"#,
    );
    let ev = ai_run(classes, "prod", &xml);
    assert!(!has_start(&ev, AI_NS, "result", "model", "amin-chat-7b"));
    assert!(!texts(&ev).contains("[stub:"));
    // Unstamped thinking streams survive; only provenance-marked tier-0
    // subtrees are dropped.
    assert!(has_start(&ev, AI_NS, "stream", "channel", "thinking"));

    let ev = ai_run(classes, "render", &xml);
    assert!(has_start(&ev, AI_NS, "result", "model", "amin-chat-7b"));
    assert!(texts(&ev).contains("[stub:amin-chat-7b]"));
}

#[test]
fn ai_graph_reflects_mesh_peer_capabilities() {
    let peer = Peer {
        node_id: vec![1u8; 32],
        tier: "ai-gpu".to_string(),
        zone: "us-east-1".to_string(),
        load_pct: 12,
        free_mem_mb: 65536,
        free_ssd_gb: 500,
        hot_refs: Vec::new(),
        free_vram_mb: 24000,
        accelerator: 1,
        ai_tier: 2,
    };
    let peer2 = Peer {
        node_id: vec![2u8; 32],
        tier: "metal-32c".to_string(),
        zone: "us-west-2".to_string(),
        load_pct: 40,
        free_mem_mb: 32768,
        free_ssd_gb: 200,
        hot_refs: Vec::new(),
        free_vram_mb: 0,
        accelerator: 0,
        ai_tier: 0,
    };
    amin_machine::schedule::set_mesh_snapshot(Some(MeshSnapshot {
        local_node_id: vec![0u8; 32],
        peers: vec![peer, peer2],
    }));
    let ev = ai_run(
        &["Amin::AI::Graph"],
        "render",
        &ai_profile("<amin:tags/>"),
    );
    amin_machine::schedule::clear_mesh_snapshot();
    let graph = find_start(&ev, AI_NS, "graph", "node_count", "2").expect("ai:graph");
    assert_eq!(attr(graph, "model_id"), "mesh-graph");
    assert_eq!(attr(graph, "provenance.filter_id"), "Amin::AI::Graph");
    let node = find_start(&ev, AI_NS, "node", "ai_tier", "ai-gpu").expect("gpu peer node");
    assert_eq!(attr(node, "id"), format!("{}", "01".repeat(32)));
    assert_eq!(attr(node, "tier"), "ai-gpu");
    assert_eq!(attr(node, "zone"), "us-east-1");
    assert_eq!(attr(node, "load"), "12");
    assert_eq!(attr(node, "free_mem_mb"), "65536");
    assert_eq!(attr(node, "free_vram_mb"), "24000");
    assert_eq!(attr(node, "accelerator"), "cuda");
    assert_eq!(attr(node, "ai_tier"), "ai-gpu");
    let cpu = find_start(&ev, AI_NS, "node", "accelerator", "none").expect("cpu peer node");
    assert_eq!(attr(cpu, "ai_tier"), "none");
}

#[test]
fn ai_embed_then_memory_roundtrips_index() {
    let dir = std::env::temp_dir().join(format!(
        "amin-ai-index-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::env::set_var("AMIN_AI_INDEX_DIR", &dir);

    let embed_xml = ai_profile(
        r#"
        <ai:model id="amin-embed-384">
          <ai:embed>
            <ai:document>alpha bravo charlie</ai:document>
          </ai:embed>
        </ai:model>"#,
    );
    let ev = ai_run(
        &["Amin::AI::Model", "Amin::AI::Embed"],
        "render",
        &embed_xml,
    );
    let doc = find_start(&ev, BC_NS, "object", "kind", "document").expect("document object");
    let doc_hash = attr(doc, "hash").to_string();
    assert_eq!(doc_hash.len(), 64);
    let emb = find_start(&ev, BC_NS, "object", "kind", "embedding").expect("embedding object");
    assert_eq!(attr(emb, "model"), "amin-embed-384");
    assert_eq!(attr(emb, "dim"), "384");
    assert_eq!(attr(emb, "source_hash"), doc_hash);

    let mem_xml = ai_profile(
        r#"
        <ai:model id="amin-embed-384">
          <ai:query ai:top-k="1">
            <ai:prompt>alpha bravo charlie</ai:prompt>
          </ai:query>
        </ai:model>"#,
    );
    let ev = ai_run(
        &["Amin::AI::Model", "Amin::AI::Memory"],
        "render",
        &mem_xml,
    );
    let ctx = find_start(&ev, AI_NS, "context", "model", "amin-embed-384").expect("context");
    assert_eq!(attr(ctx, "count"), "1");
    assert_eq!(attr(ctx, "provenance.filter_id"), "Amin::AI::Memory");
    let hit = find_start(&ev, BC_NS, "object", "kind", "document").expect("memory hit");
    assert_eq!(attr(hit, "hash"), doc_hash);

    std::env::remove_var("AMIN_AI_INDEX_DIR");
    let _ = std::fs::remove_dir_all(&dir);
}


fn spawn_http_once(status: u16, reason: &str, body: &str) -> (String, std::thread::JoinHandle<String>) {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.as_bytes().len()
    );
    let handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let (head_end, body_start) = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break (pos, pos + 4);
            }
            let n = sock.read(&mut tmp).unwrap();
            if n == 0 {
                panic!("client closed before header end");
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let content_len = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while buf.len() < body_start + content_len {
            let n = sock.read(&mut tmp).unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let req_body = String::from_utf8_lossy(&buf[body_start..body_start + content_len]).into_owned();
        sock.write_all(response.as_bytes()).unwrap();
        sock.flush().unwrap();
        format!("{head}\r\n\r\n{req_body}")
    });
    (format!("http://{addr}"), handle)
}

#[test]
fn ai_provider_hop_uses_profile_binding_and_redacts_provider_errors() {
    let ok_body = r#"{"choices":[{"message":{"content":"hello from provider"}}],"usage":{"prompt_tokens":3,"completion_tokens":4}}"#;
    let (base, handle) = spawn_http_once(200, "OK", ok_body);
    let xml = ai_profile(&format!(
        r#"
        <ai:provider id="openai" base="{base}" key="sk-test-provider-key">
          <ai:model id="amin-chat-7b" upstream="gpt-4o-mini">
            <ai:request><ai:prompt>hi there</ai:prompt></ai:request>
          </ai:model>
        </ai:provider>"#
    ));
    let ev = ai_run(
        &["Amin::AI::Model", "Amin::AI::Gate", "Amin::AI::Inference"],
        "render",
        &xml,
    );
    let req = handle.join().unwrap();
    assert!(req.starts_with("POST /chat/completions HTTP/1.1"), "{req}");
    assert!(req.contains("Authorization: Bearer sk-test-provider-key"), "{req}");
    assert!(req.contains("\"model\":\"gpt-4o-mini\""), "{req}");
    let res = find_start(&ev, AI_NS, "result", "model", "amin-chat-7b").expect("provider result");
    assert_eq!(attr(res, "tokens_in"), "3");
    assert_eq!(attr(res, "tokens_out"), "4");
    let body = element_text(&ev, AI_NS, "stream", "channel", "response");
    assert_eq!(body, "hello from provider");
    assert!(!texts(&ev).contains("[stub:"));

    let err_body = r#"{"error":{"message":"bad key sk-test-provider-key rejected"}}"#;
    let (base, handle) = spawn_http_once(401, "Unauthorized", err_body);
    let xml = ai_profile(&format!(
        r#"
        <ai:provider id="openai" base="{base}" key="sk-test-provider-key">
          <ai:model id="amin-chat-7b" upstream="gpt-4o-mini">
            <ai:request><ai:prompt>hi</ai:prompt></ai:request>
          </ai:model>
        </ai:provider>"#
    ));
    let ev = ai_run(
        &["Amin::AI::Model", "Amin::AI::Gate", "Amin::AI::Inference"],
        "render",
        &xml,
    );
    let _ = handle.join().unwrap();
    let err = find_start(&ev, AI_NS, "result", "exit_kind", "ai_provider_error")
        .expect("provider error result");
    assert_eq!(attr(err, "rc"), "-6147");
    assert!(attr(err, "msg").contains("HTTP 401"), "{}", attr(err, "msg"));
    assert!(!attr(err, "msg").contains("sk-test-provider-key"));
    assert!(!texts(&ev).contains("[stub:"));
}

#[test]
fn ai_provider_anthropic_uses_messages_api() {
    let ok_body = r#"{"content":[{"type":"text","text":"from anthropic"}],"usage":{"input_tokens":5,"output_tokens":6}}"#;
    let (base, handle) = spawn_http_once(200, "OK", ok_body);
    let xml = ai_profile(&format!(
        r#"
        <ai:provider id="anthropic" api="anthropic" base="{base}" key="sk-ant-test">
          <ai:model id="claude-sonnet-4-5">
            <ai:request><ai:prompt>hi</ai:prompt></ai:request>
          </ai:model>
        </ai:provider>"#
    ));
    let ev = ai_run(
        &["Amin::AI::Model", "Amin::AI::Gate", "Amin::AI::Inference"],
        "render",
        &xml,
    );
    let req = handle.join().unwrap();
    assert!(req.starts_with("POST /v1/messages HTTP/1.1"), "{req}");
    assert!(req.contains("x-api-key: sk-ant-test"), "{req}");
    assert!(req.contains("anthropic-version:"), "{req}");
    assert!(req.contains("\"model\":\"claude-sonnet-4-5\""), "{req}");
    assert!(req.contains("\"max_tokens\":"), "{req}");
    let res = find_start(&ev, AI_NS, "result", "model", "claude-sonnet-4-5")
        .expect("anthropic result");
    assert_eq!(attr(res, "tokens_in"), "5");
    assert_eq!(attr(res, "tokens_out"), "6");
    assert_eq!(
        element_text(&ev, AI_NS, "stream", "channel", "response"),
        "from anthropic"
    );
}

#[test]
fn ai_chat_stub_streams_reply_and_reports_turn() {
    let xml = ai_profile(
        r#"
        <ai:provider id="stub" api="stub">
          <ai:model id="amin-chat-7b" upstream="stub-chat" kind="chat">
            <ai:chat>
              <ai:system>You are Amin.</ai:system>
              <ai:message role="user">first question</ai:message>
              <ai:message role="assistant">first answer</ai:message>
              <ai:message role="user">and now?</ai:message>
            </ai:chat>
          </ai:model>
        </ai:provider>"#,
    );
    let ev = ai_run(
        &["Amin::AI::Model", "Amin::AI::Chat"],
        "render",
        &xml,
    );
    let res = find_start(&ev, AI_NS, "result", "kind", "message").expect("chat result");
    assert_eq!(attr(res, "model"), "amin-chat-7b");
    assert!(attr(res, "text").contains("**stub reply**"));
    assert!(attr(res, "text").contains("and now?"));
    assert!(!attr(res, "chars").is_empty());
    assert_eq!(
        element_text(&ev, AI_NS, "stream", "channel", "response"),
        attr(res, "text")
    );
    assert_eq!(attr(res, "provenance.filter_id"), "Amin::AI::Chat");
}

#[test]
fn ai_models_catalog_filters_to_requested_kind() {
    let chat_xml = ai_profile(
        r#"
        <ai:provider id="stub" api="stub">
          <ai:model id="amin-models" kind="chat">
            <ai:models ai:kind="chat"/>
          </ai:model>
        </ai:provider>"#,
    );
    let ev = ai_run(&["Amin::AI::Model", "Amin::AI::Models"], "render", &chat_xml);
    let cat = find_start(&ev, AI_NS, "catalog", "count", "1").expect("chat catalog");
    assert_eq!(attr(cat, "provider"), "stub");
    let model = find_start(&ev, AI_NS, "model", "id", "stub-chat").expect("stub-chat");
    assert_eq!(attr(model, "kind"), "chat");
    assert!(!has_start(&ev, AI_NS, "model", "id", "stub-music"));

    let music_xml = ai_profile(
        r#"
        <ai:provider id="stub" api="stub">
          <ai:model id="amin-models">
            <ai:models/>
          </ai:model>
        </ai:provider>"#,
    );
    let ev = ai_run(&["Amin::AI::Model", "Amin::AI::Models"], "render", &music_xml);
    assert!(has_start(&ev, AI_NS, "catalog", "count", "1"));
    let model = find_start(&ev, AI_NS, "model", "id", "stub-music").expect("stub-music");
    assert_eq!(attr(model, "kind"), "music");
    assert!(!has_start(&ev, AI_NS, "model", "id", "stub-chat"));
}
