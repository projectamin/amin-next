//! UCC filter family: `Amin::UCC::General`, `Credit`, `Sales`,
//! `Instruments` and `Settlement` (plus the shared Article base machinery
//! from `Amin::UCC::Article`).
//!
//! These are the Rust peers of the Perl `Amin::UCC::*` filters. Article-based
//! filters capture their configured `ucc:` element, forward every original
//! event untouched, collect the trimmed text of direct `ucc:` child elements,
//! and emit synthetic `ucc:event` / `ucc:result` / `ucc:status` elements when
//! the article closes. Settlement is not Article-derived: it tracks
//! amount-bearing `ucc:` elements and emits `ucc:settlement` after a
//! `ucc:status` closes.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::sync::{Mutex, MutexGuard, OnceLock};

use amin_sax::{Attributes, SaxError};

use crate::util::{attr_list, emit_empty, fwd_chars, fwd_end, fwd_start, ClarkAttrs};
use crate::{filter_handler, Filter, FilterArgs, Node, Registry};

/// The UCC namespace (`http://projectamin.org/ns/ucc/1`).
const UCC_NS: &str = "http://projectamin.org/ns/ucc/1";

const RC_FORM_MALFORMED: i32 = -4096;
const RC_SALE_INVALID: i32 = -4224;
const RC_INSTRUMENT_FORM: i32 = -4352;
const RC_INSTRUMENT_SIG: i32 = -4353;

/// Look up a UCC attribute the way Article.pm's `_attr` does: the
/// unnamespaced `{}name` key first, then `{ucc}name`, returning `None` only
/// when the attribute is absent (an explicitly empty value is `Some("")`).
fn clark_lookup(attrs: &ClarkAttrs, name: &str) -> Option<String> {
    if let Some(v) = attrs.0.get(&format!("{{}}{name}")) {
        return Some(v.clone());
    }
    attrs.0.get(&format!("{{{UCC_NS}}}{name}")).cloned()
}

/// The configured article element: the `element` construction arg, else a
/// configured `element` cfg value, else the class default.
fn configured_element(args: &FilterArgs, default: &str) -> Option<String> {
    args.element
        .clone()
        .or_else(|| args.cfg.get("element").cloned())
        .or_else(|| Some(default.to_string()))
}

/// Emit a `ucc:event` empty element with `article`, `kind` and `vals` as
/// `ucc:`-prefixed attributes (all values stringified).
fn emit_event(
    handler: &Option<Node>,
    article: &str,
    kind: &str,
    vals: &[(&str, &str)],
) -> Result<(), SaxError> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in vals {
        map.insert((*k).to_string(), (*v).to_string());
    }
    // Article.pm overwrites any caller-supplied article/kind.
    map.insert("article".to_string(), article.to_string());
    map.insert("kind".to_string(), kind.to_string());
    let pairs: Vec<(&str, &str)> = map.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    emit_empty(handler, UCC_NS, "ucc", "event", &pairs)
}

/// Emit `ucc:result` (kind) containing an empty `ucc:status` element with
/// kind, rc, exit_kind and msg.
fn emit_result(
    handler: &Option<Node>,
    kind: &str,
    rc: i32,
    exit_kind: &str,
    msg: &str,
) -> Result<(), SaxError> {
    let result_attrs = attr_list(UCC_NS, "ucc", &[("kind", kind)]);
    fwd_start(handler, UCC_NS, "result", "ucc:result", &result_attrs)?;
    let rc_text = rc.to_string();
    let status_attrs = attr_list(
        UCC_NS,
        "ucc",
        &[
            ("kind", kind),
            ("rc", rc_text.as_str()),
            ("exit_kind", exit_kind),
            ("msg", msg),
        ],
    );
    fwd_start(handler, UCC_NS, "status", "ucc:status", &status_attrs)?;
    fwd_end(handler, UCC_NS, "status", "ucc:status")?;
    fwd_end(handler, UCC_NS, "result", "ucc:result")
}

/// Capture state shared by every Article-derived filter (the Perl
/// `Amin::UCC::Article` fields `_cap`, `_buf`, `_children`, `_cur`,
/// `_start_el` plus its configured `element`).
struct ArticleState {
    element: Option<String>,
    cap: bool,
    buf: String,
    children: BTreeMap<String, Vec<String>>,
    cur: Option<String>,
    start_attrs: Option<ClarkAttrs>,
}

impl ArticleState {
    fn new(element: Option<String>) -> Self {
        Self {
            element,
            cap: false,
            buf: String::new(),
            children: BTreeMap::new(),
            cur: None,
            start_attrs: None,
        }
    }

    /// Article's `start_element` capture bookkeeping (forwarding is done by
    /// the caller).
    fn start(&mut self, uri: &str, local_name: &str, atts: &dyn Attributes) {
        let want = self.element.as_deref().unwrap_or("");
        if uri == UCC_NS && !want.is_empty() && local_name == want {
            self.cap = true;
            self.children.clear();
            self.buf.clear();
            self.cur = None;
            self.start_attrs = Some(ClarkAttrs::from(atts));
            return;
        }
        if self.cap && uri == UCC_NS {
            self.cur = Some(local_name.to_string());
            self.buf.clear();
        }
    }

    /// Append character data while capturing.
    fn characters(&mut self, ch: &str) {
        if self.cap {
            self.buf.push_str(ch);
        }
    }

    /// Article's `end_element` capture bookkeeping. Returns true when the
    /// configured article element has just closed, meaning the caller must
    /// invoke its `on_article_close` before forwarding the end event.
    fn end(&mut self, uri: &str, local_name: &str) -> bool {
        if self.cap && uri == UCC_NS {
            if self.cur.as_deref() == Some(local_name) {
                let trimmed = self.buf.trim().to_string();
                self.children
                    .entry(local_name.to_string())
                    .or_default()
                    .push(trimmed);
                self.cur = None;
                self.buf.clear();
            }
            if self.element.as_deref() == Some(local_name) {
                self.cap = false;
                return true;
            }
        }
        false
    }

    fn child_vals(&self, name: &str) -> &[String] {
        self.children.get(name).map_or(&[], Vec::as_slice)
    }

    fn start_attr(&self, name: &str) -> Option<String> {
        self.start_attrs.as_ref().and_then(|a| clark_lookup(a, name))
    }
}

// ── Article 1: General ──────────────────────────────────────────────────────

/// The `Amin::UCC::General` filter (Art.1 transaction form).
pub struct GeneralFilter {
    handler: Option<Node>,
    article: ArticleState,
}

impl GeneralFilter {
    /// Construct from chain args (`element` defaults to `transaction`).
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            article: ArticleState::new(configured_element(args, "transaction")),
        }
    }

    fn on_article_close(&self) -> Result<(), SaxError> {
        let parties = self.article.child_vals("party").len();
        let subjects = self.article.child_vals("subject").len();
        let law = self
            .article
            .start_attr("governing-law")
            .unwrap_or_else(|| "UCC".to_string());

        if parties < 2 || subjects == 0 {
            return emit_result(
                &self.handler,
                "error",
                RC_FORM_MALFORMED,
                "ucc_form",
                "transaction requires >=2 parties and a subject",
            );
        }

        let parties_s = parties.to_string();
        let subjects_s = subjects.to_string();
        emit_event(
            &self.handler,
            "1",
            "transaction-formed",
            &[
                ("governing_law", law.as_str()),
                ("parties", parties_s.as_str()),
                ("subjects", subjects_s.as_str()),
            ],
        )
    }
}

impl Filter for GeneralFilter {
    filter_handler!();

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        self.article.start(uri, local_name, atts);
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        self.article.characters(ch);
        fwd_chars(&self.handler, ch)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        if self.article.end(uri, local_name) {
            self.on_article_close()?;
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }
}

// ── Article 5: Credit (letters of credit) ───────────────────────────────────

#[derive(Clone)]
struct LcFrame {
    beneficiary: String,
    expiry: String,
    allow: BTreeSet<String>,
    has_allow: bool,
}

fn parse_lc(atts: &dyn Attributes) -> LcFrame {
    let snap = ClarkAttrs::from(atts);
    let beneficiary = clark_lookup(&snap, "beneficiary").unwrap_or_default();
    let expiry = clark_lookup(&snap, "expiry").unwrap_or_default();
    let documents = clark_lookup(&snap, "documents").unwrap_or_default();
    let mut allow = BTreeSet::new();
    for d in documents.split(',') {
        let t = d.trim();
        if !t.is_empty() {
            allow.insert(t.to_string());
        }
    }
    let has_allow = !allow.is_empty();
    LcFrame {
        beneficiary,
        expiry,
        allow,
        has_allow,
    }
}

/// The `Amin::UCC::Credit` filter (Art.5 LC authorization / presentation
/// scope).
pub struct CreditFilter {
    handler: Option<Node>,
    article: ArticleState,
    lc_stack: Vec<LcFrame>,
}

impl CreditFilter {
    /// Construct from chain args (`element` defaults to `lc`).
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            article: ArticleState::new(configured_element(args, "lc")),
            lc_stack: Vec::new(),
        }
    }
}

impl Filter for CreditFilter {
    filter_handler!();

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        if uri == UCC_NS && local_name == "lc" {
            let frame = parse_lc(atts);
            let documents = frame.allow.len().to_string();
            let beneficiary = frame.beneficiary.clone();
            let expiry = frame.expiry.clone();
            self.lc_stack.push(frame);
            emit_event(
                &self.handler,
                "5",
                "lc-opened",
                &[
                    ("beneficiary", beneficiary.as_str()),
                    ("expiry", expiry.as_str()),
                    ("documents", documents.as_str()),
                ],
            )?;
        } else if uri == UCC_NS {
            if let Some(lc) = self.lc_stack.last() {
                if lc.has_allow && !lc.allow.contains(local_name) {
                    emit_event(
                        &self.handler,
                        "5",
                        "lc-discrepancy",
                        &[
                            ("document", local_name),
                            ("beneficiary", lc.beneficiary.as_str()),
                            ("reason", "not-in-conforming-documents"),
                        ],
                    )?;
                }
            }
        }
        self.article.start(uri, local_name, atts);
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        self.article.characters(ch);
        fwd_chars(&self.handler, ch)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        if uri == UCC_NS && local_name == "lc" {
            self.lc_stack.pop();
        }
        // Credit's on_article_close is a no-op; Article still updates capture.
        let _ = self.article.end(uri, local_name);
        fwd_end(&self.handler, uri, local_name, q_name)
    }
}

// ── Article 2: Sales ────────────────────────────────────────────────────────

const WARRANTY_ALLOW: [&str; 6] = [
    "merchantability",
    "fitness",
    "title",
    "infringement",
    "none",
    "express",
];
const DELIVERY_ALLOW: [&str; 5] = [
    "shipment",
    "destination",
    "fob-seller",
    "fob-buyer",
    "ex-ship",
];

/// The `Amin::UCC::Sales` filter (Art.2 offer/acceptance).
pub struct SalesFilter {
    handler: Option<Node>,
    article: ArticleState,
}

impl SalesFilter {
    /// Construct from chain args (`element` defaults to `sale`).
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            article: ArticleState::new(configured_element(args, "sale")),
        }
    }

    fn on_article_close(&self) -> Result<(), SaxError> {
        let goods = self.article.child_vals("goods").to_vec();
        let price = self.article.child_vals("price").to_vec();
        let delivery = self.article.child_vals("delivery").to_vec();
        let warranty = self.article.child_vals("warranty").to_vec();

        if goods.is_empty() || price.is_empty() {
            return emit_result(
                &self.handler,
                "error",
                RC_SALE_INVALID,
                "ucc_sale_form",
                "sale requires goods and price",
            );
        }

        for w in &warranty {
            if !WARRANTY_ALLOW.contains(&w.as_str()) {
                return emit_result(
                    &self.handler,
                    "error",
                    RC_SALE_INVALID,
                    "ucc_sale_term",
                    &format!("unrecognized warranty term: {w}"),
                );
            }
        }
        for d in &delivery {
            if !DELIVERY_ALLOW.contains(&d.as_str()) {
                return emit_result(
                    &self.handler,
                    "error",
                    RC_SALE_INVALID,
                    "ucc_sale_term",
                    &format!("unrecognized delivery term: {d}"),
                );
            }
        }

        emit_result(&self.handler, "accepted", 0, "ok", "")?;

        let goods_joined = goods.join(",");
        let price_joined = price.join(",");
        let delivery_joined = delivery.join(",");
        let delivery_attr = if delivery_joined.is_empty() {
            "shipment".to_string()
        } else {
            delivery_joined
        };
        emit_event(
            &self.handler,
            "2",
            "contract-formed",
            &[
                ("goods", goods_joined.as_str()),
                ("price", price_joined.as_str()),
                ("delivery", delivery_attr.as_str()),
            ],
        )?;

        let at = match delivery.first() {
            Some(first) if first.contains("destination") || first.contains("fob-buyer") => {
                "tender-of-delivery"
            }
            _ => "shipment",
        };
        emit_event(&self.handler, "2", "risk-of-loss-passed", &[("at", at)])
    }
}

impl Filter for SalesFilter {
    filter_handler!();

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        self.article.start(uri, local_name, atts);
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        self.article.characters(ch);
        fwd_chars(&self.handler, ch)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        if self.article.end(uri, local_name) {
            self.on_article_close()?;
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }
}

// ── Article 3: Instruments ──────────────────────────────────────────────────

const KIND_ALLOW: [&str; 4] = ["check", "note", "draft", "certificate-of-deposit"];

/// Process-global trust/registry state shared by the Instruments filter (the
/// Perl `%MAKER_VK`, `%LAST`, `$loaded` and ZCap mesh-anchor list).
#[derive(Default)]
struct InstrumentState {
    makers: BTreeMap<String, Vec<u8>>,
    last: BTreeMap<String, u64>,
    loaded: String,
    anchors: Vec<Vec<u8>>,
}

static INSTRUMENT_STATE: OnceLock<Mutex<InstrumentState>> = OnceLock::new();

fn instrument_state() -> MutexGuard<'static, InstrumentState> {
    let mutex = INSTRUMENT_STATE.get_or_init(|| Mutex::new(InstrumentState::default()));
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Register a maker's raw ML-DSA-87 verifying key (the Perl
/// `Amin::UCC::Instruments->register_maker`).
pub fn register_maker(maker: &str, vk: &[u8]) {
    if maker.is_empty() || vk.is_empty() {
        return;
    }
    instrument_state()
        .makers
        .insert(maker.to_string(), vk.to_vec());
}

/// Forget every registered maker key (the Perl `clear_makers`).
pub fn clear_makers() {
    instrument_state().makers.clear();
}

/// Register a raw ML-DSA-87 verification key as a mesh trust anchor for
/// Instruments (the Rust counterpart of the process-global
/// `Amin::Auth::ZCap->registered_trust_anchors` check).
pub fn register_trust_anchor(vk: &[u8]) {
    if vk.is_empty() {
        return;
    }
    instrument_state().anchors.push(vk.to_vec());
}

/// Forget every module-level Instruments trust anchor.
pub fn clear_trust_anchors() {
    instrument_state().anchors.clear();
}

/// Reset the replay high-water marks and the loaded state-file marker (test
/// helper; makers and trust anchors are left untouched).
pub fn clear_instrument_state() {
    let mut st = instrument_state();
    st.last.clear();
    st.loaded.clear();
}

fn valid_seq(seq: &str) -> Option<u64> {
    if seq.is_empty() || seq.len() > 19 || !seq.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    seq.parse::<u64>().ok()
}

fn vk_trusted(filter_anchors: &[Vec<u8>], maker: &str, raw_vk: &[u8]) -> bool {
    if raw_vk.is_empty() {
        return false;
    }
    let st = instrument_state();
    if st
        .makers
        .get(maker)
        .is_some_and(|registered| registered.as_slice() == raw_vk)
    {
        return true;
    }
    if filter_anchors.iter().any(|a| a.as_slice() == raw_vk) {
        return true;
    }
    st.anchors.iter().any(|a| a.as_slice() == raw_vk)
}

/// Check and record a maker's strictly-increasing seq high-water mark. Reads
/// `AMIN_INSTRUMENT_STATE` when set, reloading whenever that path changes,
/// and appends to it fail-closed.
fn seq_accept(maker: &str, seq_text: &str, seq: u64) -> bool {
    let file = std::env::var("AMIN_INSTRUMENT_STATE")
        .ok()
        .filter(|f| !f.is_empty());
    let mut st = instrument_state();
    if let Some(f) = &file {
        if st.loaded != *f {
            st.last.clear();
            if let Ok(contents) = std::fs::read_to_string(f) {
                for line in contents.split('\n') {
                    let Some((m, s)) = line.split_once('\t') else {
                        continue;
                    };
                    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                        if let Ok(n) = s.parse::<u64>() {
                            st.last.insert(m.to_string(), n);
                        }
                    }
                }
            }
            st.loaded = f.clone();
        }
    }
    if let Some(&last) = st.last.get(maker) {
        if seq <= last {
            return false;
        }
    }
    if let Some(f) = &file {
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true);
        let Ok(mut out) = opts.open(f) else {
            return false;
        };
        if out
            .write_all(format!("{maker}\t{seq_text}\n").as_bytes())
            .is_err()
        {
            return false;
        }
        if out.flush().is_err() {
            return false;
        }
    }
    st.last.insert(maker.to_string(), seq);
    true
}

/// The `Amin::UCC::Instruments` filter (Art.3 signature verification).
pub struct InstrumentsFilter {
    handler: Option<Node>,
    article: ArticleState,
    trust_anchors: Vec<Vec<u8>>,
}

impl InstrumentsFilter {
    /// Construct from chain args (`element` defaults to `instrument`).
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            article: ArticleState::new(configured_element(args, "instrument")),
            trust_anchors: args.trust_anchors.clone(),
        }
    }

    fn on_article_close(&self) -> Result<(), SaxError> {
        let kind = self
            .article
            .start_attr("kind")
            .unwrap_or_else(|| "note".to_string());
        let maker = self.article.start_attr("maker").unwrap_or_default();
        let payee = self.article.start_attr("payee").unwrap_or_default();
        let amount = self.article.start_attr("amount").unwrap_or_default();
        let sig = self.article.start_attr("sig").unwrap_or_default();
        let vk = self.article.start_attr("vk").unwrap_or_default();
        let seq = self.article.start_attr("seq").unwrap_or_default();

        if !KIND_ALLOW.contains(&kind.as_str()) {
            return emit_result(
                &self.handler,
                "error",
                RC_INSTRUMENT_FORM,
                "ucc_instrument_kind",
                &format!("unrecognized instrument kind: {kind}"),
            );
        }
        if maker.is_empty() || payee.is_empty() || amount.is_empty() {
            return emit_result(
                &self.handler,
                "error",
                RC_INSTRUMENT_FORM,
                "ucc_instrument_form",
                "instrument requires maker, payee, amount",
            );
        }

        // Fail closed: accepted only if the signature verifies under a VK we
        // already trust; unsigned, untrusted, malformed and replayed
        // instruments are all rejections.
        let mut sig_ok = false;
        let mut why = "ML-DSA-87 signature verification failed".to_string();
        if sig.is_empty() || vk.is_empty() {
            why = "instrument is unsigned".to_string();
        } else if let Some(seq_num) = valid_seq(&seq) {
            let raw_sig = bitcache::base64_decode(&sig).unwrap_or_default();
            let raw_vk = bitcache::base64_decode(&vk).unwrap_or_default();
            if !vk_trusted(&self.trust_anchors, &maker, &raw_vk) {
                why = "instrument key is not trusted for this maker".to_string();
            } else {
                sig_ok = bitcache::trust::instrument_verify(
                    &maker, &payee, &amount, &kind, seq_num, &raw_vk, &raw_sig,
                )
                .is_ok();
                if sig_ok && !seq_accept(&maker, &seq, seq_num) {
                    sig_ok = false;
                    why = "instrument replay: seq not above the last accepted".to_string();
                }
            }
        } else {
            why = "instrument has no valid seq".to_string();
        }

        if !sig_ok {
            emit_event(
                &self.handler,
                "3",
                "signature-failed",
                &[("kind", kind.as_str()), ("maker", maker.as_str())],
            )?;
            return emit_result(
                &self.handler,
                "error",
                RC_INSTRUMENT_SIG,
                "ucc_bad_sig",
                &why,
            );
        }

        emit_event(
            &self.handler,
            "3",
            "signature-verified",
            &[
                ("kind", kind.as_str()),
                ("maker", maker.as_str()),
                ("payee", payee.as_str()),
                ("alg", "ML-DSA-87"),
            ],
        )?;
        emit_result(&self.handler, "accepted", 0, "ok", "")
    }
}

impl Filter for InstrumentsFilter {
    filter_handler!();

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        self.article.start(uri, local_name, atts);
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        self.article.characters(ch);
        fwd_chars(&self.handler, ch)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        if self.article.end(uri, local_name) {
            self.on_article_close()?;
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }
}

// ── Article 4A: Settlement ──────────────────────────────────────────────────

#[derive(Clone)]
struct AmountFrame {
    amount: String,
    currency: String,
    ln: String,
}

fn emit_settlement(
    handler: &Option<Node>,
    amount: Option<&str>,
    currency: Option<&str>,
    finality: Option<&str>,
    kind: Option<&str>,
) -> Result<(), SaxError> {
    let amount = amount.unwrap_or("0");
    let currency = currency.unwrap_or("USD");
    let finality = finality.unwrap_or("irrevocable");
    let kind = kind.unwrap_or("funds-transfer");
    emit_empty(
        handler,
        UCC_NS,
        "ucc",
        "settlement",
        &[
            ("amount", amount),
            ("currency", currency),
            ("finality", finality),
            ("kind", kind),
        ],
    )
}

/// The `Amin::UCC::Settlement` filter (Art.4A funds-transfer settlement
/// sibling). Not Article-derived: it watches every UCC element.
pub struct SettlementFilter {
    handler: Option<Node>,
    amount_stack: Vec<AmountFrame>,
}

impl SettlementFilter {
    /// Construct from chain args.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            amount_stack: Vec::new(),
        }
    }
}

impl Filter for SettlementFilter {
    filter_handler!();

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        if uri == UCC_NS {
            let snap = ClarkAttrs::from(atts);
            if let Some(amount) = clark_lookup(&snap, "amount") {
                if !amount.is_empty() {
                    let currency =
                        clark_lookup(&snap, "currency").unwrap_or_else(|| "USD".to_string());
                    self.amount_stack.push(AmountFrame {
                        amount,
                        currency,
                        ln: local_name.to_string(),
                    });
                }
            }
        }
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        if uri == UCC_NS && local_name == "status" {
            fwd_end(&self.handler, uri, local_name, q_name)?;
            if let Some(last) = self.amount_stack.last() {
                emit_settlement(
                    &self.handler,
                    Some(last.amount.as_str()),
                    Some(last.currency.as_str()),
                    Some("irrevocable"),
                    Some(last.ln.as_str()),
                )?;
            }
            return Ok(());
        }
        if uri == UCC_NS {
            if let Some(top) = self.amount_stack.last() {
                if top.ln == local_name {
                    self.amount_stack.pop();
                }
            }
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }
}

// ── Registration ────────────────────────────────────────────────────────────

/// Register the UCC filter classes (`General`, `Credit`, `Sales`,
/// `Instruments`, `Settlement`), all without a class-level verb.
pub fn register(reg: &mut Registry) {
    reg.register(
        "Amin::UCC::General",
        None,
        Box::new(|a| Box::new(GeneralFilter::new(&a))),
    );
    reg.register(
        "Amin::UCC::Credit",
        None,
        Box::new(|a| Box::new(CreditFilter::new(&a))),
    );
    reg.register(
        "Amin::UCC::Sales",
        None,
        Box::new(|a| Box::new(SalesFilter::new(&a))),
    );
    reg.register(
        "Amin::UCC::Instruments",
        None,
        Box::new(|a| Box::new(InstrumentsFilter::new(&a))),
    );
    reg.register(
        "Amin::UCC::Settlement",
        None,
        Box::new(|a| Box::new(SettlementFilter::new(&a))),
    );
}
