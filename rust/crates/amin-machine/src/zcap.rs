//! ZCap authority filter (Rust peer of `Amin::Auth::ZCap`).
//!
//! Verifies a presented ZCap token through `bitcache::trust::zcap_verify`,
//! publishes the token's signed permissions to the shared request scope (so
//! the authority gates bind to them), enforces the scope sets on scoped `amin:`
//! elements, and injects the synthetic `<amin:tenant>` view of the verified
//! token.

use std::collections::{BTreeMap, BTreeSet};

use amin_sax::{Attribute, AttributeList, Attributes, SaxError};
use bitcache::trust::{zcap_verify, Reject, ZcapParsed};

use crate::{filter_handler, Filter, FilterArgs, Node, SharedScope, AMIN_NS};

const RC_SCOPE_VIOLATION: i32 = -5121;
const RC_UNKNOWN_KID: i32 = -5122;
const RC_BAD_SIG: i32 = -5123;
const RC_MISSING_TOKEN: i32 = -5124;

const MEM_TIER_CEILINGS: [i64; 6] = [
    256,
    2048,
    16384,
    131072,
    2097152,
    2_147_483_648,
];

fn allowed_localname(ln: &str) -> bool {
    matches!(
        ln,
        "root"
            | "init"
            | "stage"
            | "zcap"
            | "exec"
            | "spawn"
            | "sandbox"
            | "net"
            | "lb"
            | "netpolicy"
            | "mkdir"
            | "remove"
            | "echo"
            | "tenant"
            | "status"
            | "result"
    )
}

#[derive(Debug, Clone)]
struct DocError {
    rc: i32,
    kind: &'static str,
    msg: String,
}

/// The ZCap authority filter.
pub struct ZCapFilter {
    handler: Option<Node>,
    scope: SharedScope,
    request_token: Option<String>,
    trust_anchors: Vec<Vec<u8>>,
    enforce: bool,
    stack: Vec<bool>,
    zcap: Option<ZcapParsed>,
    tier_set: BTreeSet<String>,
    zone_set: BTreeSet<String>,
    netpol_set: BTreeSet<String>,
    vpc_open: usize,
    doc_error: Option<DocError>,
    doc_error_status_emitted: bool,
    tenant_injected: bool,
    enforce_check_done: bool,
}

impl ZCapFilter {
    /// Build a ZCap filter from its construction args.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        let enforce = args.cfg.get("enforce").map_or(true, |v| v != "0");
        Self {
            handler: args.handler.clone(),
            scope: args.scope.clone(),
            request_token: args.zcap_token.clone(),
            trust_anchors: args.trust_anchors.clone(),
            enforce,
            stack: Vec::new(),
            zcap: None,
            tier_set: BTreeSet::new(),
            zone_set: BTreeSet::new(),
            netpol_set: BTreeSet::new(),
            vpc_open: 0,
            doc_error: None,
            doc_error_status_emitted: false,
            tenant_injected: false,
            enforce_check_done: false,
        }
    }

    fn reset(&mut self) {
        self.stack.clear();
        self.zcap = None;
        self.tier_set.clear();
        self.zone_set.clear();
        self.netpol_set.clear();
        self.vpc_open = 0;
        self.doc_error = None;
        self.doc_error_status_emitted = false;
        self.tenant_injected = false;
        self.enforce_check_done = false;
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

    fn amin_attrs(sorted: &[(&str, String)]) -> AttributeList {
        let mut list = AttributeList::with_capacity(sorted.len());
        for (k, v) in sorted {
            list.push(Attribute {
                prefix: "amin".to_string(),
                local_name: (*k).to_string(),
                namespace_uri: AMIN_NS.to_string(),
                q_name: format!("amin:{k}"),
                value: v.clone(),
            });
        }
        list
    }

    fn emit_status(
        &self,
        rc: i32,
        kind: &str,
        msg: &str,
        tenant_id: &str,
    ) -> Result<(), SaxError> {
        let result = Self::amin_attrs(&[]);
        let status = Self::amin_attrs(&[
            ("exit_kind", kind.to_string()),
            ("msg", msg.to_string()),
            ("rc", format!("{rc:+}")),
            ("tenant_id", tenant_id.to_string()),
        ]);
        self.forward(|h| h.start_element(AMIN_NS, "result", "amin:result", &result))?;
        self.forward(|h| h.start_element(AMIN_NS, "status", "amin:status", &status))?;
        self.forward(|h| h.end_element(AMIN_NS, "status", "amin:status"))?;
        self.forward(|h| h.end_element(AMIN_NS, "result", "amin:result"))
    }

    fn emit_doc_error(&mut self) -> Result<(), SaxError> {
        if self.doc_error_status_emitted {
            return Ok(());
        }
        if let Some(e) = self.doc_error.clone() {
            self.emit_status(e.rc, e.kind, &e.msg, "")?;
            self.doc_error_status_emitted = true;
        }
        Ok(())
    }

    fn inject_tenant_synthetic(&mut self) -> Result<(), SaxError> {
        if self.tenant_injected {
            return Ok(());
        }
        let Some(z) = self.zcap.clone() else {
            return Ok(());
        };
        let tenant_id = z.tenant_id.clone();
        let prefix = if tenant_id.chars().count() > 12 {
            tenant_id.chars().take(12).collect::<String>()
        } else {
            tenant_id.clone()
        };
        let prefix = if prefix.is_empty() {
            "unknown".to_string()
        } else {
            prefix
        };
        let mut tiers = z.tiers.clone();
        tiers.sort();
        let mut zones = z.zones.clone();
        zones.sort();
        let attrs = Self::amin_attrs(&[
            ("id", format!("zcap:{prefix}")),
            ("scope_id", "zcap-1".to_string()),
            ("tenant_id", tenant_id),
            ("tiers", tiers.join(",")),
            ("vpc_quota", z.vpc_quota.to_string()),
            ("zones", zones.join(",")),
        ]);
        self.forward(|h| h.start_element(AMIN_NS, "tenant", "amin:tenant", &attrs))?;
        self.forward(|h| h.end_element(AMIN_NS, "tenant", "amin:tenant"))?;
        self.tenant_injected = true;
        Ok(())
    }

    fn process_doc_token(&mut self, token_attr: Option<&str>) -> bool {
        let mut token = token_attr.unwrap_or("").to_string();
        if token.is_empty() {
            if let Some(t) = &self.request_token {
                token = t.clone();
            }
        }
        if token.is_empty() {
            if self.enforce {
                self.doc_error = Some(DocError {
                    rc: RC_MISSING_TOKEN,
                    kind: "zcap",
                    msg: "missing_token_enforce".to_string(),
                });
            }
            return !self.enforce;
        }
        let raw = match bitcache::base64_decode(&token) {
            Ok(r) => r,
            Err(e) => {
                self.doc_error = Some(DocError {
                    rc: RC_MISSING_TOKEN,
                    kind: "zcap",
                    msg: format!("format: {e}"),
                });
                return false;
            }
        };
        let anchors: Vec<&[u8]> = self.trust_anchors.iter().map(Vec::as_slice).collect();
        match zcap_verify(&raw, &anchors) {
            Ok(parsed) => {
                self.setup_scope_sets(parsed);
                true
            }
            Err(rej) => {
                let (code, detail, rc) = match rej {
                    Reject::UnknownKid => (
                        "unknown_kid",
                        "vk not in mesh trust anchors",
                        RC_UNKNOWN_KID,
                    ),
                    Reject::BadSig => (
                        "bad_sig",
                        "ml-dsa87 verify failed",
                        RC_BAD_SIG,
                    ),
                    Reject::Format => (
                        "format",
                        "token rejected by verifier",
                        RC_MISSING_TOKEN,
                    ),
                };
                self.doc_error = Some(DocError {
                    rc,
                    kind: "zcap",
                    msg: format!("{code}: {detail}"),
                });
                false
            }
        }
    }

    fn setup_scope_sets(&mut self, parsed: ZcapParsed) {
        {
            let mut sc = self.scope.borrow_mut();
            sc.permissions = parsed.permissions.clone();
            sc.version = if parsed.v2 { 2 } else { 1 };
            sc.seq += 1;
            sc.tenant_id = parsed.tenant_id.clone();
            sc.max_redundancy = parsed.max_redundancy;
            sc.vpc_quota = parsed.vpc_quota;
            sc.memory_tier = parsed.memory_tier;
            sc.tiers = parsed.tiers.clone();
            sc.zones = parsed.zones.clone();
            sc.netpolicies = parsed.netpolicies.clone();
        }
        self.tier_set = parsed.tiers.iter().map(|s| s.to_ascii_lowercase()).collect();
        self.zone_set = parsed.zones.iter().map(|s| s.to_ascii_lowercase()).collect();
        self.netpol_set = parsed.netpolicies.iter().cloned().collect();
        self.zcap = Some(parsed);
    }

    fn scope_check(
        &self,
        ln: &str,
        attrs: &BTreeMap<String, String>,
    ) -> (bool, Option<String>) {
        let Some(z) = &self.zcap else {
            if self.enforce {
                return (false, Some("missing_token_enforce".to_string()));
            }
            return (true, None);
        };
        let tier = attrs
            .get("tier")
            .map_or("shared", String::as_str)
            .to_ascii_lowercase();
        let zone = attrs
            .get("zone")
            .map_or("global", String::as_str)
            .to_ascii_lowercase();
        let red: i64 = attrs
            .get("redundancy")
            .map_or(1, |v| v.trim().parse().unwrap_or(0));
        if ln == "spawn" || ln == "exec" {
            if !self.tier_set.is_empty() && !self.tier_set.contains(&tier) {
                return (
                    false,
                    Some(format!(
                        "scope_violation: tier={tier} not in [{}]",
                        self.tier_set.iter().cloned().collect::<Vec<_>>().join(",")
                    )),
                );
            }
            if !self.zone_set.is_empty() && !self.zone_set.contains(&zone) {
                return (
                    false,
                    Some(format!(
                        "scope_violation: zone={zone} not in [{}]",
                        self.zone_set.iter().cloned().collect::<Vec<_>>().join(",")
                    )),
                );
            }
            if red > i64::from(z.max_redundancy) {
                return (
                    false,
                    Some(format!(
                        "scope_violation: redundancy={red} > max_redundancy={}",
                        z.max_redundancy
                    )),
                );
            }
        } else if ln == "sandbox" {
            if let Some(mm) = attrs.get("memory_max") {
                let mm: i64 = mm.trim().parse().unwrap_or(0);
                let idx = usize::from(z.memory_tier).min(MEM_TIER_CEILINGS.len() - 1);
                let ceil = MEM_TIER_CEILINGS[idx];
                if ceil < 1_073_741_824 && mm > ceil {
                    return (
                        false,
                        Some(format!(
                            "scope_violation: memory_max={mm}M > memory_tier_{}_ceiling={ceil}M",
                            z.memory_tier
                        )),
                    );
                }
            }
        } else if ln == "net" {
            let vpc = attrs.get("vpc").map_or("", String::as_str);
            if !vpc.is_empty()
                && !self.netpol_set.is_empty()
                && !self.netpol_set.contains(vpc)
                && !self.netpol_set.contains("*")
            {
                return (
                    false,
                    Some(format!(
                        "scope_violation: net vpc={vpc} not in zcap netpolicy allow-list [{}]",
                        self.netpol_set.iter().cloned().collect::<Vec<_>>().join(",")
                    )),
                );
            }
            if !vpc.is_empty() && self.vpc_open >= z.vpc_quota as usize {
                return (
                    false,
                    Some(format!(
                        "scope_violation: vpc_quota exceeded (open={} max={}, vpc={vpc})",
                        self.vpc_open, z.vpc_quota
                    )),
                );
            }
        } else if ln == "lb" || ln == "netpolicy" {
            if !self.netpol_set.is_empty() {
                for k in ["vpc", "from", "to"] {
                    if let Some(v) = attrs.get(k) {
                        if !self.netpol_set.contains(v) && !self.netpol_set.contains("*") {
                            return (
                                false,
                                Some(format!(
                                    "scope_violation: {ln} references vpc={v} not in zcap netpolicy allow-list"
                                )),
                            );
                        }
                    }
                }
            }
        }
        (true, None)
    }
}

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

impl Filter for ZCapFilter {
    filter_handler!();

    fn start_document(&mut self) -> Result<(), SaxError> {
        self.reset();
        if let Some(tok) = &self.request_token {
            if !tok.is_empty() {
                self.process_doc_token(None);
            }
        }
        self.forward(|h| h.start_document())
    }

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        let ln = local_name;
        let parent_suppressed = self.stack.last().copied().unwrap_or(false);

        if self.doc_error.is_some() {
            self.emit_doc_error()?;
            self.stack.push(true);
            return Ok(());
        }
        if ln.is_empty() {
            return self.forward(|h| h.start_element(uri, local_name, q_name, atts));
        }

        if uri == AMIN_NS && allowed_localname(ln) {
            if ln == "zcap" {
                let map = extract_attrs(atts);
                let token = map.get("token").map(String::as_str);
                let ok = self.process_doc_token(token);
                if !ok {
                    self.emit_doc_error()?;
                    self.stack.push(true);
                    return Ok(());
                }
                self.stack.push(false);
                self.inject_tenant_synthetic()?;
                return self.forward(|h| h.start_element(uri, local_name, q_name, atts));
            }
            if ln == "root" || ln == "init" || ln == "stage" {
                if parent_suppressed {
                    self.stack.push(true);
                    return Ok(());
                }
                if self.doc_error.is_some() {
                    self.emit_doc_error()?;
                    self.stack.push(true);
                    return Ok(());
                }
                self.stack.push(false);
                return self.forward(|h| h.start_element(uri, local_name, q_name, atts));
            }

            if self.zcap.is_none() && self.doc_error.is_none() && !self.enforce_check_done {
                self.process_doc_token(None);
                self.enforce_check_done = true;
                if self.doc_error.is_some() {
                    self.emit_doc_error()?;
                } else {
                    self.inject_tenant_synthetic()?;
                }
            }
            if self.doc_error.is_some() {
                self.stack.push(true);
                return Ok(());
            }
            if parent_suppressed {
                self.stack.push(true);
                return Ok(());
            }
            let attrs = extract_attrs(atts);
            let (ok, msg) = self.scope_check(ln, &attrs);
            if !ok {
                let tenant = self
                    .zcap
                    .as_ref()
                    .map(|z| z.tenant_id.clone())
                    .unwrap_or_default();
                let msg = msg.unwrap_or_else(|| format!("scope_violation: {ln}"));
                self.emit_status(RC_SCOPE_VIOLATION, "zcap", &msg, &tenant)?;
                self.stack.push(true);
                return Ok(());
            }
            if ln == "net" && !parent_suppressed {
                self.vpc_open += 1;
            }
            self.stack.push(false);
            return self.forward(|h| h.start_element(uri, local_name, q_name, atts));
        }

        if parent_suppressed {
            self.stack.push(true);
            return Ok(());
        }
        self.stack.push(false);
        self.forward(|h| h.start_element(uri, local_name, q_name, atts))
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        let Some(suppressed) = self.stack.pop() else {
            return self.forward(|h| h.end_element(uri, local_name, q_name));
        };
        if suppressed {
            return Ok(());
        }
        self.forward(|h| h.end_element(uri, local_name, q_name))
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        if self.stack.last().copied().unwrap_or(false) {
            return Ok(());
        }
        self.forward(|h| h.characters(ch))
    }
}
