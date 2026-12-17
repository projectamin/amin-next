//! `Amin::Filter::Init::ProfileValidator` — proves an init profile declares
//! exactly the six ordered stages before any data-plane element runs.

use std::collections::BTreeSet;
use std::rc::Rc;

use amin_sax::{Attributes, SaxError};

use crate::util::{attr_list, fwd_chars, fwd_end, fwd_start};
use crate::{filter_handler, Filter, FilterArgs, Log, Node, AMIN_NS};

const DATA_PLANE: [&str; 13] = [
    "command", "spawn", "exec", "signal", "sandbox", "net", "lb", "netpolicy", "vol",
    "mount", "bitcache", "migrate", "secret",
];
const DATA_PLANE_EXTRA: [&str; 3] = ["autoscale", "rc", "net"];

fn is_data_plane(uri: &str, local: &str) -> bool {
    if uri != AMIN_NS {
        return false;
    }
    DATA_PLANE.contains(&local) || DATA_PLANE_EXTRA.contains(&local)
}

fn find_order(atts: &dyn Attributes) -> Option<String> {
    if let Some(v) = atts.value_of(AMIN_NS, "order") {
        if !v.is_empty() {
            return Some(v.to_string());
        }
    }
    if let Some(v) = atts.value_of("", "order") {
        if !v.is_empty() {
            return Some(v.to_string());
        }
    }
    // Fall back to any local-name match (the Perl helper checks preferred
    // namespaces then unnamespaced only, but a prefixed `amin:order` resolves
    // to AMIN_NS above).
    None
}

/// The ProfileValidator filter.
pub struct ProfileValidator {
    handler: Option<Node>,
    log: Option<Rc<dyn Log>>,
    is_init_profile: bool,
    in_stage_depth: usize,
    seen_order: BTreeSet<i64>,
    validated_ok: bool,
    failed: bool,
}

impl ProfileValidator {
    /// Construct from chain args.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            log: args.log.clone(),
            is_init_profile: false,
            in_stage_depth: 0,
            seen_order: BTreeSet::new(),
            validated_ok: false,
            failed: false,
        }
    }

    fn emit_malformed(&self, detail: &str) -> Result<(), SaxError> {
        let rc_attrs = [
            ("kind", "machine"),
            ("id", "init-profile-validator"),
        ];
        let result_attrs = [("kind", "init_profile")];
        let status_attrs = [
            ("kind", "error"),
            ("rc", "2"),
            ("exit_kind", "init_profile_malformed"),
            ("detail", detail),
        ];
        // Each synthetic element is empty (no characters) but nested inside
        // rc: result/status inside rc, matching the Perl event sequence.
        fwd_start(
            &self.handler,
            AMIN_NS,
            "rc",
            "amin:rc",
            &attr_list(AMIN_NS, "amin", &rc_attrs),
        )?;
        fwd_start(
            &self.handler,
            AMIN_NS,
            "result",
            "amin:result",
            &attr_list(AMIN_NS, "amin", &result_attrs),
        )?;
        fwd_start(
            &self.handler,
            AMIN_NS,
            "status",
            "amin:status",
            &attr_list(AMIN_NS, "amin", &status_attrs),
        )?;
        fwd_end(&self.handler, AMIN_NS, "status", "amin:status")?;
        fwd_end(&self.handler, AMIN_NS, "result", "amin:result")?;
        fwd_end(&self.handler, AMIN_NS, "rc", "amin:rc")
    }

    fn run_validation(&mut self) -> Result<bool, SaxError> {
        if self.validated_ok {
            return Ok(true);
        }
        if self.failed {
            return Ok(false);
        }
        let required: BTreeSet<i64> = (1..=6).collect();
        let missing: Vec<i64> = required
            .difference(&self.seen_order)
            .copied()
            .collect();
        let bogus: Vec<i64> = self
            .seen_order
            .difference(&required)
            .copied()
            .collect();
        if !missing.is_empty() || !bogus.is_empty() {
            self.failed = true;
            let msg = if !missing.is_empty() {
                format!(
                    "init-profile missing stages: order={}",
                    missing
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                )
            } else {
                format!(
                    "init-profile invalid stage orders present: {}",
                    bogus
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                )
            };
            if let Some(log) = &self.log {
                log.error(&format!("[init-profile] {msg}"));
            }
            self.emit_malformed(&msg)?;
            return Ok(false);
        }
        self.validated_ok = true;
        Ok(true)
    }
}

impl Filter for ProfileValidator {
    filter_handler!();

    fn start_document(&mut self) -> Result<(), SaxError> {
        self.is_init_profile = false;
        self.in_stage_depth = 0;
        self.seen_order.clear();
        self.validated_ok = false;
        self.failed = false;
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
        if uri == AMIN_NS && local_name == "stage" {
            self.is_init_profile = true;
            self.in_stage_depth += 1;
            if let Some(order) = find_order(atts) {
                if order.bytes().all(|b| b.is_ascii_digit()) && !order.is_empty() {
                    if let Ok(n) = order.parse::<i64>() {
                        self.seen_order.insert(n);
                    }
                }
            }
            return fwd_start(&self.handler, uri, local_name, q_name, atts);
        }
        if self.in_stage_depth > 0 {
            return fwd_start(&self.handler, uri, local_name, q_name, atts);
        }
        if self.is_init_profile && !self.validated_ok && is_data_plane(uri, local_name) {
            if !self.run_validation()? {
                return Ok(());
            }
        }
        if self.failed {
            return Ok(());
        }
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        if uri == AMIN_NS && local_name == "stage" {
            self.in_stage_depth = self.in_stage_depth.saturating_sub(1);
        }
        if self.failed {
            return Ok(());
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        if self.failed {
            return Ok(());
        }
        fwd_chars(&self.handler, ch)
    }

    fn end_document(&mut self) -> Result<(), SaxError> {
        if self.is_init_profile && !self.validated_ok && !self.failed {
            let _ = self.run_validation()?;
        }
        if self.failed {
            return Ok(());
        }
        if let Some(h) = &self.handler {
            return h.borrow_mut().end_document();
        }
        Ok(())
    }
}

/// Register the validator.
pub fn register(reg: &mut crate::Registry) {
    reg.register(
        "Amin::Filter::Init::ProfileValidator",
        None,
        Box::new(|a| Box::new(ProfileValidator::new(&a))),
    );
}
