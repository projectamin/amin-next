//! `sec:` post-quantum E2EE filters (`Amin::Filter::Crypto::Base`,
//! `Prekey`, `RatchetOpen`, `RatchetSeal`) — thin SAX stages over `rctool`.
//! Every failure is fail-closed: nothing is emitted and the error is logged.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::rc::Rc;

use amin_sax::{Attribute, AttributeList, Attributes, SaxError};

use crate::util::{fwd_chars, fwd_end, fwd_start, is_executable, log_error, tool_path};
use crate::{filter_handler, Filter, FilterArgs, Log, Node, AMIN_NS};

/// The `sec:` namespace.
pub const SEC_NS: &str = "http://projectamin.org/ns/sec/1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Prekey,
    RatchetOpen,
    RatchetSeal,
}

fn attr_rec(prefix: &str, ns: &str, local: &str, value: &str) -> Attribute {
    let qname = if prefix.is_empty() {
        local.to_string()
    } else {
        format!("{prefix}:{local}")
    };
    Attribute {
        prefix: prefix.to_string(),
        local_name: local.to_string(),
        namespace_uri: ns.to_string(),
        q_name: qname,
        value: value.to_string(),
    }
}

fn find_attr(atts: &[(String, String, String)], name: &str) -> Option<String> {
    // Snapshot entries are (ns, local, value), in document order.
    if let Some((_, _, v)) = atts
        .iter()
        .find(|(ns, local, _)| ns.is_empty() && local == name)
    {
        return Some(v.clone());
    }
    atts.iter()
        .find(|(_, local, _)| local == name)
        .map(|(_, _, v)| v.clone())
}

fn trim_ws(s: &str) -> String {
    s.trim().to_string()
}

fn parse_tsv(text: &str) -> BTreeMap<String, String> {
    let mut kv = BTreeMap::new();
    for line in text.split('\n') {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once('\t') {
            kv.insert(k.to_string(), v.to_string());
        }
    }
    kv
}

/// Shared capture driver for the `sec:` filters.
pub struct CryptoFilter {
    kind: Kind,
    handler: Option<Node>,
    log: Option<Rc<dyn Log>>,
    rctool_path: Option<String>,
    session_path: Option<String>,
    ad: String,
    prekeys_path: Option<String>,
    id_dh_path: Option<String>,
    capturing: bool,
    cap_name: String,
    cap_attrs: Vec<(String, String, String)>,
    buf: String,
}

impl CryptoFilter {
    fn new(kind: Kind, args: &FilterArgs) -> Self {
        let cfg = &args.cfg;
        let nonempty = |k: &str| cfg.get(k).cloned().filter(|s| !s.is_empty());
        Self {
            kind,
            handler: args.handler.clone(),
            log: args.log.clone(),
            rctool_path: nonempty("rctool_path"),
            session_path: nonempty("session_path"),
            ad: cfg.get("ad").cloned().unwrap_or_default(),
            prekeys_path: nonempty("prekeys_path"),
            id_dh_path: nonempty("id_dh_path"),
            capturing: false,
            cap_name: String::new(),
            cap_attrs: Vec::new(),
            buf: String::new(),
        }
    }

    fn capture_names(&self) -> &'static [&'static str] {
        match self.kind {
            Kind::Prekey => &["bundle", "prekey"],
            Kind::RatchetOpen => &["sealed"],
            Kind::RatchetSeal => &["seal"],
        }
    }

    fn owns(&self, uri: &str, local: &str) -> Option<&'static str> {
        if uri != SEC_NS {
            return None;
        }
        self.capture_names()
            .iter()
            .copied()
            .find(|n| *n == local)
    }

    fn rctool(&self) -> String {
        tool_path(self.rctool_path.as_deref(), "AMIN_RCTOOL", "rctool")
    }

    fn session_file(&self, attrs: &[(String, String, String)]) -> String {
        let mut s = find_attr(attrs, "session").unwrap_or_default();
        if s.is_empty() {
            if let Some(p) = &self.session_path {
                s = p.clone();
            }
        }
        if s.is_empty() {
            return String::new();
        }
        if s.starts_with("bitcache:") {
            log_error(
                &self.log,
                &format!(
                    "[sec] sec:session '{s}' is a Bitcache ref; CAS materialisation not wired yet"
                ),
            );
            return String::new();
        }
        s
    }

    fn ad_for(&self, attrs: &[(String, String, String)]) -> String {
        match find_attr(attrs, "ad") {
            Some(a) if !a.is_empty() => a,
            _ => self.ad.clone(),
        }
    }

    fn rctool_run(&self, args: &[String], input: &[u8]) -> (i32, String, String) {
        let bin = self.rctool();
        if !is_executable(Path::new(&bin)) {
            log_error(&self.log, &format!("[sec] rctool binary not found at {bin}"));
            return (127, String::new(), format!("rctool not found at {bin}"));
        }
        let mut cmd = Command::new(&bin);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                log_error(&self.log, &format!("[sec] rctool exec failed: {e}"));
                return (127, String::new(), e.to_string());
            }
        };
        if let Some(mut pipe) = child.stdin.take() {
            let _ = pipe.write_all(input);
        }
        let out = match child.wait_with_output() {
            Ok(o) => o,
            Err(e) => {
                log_error(&self.log, &format!("[sec] rctool exec failed: {e}"));
                return (127, String::new(), e.to_string());
            }
        };
        (
            out.status.code().unwrap_or(127),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn err_suffix(err: &str) -> String {
        if err.is_empty() {
            String::new()
        } else {
            format!(" stderr={err}")
        }
    }

    fn emit_generated(
        &self,
        local: &str,
        attrs: Vec<Attribute>,
        text: Option<&str>,
    ) -> Result<(), SaxError> {
        let Some(h) = &self.handler else {
            return Ok(());
        };
        let mut list = AttributeList::with_capacity(attrs.len());
        for a in attrs {
            list.push(a);
        }
        let qname = format!("sec:{local}");
        h.borrow_mut()
            .start_element(SEC_NS, local, &qname, &list)?;
        if let Some(t) = text {
            h.borrow_mut().characters(t)?;
        }
        h.borrow_mut().end_element(SEC_NS, local, &qname)
    }

    fn emit_stream(&self, channel: &str, data: &str) -> Result<(), SaxError> {
        let Some(h) = &self.handler else {
            return Ok(());
        };
        let mut list = AttributeList::with_capacity(1);
        list.push(attr_rec("amin", AMIN_NS, "channel", channel));
        h.borrow_mut()
            .start_element(AMIN_NS, "stream", "amin:stream", &list)?;
        h.borrow_mut().characters(data)?;
        h.borrow_mut().end_element(AMIN_NS, "stream", "amin:stream")
    }

    fn handle(&mut self, name: &str, attrs: &[(String, String, String)], data: &str) -> Result<(), SaxError> {
        if self.handler.is_none() {
            return Ok(());
        }
        match self.kind {
            Kind::Prekey => {
                if name == "bundle" {
                    self.handle_initiator(attrs, data)
                } else {
                    self.handle_responder(attrs, data)
                }
            }
            Kind::RatchetOpen => self.handle_open(attrs, data),
            Kind::RatchetSeal => self.handle_seal(attrs, data),
        }
    }

    fn handle_initiator(
        &mut self,
        attrs: &[(String, String, String)],
        data: &str,
    ) -> Result<(), SaxError> {
        let state = self.session_file(attrs);
        if state.is_empty() {
            log_error(
                &self.log,
                "[sec/prekey] init: no session (sec:session attr or session_path)",
            );
            return Ok(());
        }
        let id_dh = self.id_dh_path.clone().unwrap_or_default();
        if id_dh.is_empty() {
            log_error(&self.log, "[sec/prekey] init: no id_dh_path configured");
            return Ok(());
        }
        let bundle = trim_ws(data);
        if bundle.is_empty() {
            log_error(&self.log, "[sec/prekey] init: empty prekey bundle");
            return Ok(());
        }
        let (rc, out, err) = self.rctool_run(
            &[
                "init".to_string(),
                "--bundle".to_string(),
                "-".to_string(),
                "--id-dh".to_string(),
                id_dh,
                "--state".to_string(),
                state,
            ],
            bundle.as_bytes(),
        );
        if rc != 0 {
            log_error(
                &self.log,
                &format!("[sec/prekey] init rctool rc={rc}{}", Self::err_suffix(&err)),
            );
            return Ok(());
        }
        let kv = parse_tsv(&out);
        let mut oa = Vec::new();
        if let Some(sess) = find_attr(attrs, "session") {
            if !sess.is_empty() {
                oa.push(attr_rec("sec", SEC_NS, "session", &sess));
            }
        }
        for k in ["identity_dh", "ephemeral", "prekey_id", "used_one_time_prekey"] {
            let v = kv.get(k).map_or("", String::as_str);
            oa.push(attr_rec("sec", SEC_NS, k, v));
        }
        let pq = kv.get("pq_ciphertext").map_or("", String::as_str);
        self.emit_generated("prekey", oa, Some(pq))
    }

    fn handle_responder(
        &mut self,
        attrs: &[(String, String, String)],
        data: &str,
    ) -> Result<(), SaxError> {
        let state = self.session_file(attrs);
        if state.is_empty() {
            log_error(
                &self.log,
                "[sec/prekey] respond: no session (sec:session attr or session_path)",
            );
            return Ok(());
        }
        let prekeys = self.prekeys_path.clone().unwrap_or_default();
        if prekeys.is_empty() {
            log_error(&self.log, "[sec/prekey] respond: no prekeys_path configured");
            return Ok(());
        }
        let mut rows = Vec::new();
        for k in ["identity_dh", "ephemeral", "prekey_id", "used_one_time_prekey"] {
            let v = find_attr(attrs, k);
            match v {
                Some(v) if !v.is_empty() => rows.push(format!("{k}\t{v}")),
                _ => {
                    log_error(
                        &self.log,
                        &format!("[sec/prekey] respond: missing sec:{k}"),
                    );
                    return Ok(());
                }
            }
        }
        rows.push(format!("pq_ciphertext\t{}", trim_ws(data)));
        let msg = format!("{}\n", rows.join("\n"));
        let (rc, _out, err) = self.rctool_run(
            &[
                "respond".to_string(),
                "--msg".to_string(),
                "-".to_string(),
                "--prekeys".to_string(),
                prekeys,
                "--state".to_string(),
                state,
            ],
            msg.as_bytes(),
        );
        if rc != 0 {
            log_error(
                &self.log,
                &format!(
                    "[sec/prekey] respond rctool rc={rc}{}",
                    Self::err_suffix(&err)
                ),
            );
            return Ok(());
        }
        let mut oa = Vec::new();
        if let Some(sess) = find_attr(attrs, "session") {
            if !sess.is_empty() {
                oa.push(attr_rec("sec", SEC_NS, "session", &sess));
            }
        }
        self.emit_generated("session", oa, None)
    }

    fn handle_open(
        &mut self,
        attrs: &[(String, String, String)],
        data: &str,
    ) -> Result<(), SaxError> {
        let state = self.session_file(attrs);
        if state.is_empty() {
            log_error(
                &self.log,
                "[sec/open] no session (sec:session attr or session_path)",
            );
            return Ok(());
        }
        let dh = find_attr(attrs, "ratchet").unwrap_or_default();
        if dh.is_empty() {
            log_error(&self.log, "[sec/open] missing sec:ratchet header field");
            return Ok(());
        }
        let pn = find_attr(attrs, "prev_count").unwrap_or_else(|| "0".to_string());
        let n = find_attr(attrs, "msg_index").unwrap_or_else(|| "0".to_string());
        let pn = if pn.is_empty() { "0".to_string() } else { pn };
        let n = if n.is_empty() { "0".to_string() } else { n };
        let ad = self.ad_for(attrs);
        let ct = trim_ws(data);
        let mut args = vec![
            "open".to_string(),
            "--state".to_string(),
            state,
            "--dh".to_string(),
            dh,
            "--pn".to_string(),
            pn,
            "--n".to_string(),
            n,
        ];
        if !ad.is_empty() {
            args.push("--ad".to_string());
            args.push(ad);
        }
        let (rc, out, err) = self.rctool_run(&args, ct.as_bytes());
        if rc != 0 {
            log_error(
                &self.log,
                &format!("[sec/open] rctool rc={rc}{}", Self::err_suffix(&err)),
            );
            return Ok(());
        }
        self.emit_stream("sec-open", &out)
    }

    fn handle_seal(
        &mut self,
        attrs: &[(String, String, String)],
        data: &str,
    ) -> Result<(), SaxError> {
        let state = self.session_file(attrs);
        if state.is_empty() {
            log_error(
                &self.log,
                "[sec/seal] no session (sec:session attr or session_path)",
            );
            return Ok(());
        }
        let ad = self.ad_for(attrs);
        let mut args = vec![
            "seal".to_string(),
            "--state".to_string(),
            state,
        ];
        if !ad.is_empty() {
            args.push("--ad".to_string());
            args.push(ad.clone());
        }
        let (rc, out, err) = self.rctool_run(&args, data.as_bytes());
        if rc != 0 {
            log_error(
                &self.log,
                &format!("[sec/seal] rctool rc={rc}{}", Self::err_suffix(&err)),
            );
            return Ok(());
        }
        let kv = parse_tsv(&out);
        let ct = kv.get("ct").map_or("", String::as_str);
        if ct.is_empty() {
            log_error(&self.log, "[sec/seal] rctool produced no ciphertext");
            return Ok(());
        }
        let mut oa = Vec::new();
        if let Some(sess) = find_attr(attrs, "session") {
            if !sess.is_empty() {
                oa.push(attr_rec("sec", SEC_NS, "session", &sess));
            }
        }
        let dh = kv.get("dh").map_or("", String::as_str);
        let pn = kv.get("pn").map_or("0", String::as_str);
        let n = kv.get("n").map_or("0", String::as_str);
        oa.push(attr_rec("sec", SEC_NS, "ratchet", dh));
        oa.push(attr_rec("sec", SEC_NS, "prev_count", pn));
        oa.push(attr_rec("sec", SEC_NS, "msg_index", n));
        if !ad.is_empty() {
            oa.push(attr_rec("sec", SEC_NS, "ad", &ad));
        }
        self.emit_generated("sealed", oa, Some(ct))
    }
}

impl Filter for CryptoFilter {
    filter_handler!();

    fn start_document(&mut self) -> Result<(), SaxError> {
        self.capturing = false;
        self.cap_name.clear();
        self.cap_attrs.clear();
        self.buf.clear();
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
        if let Some(name) = self.owns(uri, local_name) {
            self.capturing = true;
            self.cap_name = name.to_string();
            self.cap_attrs.clear();
            for i in 0..atts.length() {
                self.cap_attrs.push((
                    atts.uri(i).to_string(),
                    atts.local_name(i).to_string(),
                    atts.value(i).to_string(),
                ));
            }
            self.buf.clear();
            return Ok(());
        }
        if self.capturing {
            return Ok(());
        }
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        if self.capturing {
            self.buf.push_str(ch);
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
        if self.capturing && uri == SEC_NS && local_name == self.cap_name {
            self.capturing = false;
            let name = std::mem::take(&mut self.cap_name);
            let data = std::mem::take(&mut self.buf);
            let attrs = std::mem::take(&mut self.cap_attrs);
            return self.handle(&name, &attrs, &data);
        }
        if self.capturing {
            return Ok(());
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }
}

/// Register the crypto filters.
pub fn register(reg: &mut crate::Registry) {
    reg.register(
        "Amin::Filter::Crypto::Prekey",
        None,
        Box::new(|a| Box::new(CryptoFilter::new(Kind::Prekey, &a))),
    );
    reg.register(
        "Amin::Filter::Crypto::RatchetOpen",
        None,
        Box::new(|a| Box::new(CryptoFilter::new(Kind::RatchetOpen, &a))),
    );
    reg.register(
        "Amin::Filter::Crypto::RatchetSeal",
        None,
        Box::new(|a| Box::new(CryptoFilter::new(Kind::RatchetSeal, &a))),
    );
}
