//! Opt-in bridge that runs selected Perl filter classes from the Rust machine.
//!
//! Rust is the default machine; `Registry::with_all()` carries every shared
//! spec filter natively. When an embedder explicitly wants a Perl filter class
//! (a downstream-only class, or a deliberate override while migrating),
//! `Registry::register_perl_bridge` installs this node in its slot. It owns one
//! `perl` child running `perl-lib/Amin/Machine/perl-filter-bridge.pl`, relays
//! the SAX events as line-delimited JSON, and forwards the events the Perl
//! filter emits back into the Rust chain. Failures are fatal to the run rather
//! than silently dropping the filter.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::rc::Rc;

use amin_sax::{Attribute, AttributeList, Attributes, SaxError};
use serde_json::{json, Value};

use crate::{filter_handler, Filter, FilterArgs, Log, Node, RequestScope};

const BRIDGE_SCRIPT: &str = "Amin/Machine/perl-filter-bridge.pl";

struct BridgeChild {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

/// A Rust chain node backed by a Perl filter class.
pub struct PerlFilterBridge {
    handler: Option<Node>,
    log: Option<Rc<dyn Log>>,
    class: String,
    mode: String,
    name: Option<String>,
    element: Option<String>,
    cfg: BTreeMap<String, String>,
    grant: Option<String>,
    zcap_token: Option<String>,
    scope: RequestScope,
    child: Option<BridgeChild>,
}

impl PerlFilterBridge {
    /// Build a bridge for `class` from the chain construction context.
    #[must_use]
    pub fn new(class: impl Into<String>, args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            log: args.log.clone(),
            class: class.into(),
            mode: args.mode.clone(),
            name: args.name.clone(),
            element: args.element.clone(),
            cfg: args.cfg.clone(),
            grant: args.grant.clone(),
            zcap_token: args.zcap_token.clone(),
            scope: args.scope.borrow().clone(),
            child: None,
        }
    }

    fn ensure_started(&mut self) -> Result<(), SaxError> {
        if self.child.is_some() {
            return Ok(());
        }
        if !valid_class_name(&self.class) {
            return Err(bridge_error(
                &self.class,
                format!("invalid Perl class name '{}'", self.class),
            ));
        }
        let script = resolve_script()
            .map_err(|e| bridge_error(&self.class, format!("cannot find bridge script: {e}")))?;
        let perl = std::env::var("AMIN_PERL")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "perl".to_string());
        let mut cmd = Command::new(&perl);
        cmd.arg(&script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if let Some(lib_dir) = script
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
        {
            let mut paths = vec![lib_dir.to_path_buf()];
            if let Ok(existing) = std::env::var("PERL5LIB") {
                paths.extend(std::env::split_paths(&existing));
            }
            if let Ok(joined) = std::env::join_paths(paths) {
                cmd.env("PERL5LIB", joined);
            }
        }
        let mut child = cmd.spawn().map_err(|e| {
            bridge_error(
                &self.class,
                format!("cannot spawn '{perl} {}': {e}", script.display()),
            )
        })?;
        let Some(stdin) = child.stdin.take() else {
            let _ = child.kill();
            return Err(bridge_error(&self.class, "child stdin unavailable"));
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            return Err(bridge_error(&self.class, "child stdout unavailable"));
        };
        let mut bc = BridgeChild {
            child,
            stdin,
            stdout: BufReader::new(stdout),
        };
        let init = json!({
            "cmd": "init",
            "class": self.class,
            "mode": self.mode,
            "name": self.name,
            "element": self.element,
            "cfg": self.cfg,
            "grant": self.grant,
            "zcap_token": self.zcap_token,
            "scope": scope_json(&self.scope),
        });
        let line = serde_json::to_string(&init)
            .map_err(|e| bridge_error(&self.class, format!("cannot encode init: {e}")))?;
        if let Err(e) = write_line(&mut bc, &line) {
            kill_bridge(&mut bc);
            return Err(bridge_error(&self.class, format!("init write failed: {e}")));
        }
        loop {
            let response = match read_json_line(&mut bc) {
                Ok(v) => v,
                Err(e) => {
                    kill_bridge(&mut bc);
                    return Err(bridge_error(&self.class, e));
                }
            };
            if let Some(err) = response.get("error").and_then(Value::as_str) {
                kill_bridge(&mut bc);
                return Err(bridge_error(&self.class, format!("init failed: {err}")));
            }
            if response
                .get("ready")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                break;
            }
            if response.get("log").is_some() {
                apply_log(&self.log, &response);
                continue;
            }
            kill_bridge(&mut bc);
            return Err(bridge_error(
                &self.class,
                format!("unexpected init response: {response}"),
            ));
        }
        self.child = Some(bc);
        Ok(())
    }

    fn send_event(&mut self, event: Value) -> Result<(), SaxError> {
        self.ensure_started()?;
        let Ok(line) = serde_json::to_string(&event) else {
            return Err(bridge_error(&self.class, "cannot encode event"));
        };
        let handler = self.handler.clone();
        let log = self.log.clone();
        let class = self.class.clone();
        let result = {
            let Some(bc) = self.child.as_mut() else {
                return Err(bridge_error(&self.class, "bridge process is not running"));
            };
            dispatch_event(bc, &line, &handler, &log, &class)
        };
        if result.is_err() {
            self.kill_child();
        }
        result
    }

    fn kill_child(&mut self) {
        if let Some(mut bc) = self.child.take() {
            let _ = bc.child.kill();
            let _ = bc.child.wait();
        }
    }
}

impl Drop for PerlFilterBridge {
    fn drop(&mut self) {
        if let Some(mut bc) = self.child.take() {
            let quit = json!({ "cmd": "quit" }).to_string();
            let _ = write_line(&mut bc, &quit);
            let _ = bc.child.wait();
        }
    }
}

impl Filter for PerlFilterBridge {
    filter_handler!();

    fn start_document(&mut self) -> Result<(), SaxError> {
        self.send_event(json!({ "cmd": "event", "event": "start_document" }))
    }

    fn end_document(&mut self) -> Result<(), SaxError> {
        self.send_event(json!({ "cmd": "event", "event": "end_document" }))
    }

    fn start_prefix_mapping(&mut self, prefix: &str, uri: &str) -> Result<(), SaxError> {
        self.send_event(json!({
            "cmd": "event",
            "event": "start_prefix_mapping",
            "prefix": prefix,
            "uri": uri,
        }))
    }

    fn end_prefix_mapping(&mut self, prefix: &str) -> Result<(), SaxError> {
        self.send_event(json!({
            "cmd": "event",
            "event": "end_prefix_mapping",
            "prefix": prefix,
        }))
    }

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        let mut encoded = Vec::with_capacity(atts.length());
        for i in 0..atts.length() {
            let q = atts.q_name(i);
            let local = atts.local_name(i);
            encoded.push(json!([
                prefix_of(q),
                local,
                atts.uri(i),
                q,
                atts.value(i),
            ]));
        }
        self.send_event(json!({
            "cmd": "event",
            "event": "start_element",
            "uri": uri,
            "local": local_name,
            "qname": q_name,
            "prefix": prefix_of(q_name),
            "atts": encoded,
        }))
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        self.send_event(json!({
            "cmd": "event",
            "event": "end_element",
            "uri": uri,
            "local": local_name,
            "qname": q_name,
            "prefix": prefix_of(q_name),
        }))
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        self.send_event(json!({ "cmd": "event", "event": "characters", "data": ch }))
    }

    fn ignorable_whitespace(&mut self, ch: &str) -> Result<(), SaxError> {
        self.send_event(json!({
            "cmd": "event",
            "event": "ignorable_whitespace",
            "data": ch,
        }))
    }
}

fn dispatch_event(
    bc: &mut BridgeChild,
    line: &str,
    handler: &Option<Node>,
    log: &Option<Rc<dyn Log>>,
    class: &str,
) -> Result<(), SaxError> {
    write_line(bc, line).map_err(|e| bridge_error(class, format!("event write failed: {e}")))?;
    let mut failure: Option<String> = None;
    loop {
        let response = read_json_line(bc).map_err(|e| bridge_error(class, e))?;
        if let Some(err) = response.get("error").and_then(Value::as_str) {
            failure = Some(err.to_string());
            continue;
        }
        if response
            .get("done")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            break;
        }
        if response.get("log").is_some() {
            apply_log(log, &response);
            continue;
        }
        if response.get("event").is_some() {
            apply_output(handler, &response)?;
            continue;
        }
        return Err(bridge_error(
            class,
            format!("unexpected response: {response}"),
        ));
    }
    if let Some(err) = failure {
        return Err(bridge_error(class, err));
    }
    Ok(())
}

fn apply_log(log: &Option<Rc<dyn Log>>, response: &Value) {
    let Some(log) = log else {
        return;
    };
    let level = response.get("log").and_then(Value::as_str).unwrap_or("");
    let msg = response.get("msg").and_then(Value::as_str).unwrap_or("");
    match level {
        "info" => log.info(msg),
        "success" => log.success(msg),
        "warn" => log.warn(msg),
        "error" => log.error(msg),
        "halt" => log.halt(msg),
        _ => {}
    }
}

fn apply_output(handler: &Option<Node>, response: &Value) -> Result<(), SaxError> {
    let event = response.get("event").and_then(Value::as_str).unwrap_or("");
    let s = |key: &str| {
        response
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
    };
    match event {
        "start_document" => {
            if let Some(h) = handler {
                h.borrow_mut().start_document()?;
            }
        }
        "end_document" => {
            if let Some(h) = handler {
                h.borrow_mut().end_document()?;
            }
        }
        "start_prefix_mapping" => {
            if let Some(h) = handler {
                h.borrow_mut().start_prefix_mapping(s("prefix"), s("uri"))?;
            }
        }
        "end_prefix_mapping" => {
            if let Some(h) = handler {
                h.borrow_mut().end_prefix_mapping(s("prefix"))?;
            }
        }
        "start_element" => {
            let mut list = AttributeList::new();
            if let Some(arr) = response.get("atts").and_then(Value::as_array) {
                for a in arr {
                    let Some(t) = a.as_array() else { continue };
                    let get = |i: usize| {
                        t.get(i).and_then(Value::as_str).unwrap_or("").to_string()
                    };
                    list.push(Attribute {
                        prefix: get(0),
                        local_name: get(1),
                        namespace_uri: get(2),
                        q_name: get(3),
                        value: get(4),
                    });
                }
            }
            if let Some(h) = handler {
                h.borrow_mut()
                    .start_element(s("uri"), s("local"), s("qname"), &list)?;
            }
        }
        "end_element" => {
            if let Some(h) = handler {
                h.borrow_mut().end_element(s("uri"), s("local"), s("qname"))?;
            }
        }
        "characters" => {
            if let Some(h) = handler {
                h.borrow_mut().characters(s("data"))?;
            }
        }
        "ignorable_whitespace" => {
            if let Some(h) = handler {
                h.borrow_mut().ignorable_whitespace(s("data"))?;
            }
        }
        other => {
            return Err(SaxError::Io(format!(
                "perl filter bridge emitted unknown event '{other}'"
            )));
        }
    }
    Ok(())
}

fn write_line(bc: &mut BridgeChild, line: &str) -> Result<(), String> {
    writeln!(bc.stdin, "{line}")
        .and_then(|()| bc.stdin.flush())
        .map_err(|e| e.to_string())
}

fn read_json_line(bc: &mut BridgeChild) -> Result<Value, String> {
    let mut line = String::new();
    let n = bc
        .stdout
        .read_line(&mut line)
        .map_err(|e| format!("read failed: {e}"))?;
    if n == 0 {
        return Err("perl filter bridge closed stdout".to_string());
    }
    let trimmed = line.trim_end_matches(['\r', '\n']);
    serde_json::from_str(trimmed)
        .map_err(|e| format!("invalid bridge response: {e} (line: {trimmed:?})"))
}

fn kill_bridge(bc: &mut BridgeChild) {
    let _ = bc.child.kill();
    let _ = bc.child.wait();
}

fn bridge_error(class: &str, msg: impl Into<String>) -> SaxError {
    SaxError::Io(format!("perl filter bridge ({class}): {}", msg.into()))
}

fn prefix_of(q_name: &str) -> &str {
    q_name
        .split_once(':')
        .map_or("", |(prefix, _)| prefix)
}

fn valid_class_name(class: &str) -> bool {
    !class.is_empty()
        && class.split("::").all(|seg| {
            let mut chars = seg.chars();
            matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

fn scope_json(scope: &RequestScope) -> Value {
    json!({
        "seq": scope.seq,
        "version": scope.version,
        "permissions": scope.permissions,
        "tenant_id": scope.tenant_id,
        "max_redundancy": scope.max_redundancy,
        "vpc_quota": scope.vpc_quota,
        "memory_tier": scope.memory_tier,
        "tiers": scope.tiers,
        "zones": scope.zones,
        "netpolicies": scope.netpolicies,
    })
}

fn resolve_script() -> Result<PathBuf, String> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(explicit) = std::env::var("AMIN_PERL_BRIDGE_SCRIPT") {
        if !explicit.is_empty() {
            candidates.push(PathBuf::from(explicit));
        }
    }
    if let Ok(lib) = std::env::var("AMIN_PERL_LIB") {
        if !lib.is_empty() {
            candidates.push(PathBuf::from(lib).join(BRIDGE_SCRIPT));
        }
    }
    if let Ok(home) = std::env::var("AMIN_HOME") {
        if !home.is_empty() {
            candidates.push(PathBuf::from(home).join("perl-lib").join(BRIDGE_SCRIPT));
        }
    }
    candidates.push(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../perl-lib")
            .join(BRIDGE_SCRIPT),
    );
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors().skip(1).take(4) {
            candidates.push(anc.join("perl-lib").join(BRIDGE_SCRIPT));
        }
    }
    candidates.push(PathBuf::from("/usr/share/amin/perl-lib").join(BRIDGE_SCRIPT));
    candidates.push(PathBuf::from("/usr/local/share/amin/perl-lib").join(BRIDGE_SCRIPT));
    for candidate in candidates {
        if candidate.is_file() {
            return Ok(candidate.canonicalize().unwrap_or(candidate));
        }
    }
    Err(format!("{BRIDGE_SCRIPT} not found"))
}
