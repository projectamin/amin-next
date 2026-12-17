//! Shared helpers for the concrete filters: attribute snapshots, synthetic
//! event emission, and tool discovery.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::rc::Rc;

use amin_sax::{Attribute, AttributeList, Attributes, SaxError};

use crate::{Log, Node, AMIN_NS};

/// A Clark-keyed attribute snapshot (`{}name` / `{uri}name`), the shape the
/// Perl filters read from their Sax `Attributes` hash.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClarkAttrs(pub BTreeMap<String, String>);

impl ClarkAttrs {
    /// Snapshot `atts`.
    #[must_use]
    pub fn from(atts: &dyn Attributes) -> Self {
        let mut map = BTreeMap::new();
        for i in 0..atts.length() {
            let ln = atts.local_name(i);
            if ln.is_empty() {
                continue;
            }
            let key = attr_key(atts.uri(i), ln);
            map.insert(key, atts.value(i).to_string());
        }
        Self(map)
    }

    /// An unnamespaced attribute (`{}name`).
    #[must_use]
    pub fn get(&self, name: &str) -> &str {
        self.0.get(&format!("{{}}{name}")).map_or("", String::as_str)
    }

    /// A namespaced attribute.
    #[must_use]
    pub fn get_ns(&self, ns: &str, name: &str) -> &str {
        self.0
            .get(&format!("{{{ns}}}{name}"))
            .map_or("", String::as_str)
    }

    /// Iterate keys.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &String)> {
        self.0.iter()
    }
}

/// Clark key for an attribute.
#[must_use]
pub fn attr_key(ns: &str, local: &str) -> String {
    if ns.is_empty() {
        format!("{{}}{local}")
    } else {
        format!("{{{ns}}}{local}")
    }
}

/// First non-empty attribute value by local name (any namespace).
#[must_use]
pub fn first_attr(atts: &dyn Attributes, name: &str) -> Option<String> {
    for i in 0..atts.length() {
        if atts.local_name(i) == name && !atts.value(i).is_empty() {
            return Some(atts.value(i).to_string());
        }
    }
    None
}

/// Attribute value by local name, even when empty.
#[must_use]
pub fn attr(atts: &dyn Attributes, name: &str) -> Option<String> {
    for i in 0..atts.length() {
        if atts.local_name(i) == name {
            return Some(atts.value(i).to_string());
        }
    }
    None
}

/// A snapshot keyed by local name, retaining non-empty values.
#[must_use]
pub fn local_map(atts: &dyn Attributes) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for i in 0..atts.length() {
        let ln = atts.local_name(i);
        let v = atts.value(i);
        if !ln.is_empty() && !v.is_empty() {
            out.insert(ln.to_string(), v.to_string());
        }
    }
    out
}

/// Build an attribute list in namespace `ns` with `prefix`.
#[must_use]
pub fn attr_list(ns: &str, prefix: &str, pairs: &[(&str, &str)]) -> AttributeList {
    let mut list = AttributeList::with_capacity(pairs.len());
    for (k, v) in pairs {
        list.push(Attribute {
            prefix: prefix.to_string(),
            local_name: (*k).to_string(),
            namespace_uri: ns.to_string(),
            q_name: if prefix.is_empty() {
                (*k).to_string()
            } else {
                format!("{prefix}:{k}")
            },
            value: (*v).to_string(),
        });
    }
    list
}

/// Forward a start event to `handler`.
pub fn fwd_start(
    handler: &Option<Node>,
    uri: &str,
    local: &str,
    qname: &str,
    atts: &dyn Attributes,
) -> Result<(), SaxError> {
    if let Some(h) = handler {
        return h.borrow_mut().start_element(uri, local, qname, atts);
    }
    Ok(())
}

/// Forward an end event to `handler`.
pub fn fwd_end(
    handler: &Option<Node>,
    uri: &str,
    local: &str,
    qname: &str,
) -> Result<(), SaxError> {
    if let Some(h) = handler {
        return h.borrow_mut().end_element(uri, local, qname);
    }
    Ok(())
}

/// Forward character data to `handler`.
pub fn fwd_chars(handler: &Option<Node>, ch: &str) -> Result<(), SaxError> {
    if let Some(h) = handler {
        return h.borrow_mut().characters(ch);
    }
    Ok(())
}

/// Emit an empty element in `ns` with `prefix` and `pairs`, then close it.
pub fn emit_empty(
    handler: &Option<Node>,
    ns: &str,
    prefix: &str,
    local: &str,
    pairs: &[(&str, &str)],
) -> Result<(), SaxError> {
    let qname = if prefix.is_empty() {
        local.to_string()
    } else {
        format!("{prefix}:{local}")
    };
    let list = attr_list(ns, prefix, pairs);
    fwd_start(handler, ns, local, &qname, &list)?;
    fwd_end(handler, ns, local, &qname)
}

/// Emit an `amin:` element with sorted attributes.
pub fn emit_amin(
    handler: &Option<Node>,
    local: &str,
    pairs: &[(&str, &str)],
) -> Result<(), SaxError> {
    let mut sorted: Vec<(&str, &str)> = pairs.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    emit_empty(handler, AMIN_NS, "amin", local, &sorted)
}

/// Emit an `amin:stream` carrying `data`.
pub fn emit_stream(
    handler: &Option<Node>,
    channel: &str,
    data: &str,
) -> Result<(), SaxError> {
    let list = attr_list(AMIN_NS, "amin", &[("channel", channel)]);
    fwd_start(handler, AMIN_NS, "stream", "amin:stream", &list)?;
    if !data.is_empty() {
        fwd_chars(handler, data)?;
    }
    fwd_end(handler, AMIN_NS, "stream", "amin:stream")
}

/// Log an informational line if a log is present.
pub fn log_info(log: &Option<Rc<dyn Log>>, msg: &str) {
    if let Some(l) = log {
        l.info(msg);
    }
}

/// Log an error line if a log is present.
pub fn log_error(log: &Option<Rc<dyn Log>>, msg: &str) {
    if let Some(l) = log {
        l.error(msg);
    }
}

/// Resolve `tool` using an explicit attr, `env_var`, workspace `target/`,
/// `/opt/amin/bin`, `/usr/local/bin`, `/usr/bin`, then the bare name.
#[must_use]
pub fn tool_path(attr_override: Option<&str>, env_var: &str, tool: &str) -> String {
    if let Some(p) = attr_override {
        if !p.is_empty() {
            return p.to_string();
        }
    }
    if let Ok(p) = std::env::var(env_var) {
        if !p.is_empty() {
            return p;
        }
    }
    if let Ok(root) = std::env::current_dir() {
        for p in [
            root.join("target/debug").join(tool),
            root.join("target/release").join(tool),
            root.join("rust/target/debug").join(tool),
            root.join("rust/target/release").join(tool),
        ] {
            if is_executable(&p) {
                return p.display().to_string();
            }
        }
    }
    for dir in ["/opt/amin/bin", "/usr/local/bin", "/usr/bin"] {
        let p = Path::new(dir).join(tool);
        if is_executable(&p) {
            return p.display().to_string();
        }
    }
    tool.to_string()
}

/// Whether `path` is an executable file.
#[must_use]
pub fn is_executable(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        path.metadata()
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Whether `cmd` resolves on PATH or is an executable path.
#[must_use]
pub fn cmd_exists(cmd: &str) -> bool {
    if is_executable(Path::new(cmd)) {
        return true;
    }
    if cmd.contains('/') {
        return false;
    }
    let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());
    path.split(':')
        .any(|dir| is_executable(&Path::new(dir).join(cmd)))
}

/// Captured result of running a tool once.
#[derive(Debug, Clone)]
pub struct ToolOutput {
    /// Whether the process spawned and exited successfully.
    pub ok: bool,
    /// Exit code (or 1 on spawn failure).
    pub rc: i32,
    /// Captured stdout.
    pub stdout: Vec<u8>,
    /// Captured stderr.
    pub stderr: Vec<u8>,
}

impl ToolOutput {
    /// Stdout decoded lossily as UTF-8.
    #[must_use]
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
}

/// Run `program` with `args`, writing `stdin`, returning captured output.
#[must_use]
pub fn run_tool(program: &str, args: &[String], stdin: Option<&[u8]>) -> ToolOutput {
    use std::io::Write;
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let Ok(mut child) = cmd.spawn() else {
        return ToolOutput {
            ok: false,
            rc: 1,
            stdout: Vec::new(),
            stderr: b"spawn failed".to_vec(),
        };
    };
    if let Some(bytes) = stdin {
        if let Some(mut pipe) = child.stdin.take() {
            let _ = pipe.write_all(bytes);
        }
    }
    match child.wait_with_output() {
        Ok(out) => ToolOutput {
            ok: out.status.success(),
            rc: out.status.code().unwrap_or(1),
            stdout: out.stdout,
            stderr: out.stderr,
        },
        Err(_) => ToolOutput {
            ok: false,
            rc: 1,
            stdout: Vec::new(),
            stderr: Vec::new(),
        },
    }
}

/// Path to the `bctool` binary.
#[must_use]
pub fn bctool_path(root_override: Option<&str>) -> String {
    tool_path(root_override, "AMIN_BCTOOL", "bctool")
}

/// Default slab directory for tool invocations.
#[must_use]
pub fn default_slab() -> PathBuf {
    std::env::temp_dir().join("amin-bc").join("default.slab")
}
