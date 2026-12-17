//! AI filter family — the Rust port of `perl-lib/Amin/AI*`.
//!
//! Provides the lexical model binding (`Amin::AI::Model`), model registry and
//! scope checks, provider adapters (stub, OpenAI-compatible, Anthropic,
//! OpenRouter, DeepInfra/AsyncHttp), the vector index used by embedding and
//! memory filters, and the `Amin::AI::*` stream filters.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use amin_sax::{Attribute, AttributeList, Attributes, ContentHandler, SaxError};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::util::{fwd_chars, fwd_end, fwd_start, log_info};
use crate::{
    filter_handler, Filter, FilterArgs, Log, Node, Registry, RequestScope, SharedScope,
};

/// The AI namespace URI.
pub const AI_NS: &str = "http://projectamin.org/ns/ai/1";
/// The bitcache namespace URI.
pub const BC_NS: &str = "http://projectamin.org/ns/bc/";
/// Error code: the model was denied or absent.
pub const RC_AI_MODEL_DENIED: i64 = -6145;
/// Error code: the model was denied by the verified ZCap scope.
pub const RC_AI_SCOPE_DENIED: i64 = -6146;
/// Error code: provider/hop failure.
pub const RC_AI_PROVIDER_ERROR: i64 = -6147;
/// Error code: an action or declaration attempted to inject hop material.
pub const RC_AI_MODEL_INJECT: i64 = -6148;
/// Tier of unsigned/stub AI artifacts.
pub const TIER_STUB: i64 = 0;
/// Tier of human-signed AI artifacts.
pub const TIER_HUMAN_SIGNED: i64 = 2;
/// Embedding dimension used by the deterministic pseudo-embedding.
pub const EMBED_DIM: usize = 384;

// ─────────────────────────────────────────────────────────────────────────
// Small helpers (attributes, JSON, strings, base64)
// ─────────────────────────────────────────────────────────────────────────

fn ai_attr(atts: &dyn Attributes, name: &str) -> Option<String> {
    for i in 0..atts.length() {
        if atts.uri(i).is_empty() && atts.local_name(i) == name {
            return Some(atts.value(i).to_string());
        }
    }
    for i in 0..atts.length() {
        if atts.uri(i) == AI_NS && atts.local_name(i) == name {
            return Some(atts.value(i).to_string());
        }
    }
    for i in 0..atts.length() {
        if atts.local_name(i) == name {
            return Some(atts.value(i).to_string());
        }
    }
    None
}

fn has_attr_in(atts: &dyn Attributes, set: &[&str]) -> bool {
    for i in 0..atts.length() {
        let ln = atts.local_name(i).to_ascii_lowercase();
        if set.iter().any(|s| *s == ln) {
            return true;
        }
    }
    false
}

fn catalog_file_attr(atts: &dyn Attributes, name: &str) -> Option<String> {
    for i in 0..atts.length() {
        if atts.uri(i) == AI_NS && atts.local_name(i) == name && !atts.value(i).is_empty() {
            return Some(atts.value(i).to_string());
        }
    }
    for i in 0..atts.length() {
        if atts.uri(i).is_empty() && atts.local_name(i) == name && !atts.value(i).is_empty() {
            return Some(atts.value(i).to_string());
        }
    }
    None
}

#[derive(Clone, Debug, Default)]
struct CapturedAttr {
    uri: String,
    local: String,
    value: String,
}

#[derive(Clone, Debug, Default)]
struct CapturedEl {
    attrs: Vec<CapturedAttr>,
}

impl CapturedEl {
    fn from_atts(atts: &dyn Attributes) -> Self {
        let mut attrs = Vec::with_capacity(atts.length());
        for i in 0..atts.length() {
            attrs.push(CapturedAttr {
                uri: atts.uri(i).to_string(),
                local: atts.local_name(i).to_string(),
                value: atts.value(i).to_string(),
            });
        }
        Self { attrs }
    }

    fn attr(&self, name: &str) -> Option<String> {
        for a in &self.attrs {
            if a.uri.is_empty() && a.local == name {
                return Some(a.value.clone());
            }
        }
        for a in &self.attrs {
            if a.uri == AI_NS && a.local == name {
                return Some(a.value.clone());
            }
        }
        for a in &self.attrs {
            if a.local == name {
                return Some(a.value.clone());
            }
        }
        None
    }
}

#[derive(Clone, Debug, Default)]
struct Capture {
    cap: bool,
    buf: String,
    children: BTreeMap<String, Vec<String>>,
    cur: Option<String>,
    start_el: Option<CapturedEl>,
}

impl Capture {
    fn child_vals(&self, name: &str) -> Vec<String> {
        self.children.get(name).cloned().unwrap_or_default()
    }

    fn start(&mut self, element: &str, uri: &str, local: &str, atts: &dyn Attributes) {
        if self.cap && uri == AI_NS {
            self.cur = Some(local.to_string());
            self.buf.clear();
        } else if uri == AI_NS && !element.is_empty() && local == element {
            self.cap = true;
            self.children.clear();
            self.buf.clear();
            self.cur = None;
            self.start_el = Some(CapturedEl::from_atts(atts));
        }
    }

    fn chars(&mut self, ch: &str) {
        if self.cap {
            self.buf.push_str(ch);
        }
    }

    fn end(&mut self, element: &str, uri: &str, local: &str) -> bool {
        let mut close = false;
        if self.cap && uri == AI_NS {
            if self.cur.as_deref() == Some(local) {
                let t = self.buf.trim().to_string();
                self.children.entry(local.to_string()).or_default().push(t);
                self.cur = None;
                self.buf.clear();
            }
            if !element.is_empty() && local == element {
                self.cap = false;
                close = true;
            }
        }
        close
    }
}

fn push_attr(list: &mut AttributeList, ns: &str, prefix: &str, local: &str, value: &str) {
    list.push(Attribute {
        prefix: prefix.to_string(),
        local_name: local.to_string(),
        namespace_uri: ns.to_string(),
        q_name: if prefix.is_empty() {
            local.to_string()
        } else {
            format!("{prefix}:{local}")
        },
        value: value.to_string(),
    });
}

fn prov_attr_list(filter_id: &str, vals: &[(&str, String)]) -> AttributeList {
    let mut list = AttributeList::with_capacity(4 + vals.len());
    push_attr(&mut list, AI_NS, "ai", "provenance.author_kind", "ai");
    push_attr(&mut list, AI_NS, "ai", "provenance.filter_id", filter_id);
    push_attr(&mut list, AI_NS, "ai", "provenance.tier", &TIER_STUB.to_string());
    push_attr(&mut list, "", "xmlns", "ai", AI_NS);
    let mut sorted = BTreeMap::new();
    for (k, v) in vals {
        sorted.insert((*k).to_string(), v.clone());
    }
    for (k, v) in sorted {
        push_attr(&mut list, AI_NS, "ai", &k, &v);
    }
    list
}

fn emit_ai(
    handler: &Option<Node>,
    filter_id: &str,
    element: &str,
    vals: Vec<(&str, String)>,
) -> Result<(), SaxError> {
    if handler.is_none() {
        return Ok(());
    }
    let list = prov_attr_list(filter_id, &vals);
    let qname = format!("ai:{element}");
    fwd_start(handler, AI_NS, element, &qname, &list)?;
    fwd_end(handler, AI_NS, element, &qname)
}

fn emit_bc_object(
    handler: &Option<Node>,
    vals: Vec<(&str, String)>,
) -> Result<(), SaxError> {
    if handler.is_none() {
        return Ok(());
    }
    let mut sorted = BTreeMap::new();
    for (k, v) in vals {
        sorted.insert(k.to_string(), v);
    }
    let mut list = AttributeList::with_capacity(sorted.len());
    for (k, v) in sorted {
        push_attr(&mut list, BC_NS, "bc", &k, &v);
    }
    fwd_start(handler, BC_NS, "object", "bc:object", &list)?;
    fwd_end(handler, BC_NS, "object", "bc:object")
}

fn json_scalar(v: &Value) -> Option<String> {
    match v {
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
    }
}

fn field_scalar(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(json_scalar)
}

fn field_obj<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.get(key).filter(|x| x.is_object())
}

fn first_non_null<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    for k in keys {
        if let Some(x) = v.get(*k) {
            if !x.is_null() {
                return Some(x);
            }
        }
    }
    None
}

fn collapse_ws(s: &str) -> String {
    let mut out = String::new();
    let mut in_ws = false;
    for c in s.chars() {
        if c.is_whitespace() {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(c);
            in_ws = false;
        }
    }
    out
}

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

fn clean_msg(s: Option<&str>, key: &str) -> String {
    let mut out = collapse_ws(s.unwrap_or(""));
    if !key.is_empty() {
        out = out.replace(key, "[redacted]");
    }
    truncate_chars(&out, 300)
}

fn redact_and_truncate(s: &str, key: &str) -> String {
    let out = if key.is_empty() {
        s.to_string()
    } else {
        s.replace(key, "[redacted]")
    };
    truncate_chars(&out, 300)
}

fn join_url(base: &str, path: &str) -> String {
    let b = base.trim_end_matches('/');
    let p = path.trim_start_matches('/');
    if p.is_empty() {
        b.to_string()
    } else {
        format!("{b}/{p}")
    }
}

fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn b64_decode(s: &str) -> Vec<u8> {
    let cleaned: Vec<u8> = s
        .chars()
        .filter_map(|c| {
            if c.is_whitespace() {
                None
            } else if c.is_ascii() {
                Some(c as u8)
            } else {
                None
            }
        })
        .collect();
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for c in cleaned {
        if c == b'=' {
            break;
        }
        if let Some(v) = b64_val(c) {
            buf = (buf << 6) | u32::from(v);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(((buf >> bits) & 0xFF) as u8);
            }
        }
    }
    out
}

fn blake3_hex(bytes: &[u8]) -> (String, usize) {
    let hash = blake3::hash(bytes);
    (hash.to_hex().to_string(), bytes.len())
}

// ─────────────────────────────────────────────────────────────────────────
// Minimal HTTP/1.1 client (std::net::TcpStream + rustls for HTTPS)
// ─────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct HttpResponse {
    success: bool,
    status: u16,
    reason: String,
    content: Vec<u8>,
    headers: BTreeMap<String, String>,
}

impl HttpResponse {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.content).into_owned()
    }
}

struct HttpUrl {
    host: String,
    port: u16,
    authority: String,
    path: String,
    https: bool,
}

fn parse_http_url(url: &str) -> Result<HttpUrl, String> {
    let idx = match url.find("://") {
        Some(i) => i,
        None => return Err(format!("invalid URL: {url}")),
    };
    let scheme = &url[..idx];
    let rest = &url[idx + 3..];
    let https = scheme.eq_ignore_ascii_case("https");
    if !https && !scheme.eq_ignore_ascii_case("http") {
        return Err(format!("unsupported URL scheme: {scheme}"));
    }
    let default_port = if https { 443u16 } else { 80u16 };
    let end = rest.find(|c| c == '/' || c == '?' || c == '#').unwrap_or(rest.len());
    let mut authority = rest[..end].to_string();
    let tail = &rest[end..];
    let path = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('/') {
        tail.to_string()
    } else {
        format!("/{tail}")
    };
    if let Some(at) = authority.rfind('@') {
        authority = authority[at + 1..].to_string();
    }
    let (host, port) = if authority.starts_with('[') {
        if let Some(close) = authority.find(']') {
            let h = authority[..=close].to_string();
            let p = if authority.len() > close + 2
                && authority.as_bytes().get(close + 1) == Some(&b':')
            {
                authority[close + 2..].parse::<u16>().unwrap_or(default_port)
            } else {
                default_port
            };
            (h, p)
        } else {
            (authority.clone(), default_port)
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if !h.is_empty() && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
            (h.to_string(), p.parse::<u16>().unwrap_or(default_port))
        } else {
            (authority.clone(), default_port)
        }
    } else {
        (authority.clone(), default_port)
    };
    if host.is_empty() {
        return Err(format!("invalid URL host: {url}"));
    }
    Ok(HttpUrl {
        host,
        port,
        authority,
        path,
        https,
    })
}

fn io_error_response(msg: String) -> HttpResponse {
    HttpResponse {
        success: false,
        status: 599,
        reason: "Internal Exception".to_string(),
        content: msg.into_bytes(),
        headers: BTreeMap::new(),
    }
}

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    let mut best: Option<(usize, usize)> = None;
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        best = Some((pos, pos + 4));
    }
    if let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
        match best {
            Some((b, _)) if b <= pos => {}
            _ => best = Some((pos, pos + 2)),
        }
    }
    best.map(|(head_len, body_start)| (head_len, body_start))
}

fn find_chunk_line(data: &[u8], start: usize) -> Option<(usize, usize)> {
    let mut i = start;
    while i < data.len() {
        if data[i] == b'\n' {
            let line_end = if i > start && data[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            return Some((line_end, i + 1));
        }
        i += 1;
    }
    None
}

fn try_decode_chunked(data: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    loop {
        let (line_end, next_pos) = find_chunk_line(data, pos)?;
        let line = String::from_utf8_lossy(&data[pos..line_end]);
        let size_str = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16).ok()?;
        pos = next_pos;
        if size == 0 {
            return Some(out);
        }
        if data.len() < pos + size {
            return None;
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size;
        if data.len() >= pos + 2 && &data[pos..pos + 2] == b"\r\n" {
            pos += 2;
        } else if data.len() >= pos + 1 && data[pos] == b'\n' {
            pos += 1;
        } else if data.len() < pos + 2 {
            return None;
        } else {
            return None;
        }
    }
}

enum HttpStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for HttpStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            HttpStream::Plain(s) => s.read(buf),
            HttpStream::Tls(s) => s.read(buf),
        }
    }
}

impl Write for HttpStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            HttpStream::Plain(s) => s.write(buf),
            HttpStream::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            HttpStream::Plain(s) => s.flush(),
            HttpStream::Tls(s) => s.flush(),
        }
    }
}

fn tls_connect(host: &str, tcp: TcpStream) -> Result<HttpStream, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = host.trim_start_matches('[').trim_end_matches(']');
    let server_name = ServerName::try_from(name.to_string())
        .map_err(|e| format!("invalid TLS server name {host}: {e}"))?;
    let conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("TLS setup failed for {host}: {e}"))?;
    Ok(HttpStream::Tls(Box::new(StreamOwned::new(conn, tcp))))
}

fn http_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
    timeout_secs: u64,
) -> Result<HttpResponse, String> {
    let parts = parse_http_url(url)?;
    let timeout = if timeout_secs == 0 { 120 } else { timeout_secs };
    let addr = format!("{}:{}", parts.host, parts.port);
    let sock_addr = match addr.to_socket_addrs().ok().and_then(|mut it| it.next()) {
        Some(a) => a,
        None => return Ok(io_error_response(format!("failed to resolve {addr}"))),
    };
    let tcp = match TcpStream::connect_timeout(&sock_addr, Duration::from_secs(timeout)) {
        Ok(s) => s,
        Err(e) => return Ok(io_error_response(format!("connect {addr}: {e}"))),
    };
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(timeout)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(timeout)));
    let mut stream = if parts.https {
        match tls_connect(&parts.host, tcp) {
            Ok(s) => s,
            Err(e) => return Ok(io_error_response(e)),
        }
    } else {
        HttpStream::Plain(tcp)
    };

    let mut head = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: waihanga-amin\r\nConnection: close\r\n",
        parts.path, parts.authority
    );
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        head.push_str(&format!("Content-Length: {}\r\n", b.as_bytes().len()));
    }
    head.push_str("\r\n");
    let mut req = Vec::with_capacity(head.len() + body.map_or(0, |b| b.len()));
    req.extend_from_slice(head.as_bytes());
    if let Some(b) = body {
        req.extend_from_slice(b.as_bytes());
    }
    if let Err(e) = stream.write_all(&req).and_then(|_| stream.flush()) {
        return Ok(io_error_response(format!("write failed: {e}")));
    }

    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 8192];
    let (head_len, body_start) = loop {
        if let Some(found) = find_header_end(&buf) {
            break found;
        }
        match stream.read(&mut tmp) {
            Ok(0) => return Ok(io_error_response("empty response".to_string())),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) => return Ok(io_error_response(format!("read failed: {e}"))),
        }
    };
    let head_text = String::from_utf8_lossy(&buf[..head_len]).into_owned();
    let mut body_raw = buf[body_start..].to_vec();

    let mut lines = head_text.split('\n');
    let status_line = lines.next().unwrap_or("").trim_end_matches('\r');
    let mut sp = status_line.splitn(3, ' ');
    let _version = sp.next().unwrap_or("");
    let status: u16 = sp.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let reason = sp.next().unwrap_or("").trim().to_string();
    let mut resp_headers: BTreeMap<String, String> = BTreeMap::new();
    for line in lines {
        let l = line.trim_end_matches('\r');
        if l.is_empty() {
            continue;
        }
        if let Some((k, v)) = l.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            resp_headers
                .entry(key)
                .and_modify(|old: &mut String| {
                    if !old.is_empty() {
                        old.push_str(", ");
                    }
                    old.push_str(&val);
                })
                .or_insert(val);
        }
    }

    let content_length = resp_headers
        .get("content-length")
        .and_then(|s| s.trim().parse::<usize>().ok());
    let chunked = resp_headers
        .get("transfer-encoding")
        .map(|s| s.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let no_body = method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304;

    let content: Vec<u8> = if no_body {
        Vec::new()
    } else if chunked {
        loop {
            if let Some(decoded) = try_decode_chunked(&body_raw) {
                break decoded;
            }
            match stream.read(&mut tmp) {
                Ok(0) => break try_decode_chunked(&body_raw).unwrap_or_default(),
                Ok(n) => body_raw.extend_from_slice(&tmp[..n]),
                Err(_) => break try_decode_chunked(&body_raw).unwrap_or_default(),
            }
        }
    } else if let Some(len) = content_length {
        while body_raw.len() < len {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => body_raw.extend_from_slice(&tmp[..n]),
                Err(_) => break,
            }
        }
        if body_raw.len() > len {
            body_raw.truncate(len);
        }
        body_raw
    } else {
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => body_raw.extend_from_slice(&tmp[..n]),
                Err(_) => break,
            }
        }
        body_raw
    };

    let success = status > 0 && (200..300).contains(&status);
    Ok(HttpResponse {
        success,
        status,
        reason,
        content,
        headers: resp_headers,
    })
}

// ─────────────────────────────────────────────────────────────────────────
// Lexical model binding + model registry
// ─────────────────────────────────────────────────────────────────────────

/// The lexical AI binding produced by nested `ai:provider` / `ai:model` scopes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Binding {
    /// Provider id (`ai:provider@id`).
    pub provider: String,
    /// Endpoint base URL.
    pub base: String,
    /// Provider credential (write-only; never emitted).
    pub key: String,
    /// Upstream model name (`ai:model@upstream`).
    pub upstream: String,
    /// Poll/HTTP timeout in seconds (empty means default 120).
    pub timeout: String,
    /// Wire API selector (`ai:provider@api`).
    pub api: String,
    /// Bound model id (`ai:model@id`).
    pub model: String,
    /// Model kind (`chat`, `music`, `embedding`, …).
    pub kind: String,
}

#[derive(Clone)]
struct ScopeEntry {
    kind: String,
    binding: Binding,
    denied: bool,
}

#[derive(Default)]
struct ModelState {
    stack: Vec<ScopeEntry>,
    req_denied: bool,
}

thread_local! {
    static MODEL_STATE: RefCell<ModelState> = RefCell::new(ModelState::default());
    static MODEL_REGISTRY: RefCell<ModelRegistryState> = RefCell::new(ModelRegistryState::default());
}

/// Metadata for a registered AI model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelMeta {
    /// Trust tier (0 = stub/unsigned).
    pub tier: i64,
    /// Maximum context length.
    pub max_context: u64,
    /// Model kind (`chat`, `music`, `embedding`, …).
    pub kind: String,
    /// Default provider id for the model.
    pub provider: String,
    /// Upstream provider model name.
    pub upstream: Option<String>,
    /// Allowed placement tiers (None/empty = unrestricted).
    pub allowed_scopes: Option<Vec<String>>,
}

impl Default for ModelMeta {
    fn default() -> Self {
        Self {
            tier: TIER_STUB,
            max_context: 4096,
            kind: "chat".to_string(),
            provider: "stub".to_string(),
            upstream: None,
            allowed_scopes: None,
        }
    }
}

#[derive(Default)]
struct ModelRegistryState {
    extra: BTreeMap<String, ModelMeta>,
}

fn stock_models() -> BTreeMap<&'static str, ModelMeta> {
    let mut m = BTreeMap::new();
    m.insert(
        "amin-embed-384",
        ModelMeta {
            tier: TIER_STUB,
            max_context: 8192,
            kind: "embedding".to_string(),
            provider: "stub".to_string(),
            upstream: None,
            allowed_scopes: None,
        },
    );
    m.insert(
        "amin-chat-7b",
        ModelMeta {
            tier: TIER_STUB,
            max_context: 32768,
            kind: "chat".to_string(),
            provider: "stub".to_string(),
            upstream: None,
            allowed_scopes: None,
        },
    );
    m
}

/// Innermost lexical binding, or `None` when no provider/model encloses.
pub fn current_binding() -> Option<Binding> {
    MODEL_STATE.with(|c| c.borrow().stack.last().map(|e| e.binding.clone()))
}

/// Fail-closed taint state: true when any scope is denied or the current
/// action carried an injection.
pub fn current_denied() -> bool {
    MODEL_STATE.with(|c| {
        let st = c.borrow();
        st.req_denied || st.stack.iter().any(|e| e.denied)
    })
}

fn model_clear_current() {
    MODEL_STATE.with(|c| {
        let mut st = c.borrow_mut();
        st.stack.clear();
        st.req_denied = false;
    });
    reset_extras();
}

/// Reset the lexical model stack and catalog extras (test helper).
pub fn reset_for_tests() {
    model_clear_current();
}

/// Drop models added from catalogs or declarations, keeping the stock models.
pub fn reset_extras() {
    MODEL_REGISTRY.with(|c| c.borrow_mut().extra.clear());
}

/// Every registered model id (stock + currently registered extras).
pub fn list_models() -> Vec<String> {
    let mut ids: BTreeSet<String> = stock_models().keys().map(|k| (*k).to_string()).collect();
    MODEL_REGISTRY.with(|c| {
        for k in c.borrow().extra.keys() {
            ids.insert(k.clone());
        }
    });
    ids.into_iter().collect()
}

/// Metadata for `model_id`, preferring a dynamically registered entry.
pub fn model_meta(model_id: &str) -> Option<ModelMeta> {
    if model_id.is_empty() {
        return None;
    }
    let extra = MODEL_REGISTRY.with(|c| c.borrow().extra.get(model_id).cloned());
    if extra.is_some() {
        return extra;
    }
    stock_models().get(model_id).cloned()
}

/// Whether `model_id` is present in the registry allowlist.
pub fn is_allowed(model_id: &str) -> bool {
    !model_id.is_empty() && model_meta(model_id).is_some()
}

/// Whether the verified request scope permits `model_id`.
pub fn scope_allows(model_id: &str, scope: &RequestScope) -> bool {
    let meta = match model_meta(model_id) {
        Some(m) => m,
        None => return false,
    };
    let allowed = match meta.allowed_scopes {
        Some(a) if !a.is_empty() => a,
        _ => return true,
    };
    scope.tiers.iter().any(|t| allowed.iter().any(|a| a == t))
}

/// Register (or replace) a dynamic model.
pub fn register_model(model_id: &str, meta: ModelMeta) {
    if model_id.is_empty() {
        return;
    }
    MODEL_REGISTRY.with(|c| {
        c.borrow_mut().extra.insert(model_id.to_string(), meta);
    });
}

fn register_model_parts(
    model_id: &str,
    kind: &str,
    provider: &str,
    upstream: Option<&str>,
) {
    if model_id.is_empty() {
        return;
    }
    let meta = ModelMeta {
        tier: TIER_STUB,
        max_context: 4096,
        kind: kind.to_string(),
        provider: provider.to_string(),
        upstream: upstream.filter(|u| !u.is_empty()).map(str::to_string),
        allowed_scopes: None,
    };
    register_model(model_id, meta);
}

struct XmlCatalogHandler {
    models: Vec<(String, String, Option<String>, String)>,
}

impl ContentHandler for XmlCatalogHandler {
    fn start_element(
        &mut self,
        _uri: &str,
        local_name: &str,
        _q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        if local_name == "model" {
            if let Some(id) = catalog_file_attr(atts, "id") {
                let provider = catalog_file_attr(atts, "provider").unwrap_or_else(|| "stub".to_string());
                let upstream = catalog_file_attr(atts, "upstream");
                let kind = catalog_file_attr(atts, "kind").unwrap_or_else(|| "chat".to_string());
                self.models.push((id, provider, upstream, kind));
            }
        }
        Ok(())
    }

    fn end_element(
        &mut self,
        _uri: &str,
        _local_name: &str,
        _q_name: &str,
    ) -> Result<(), SaxError> {
        Ok(())
    }
}

/// Load a file-based model catalog (`<model id= … provider= … kind= …/>`).
///
/// Only file catalogs are trusted here; document `<ai:catalog>` elements are
/// never a source. Returns the number of models registered.
pub fn load_catalog_file<P: AsRef<Path>>(path: P) -> usize {
    let p = path.as_ref();
    if !p.is_file() {
        return 0;
    }
    let xml = match std::fs::read_to_string(p) {
        Ok(s) => s,
        Err(_) => return 0,
    };
    let mut handler = XmlCatalogHandler { models: Vec::new() };
    if amin_sax::parse(&xml, &mut handler).is_err() {
        return 0;
    }
    let mut n = 0usize;
    for (id, provider, upstream, kind) in handler.models {
        register_model_parts(&id, &kind, &provider, upstream.as_deref());
        n += 1;
    }
    n
}

fn model_push_provider(binding: Binding) {
    MODEL_STATE.with(|c| {
        c.borrow_mut().stack.push(ScopeEntry {
            kind: "provider".to_string(),
            binding,
            denied: false,
        });
    });
}

fn model_push_model(binding: Binding) -> usize {
    MODEL_STATE.with(|c| {
        let mut st = c.borrow_mut();
        st.stack.push(ScopeEntry {
            kind: "model".to_string(),
            binding,
            denied: false,
        });
        st.stack.len() - 1
    })
}

fn model_set_denied(index: usize) {
    MODEL_STATE.with(|c| {
        let mut st = c.borrow_mut();
        if let Some(e) = st.stack.get_mut(index) {
            e.denied = true;
        }
    });
}

fn model_set_binding(index: usize, binding: Binding) {
    MODEL_STATE.with(|c| {
        let mut st = c.borrow_mut();
        if let Some(e) = st.stack.get_mut(index) {
            e.binding = binding;
        }
    });
}

fn model_pop_scope(kind: &str) {
    MODEL_STATE.with(|c| {
        let mut st = c.borrow_mut();
        if st.stack.last().map(|e| e.kind == kind).unwrap_or(false) {
            st.stack.pop();
        }
    });
}

fn model_begin_action() {
    MODEL_STATE.with(|c| c.borrow_mut().req_denied = false);
}

fn model_deny_action() {
    MODEL_STATE.with(|c| c.borrow_mut().req_denied = true);
}

fn scope_defined(scope: &RequestScope) -> bool {
    scope.seq > 0
        || !scope.tiers.is_empty()
        || !scope.tenant_id.is_empty()
        || !scope.permissions.is_empty()
        || scope.version != 0
}

fn scope_tenant(scope: &SharedScope) -> String {
    let s = scope.borrow();
    if s.tenant_id.is_empty() {
        "default".to_string()
    } else {
        s.tenant_id.clone()
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Deterministic vector index
// ─────────────────────────────────────────────────────────────────────────

/// One stored vector-index entry.
#[derive(Clone, Debug, Default)]
pub struct VectorEntry {
    /// BLAKE3 hash of the stored document bytes.
    pub doc_hash: String,
    /// BLAKE3 hash of the serialized embedding bytes.
    pub emb_hash: String,
    /// Normalized pseudo-embedding vector.
    pub vector: Vec<f64>,
    /// Leading text preview.
    pub preview: String,
    /// Model id associated with the entry.
    pub model_id: String,
}

/// File-backed cosine-similarity index (the Rust peer of `Amin::AI::VectorIndex`).
pub struct VectorIndex {
    tenant_id: String,
    model_id: String,
    file: PathBuf,
    entries: Vec<VectorEntry>,
    loaded: bool,
}

static INDEX_COUNTER: AtomicU64 = AtomicU64::new(0);

impl VectorIndex {
    /// Open an index for `tenant_id`/`model_id` in `AMIN_AI_INDEX_DIR` or a
    /// fresh temporary directory.
    pub fn new(tenant_id: &str, model_id: &str) -> Self {
        let dir = match std::env::var("AMIN_AI_INDEX_DIR") {
            Ok(v) => PathBuf::from(v),
            Err(_) => {
                let n = INDEX_COUNTER.fetch_add(1, Ordering::Relaxed);
                std::env::temp_dir()
                    .join(format!("amin-vindex-{}-{}", std::process::id(), n))
                    .join("amin-vector-index")
            }
        };
        Self::with_dir(tenant_id, model_id, &dir)
    }

    /// Open an index using an explicit directory.
    pub fn with_dir(tenant_id: &str, model_id: &str, dir: &Path) -> Self {
        let _ = std::fs::create_dir_all(dir);
        let file = dir.join(format!("{tenant_id}__{model_id}.json"));
        Self {
            tenant_id: tenant_id.to_string(),
            model_id: model_id.to_string(),
            file,
            entries: Vec::new(),
            loaded: false,
        }
    }

    /// The fixed embedding dimension (384).
    pub fn embed_dim() -> usize {
        EMBED_DIM
    }

    /// Deterministic character-trigram hashing pseudo-embedding.
    pub fn pseudo_embed(text: &str) -> Vec<f64> {
        let mut vec = vec![0.0f64; EMBED_DIM];
        if text.is_empty() {
            return vec;
        }
        let lower = text.to_lowercase();
        let chars: Vec<char> = lower.chars().collect();
        if chars.len() >= 3 {
            for i in 0..=chars.len() - 3 {
                let ng: String = chars[i..i + 3].iter().collect();
                let digest = Sha256::digest(ng.as_bytes());
                let idx = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]) as usize
                    % EMBED_DIM;
                vec[idx] += 1.0;
            }
        }
        let norm: f64 = vec.iter().map(|x| x * x).sum::<f64>().sqrt();
        if norm > 0.0 {
            for x in &mut vec {
                *x /= norm;
            }
        }
        vec
    }

    /// Cosine similarity (0 unless both vectors have positive norm).
    pub fn cosine(a: &[f64], b: &[f64]) -> f64 {
        let mut dot = 0.0f64;
        let mut na = 0.0f64;
        let mut nb = 0.0f64;
        for i in 0..a.len() {
            dot += a[i] * b[i];
            na += a[i] * a[i];
            nb += b[i] * b[i];
        }
        if na > 0.0 && nb > 0.0 {
            dot / (na.sqrt() * nb.sqrt())
        } else {
            0.0
        }
    }

    fn load(&mut self) {
        if self.loaded {
            return;
        }
        self.loaded = true;
        let raw = match std::fs::read_to_string(&self.file) {
            Ok(s) if !s.is_empty() => s,
            _ => return,
        };
        let parsed: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(_) => return,
        };
        let arr = match parsed.as_array() {
            Some(a) => a,
            None => return,
        };
        let mut entries = Vec::new();
        for item in arr {
            let o = match item.as_object() {
                Some(o) => o,
                None => continue,
            };
            let doc_hash = o.get("doc_hash").and_then(json_scalar).unwrap_or_default();
            let emb_hash = o.get("emb_hash").and_then(json_scalar).unwrap_or_default();
            let preview = o.get("preview").and_then(json_scalar).unwrap_or_default();
            let model_id = o
                .get("model_id")
                .and_then(json_scalar)
                .unwrap_or_else(|| self.model_id.clone());
            let vector = o
                .get("vector")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|n| n.as_f64()).collect())
                .unwrap_or_default();
            entries.push(VectorEntry {
                doc_hash,
                emb_hash,
                vector,
                preview,
                model_id,
            });
        }
        self.entries = entries;
    }

    fn save(&self) {
        let arr: Vec<Value> = self
            .entries
            .iter()
            .map(|e| {
                serde_json::json!({
                    "doc_hash": e.doc_hash,
                    "emb_hash": e.emb_hash,
                    "vector": e.vector,
                    "preview": e.preview,
                    "model_id": e.model_id,
                })
            })
            .collect();
        if let Ok(s) = serde_json::to_string(&Value::Array(arr)) {
            let _ = std::fs::write(&self.file, s);
        }
    }

    /// Append an entry, persist the index, and return the stored copy.
    pub fn add(&mut self, entry: VectorEntry) -> VectorEntry {
        self.load();
        self.entries.push(entry.clone());
        self.save();
        entry
    }

    /// Return up to `k` entries sorted by descending cosine similarity.
    pub fn search(&mut self, query_vec: &[f64], k: usize) -> Vec<VectorEntry> {
        self.load();
        if self.entries.is_empty() || k == 0 {
            return Vec::new();
        }
        let mut scored: Vec<(f64, usize)> = self
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| (Self::cosine(query_vec, &e.vector), i))
            .collect();
        scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        let take = k.min(scored.len());
        scored
            .into_iter()
            .take(take)
            .map(|(_, i)| self.entries[i].clone())
            .collect()
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Catalog matching (regex-free ports of the Models.pm word patterns)
// ─────────────────────────────────────────────────────────────────────────

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn word_end(chars: &[char], idx: usize) -> bool {
    idx >= chars.len() || !is_word_char(chars[idx])
}

fn starts_chars(chars: &[char], i: usize, s: &str) -> bool {
    let v: Vec<char> = s.chars().collect();
    if v.is_empty() || i + v.len() > chars.len() {
        return false;
    }
    chars[i..i + v.len()] == v[..]
}

fn match_exact_at(chars: &[char], i: usize, s: &str) -> bool {
    let n = s.chars().count();
    starts_chars(chars, i, s) && word_end(chars, i + n)
}

fn match_any_exact_at(chars: &[char], i: usize, words: &[&str]) -> bool {
    words.iter().any(|w| match_exact_at(chars, i, w))
}

fn match_word_prefix_at(chars: &[char], i: usize, prefix: &str) -> bool {
    starts_chars(chars, i, prefix)
}

fn scan_words<F: Fn(&[char], usize) -> bool>(s: &str, pred: F) -> bool {
    let chars: Vec<char> = s.chars().collect();
    for i in 0..chars.len() {
        if i > 0 && is_word_char(chars[i - 1]) {
            continue;
        }
        if pred(&chars, i) {
            return true;
        }
    }
    false
}

fn is_sep_dash_space(c: char) -> bool {
    c == '-' || c.is_whitespace()
}

fn is_sep_underscore_dash_space(c: char) -> bool {
    c == '_' || c == '-' || c.is_whitespace()
}

fn match_optional_sep_rest(
    chars: &[char],
    i: usize,
    first: &str,
    sep: fn(char) -> bool,
    optional: bool,
    rest_choices: &[&str],
) -> bool {
    if !starts_chars(chars, i, first) {
        return false;
    }
    let p = i + first.chars().count();
    if p < chars.len() && sep(chars[p]) {
        let p2 = p + 1;
        for r in rest_choices {
            let rn = r.chars().count();
            if starts_chars(chars, p2, r) && word_end(chars, p2 + rn) {
                return true;
            }
        }
    }
    if optional {
        for r in rest_choices {
            let rn = r.chars().count();
            if starts_chars(chars, p, r) && word_end(chars, p + rn) {
                return true;
            }
        }
    }
    false
}

fn match_text_to_speech(chars: &[char], i: usize) -> bool {
    if !starts_chars(chars, i, "text") {
        return false;
    }
    let p = i + 4;
    if p >= chars.len() || !is_sep_dash_space(chars[p]) {
        return false;
    }
    let p = p + 1;
    if !starts_chars(chars, p, "to") {
        return false;
    }
    let p = p + 2;
    if p >= chars.len() || !is_sep_dash_space(chars[p]) {
        return false;
    }
    let p = p + 1;
    match_exact_at(chars, p, "speech")
}

fn match_audio_generation(chars: &[char], i: usize) -> bool {
    match_optional_sep_rest(
        chars,
        i,
        "audio",
        is_sep_underscore_dash_space,
        true,
        &["generation", "gen", "synthesis"],
    )
}

fn match_image_gen(chars: &[char], i: usize) -> bool {
    if !starts_chars(chars, i, "image") {
        return false;
    }
    let p = i + 5;
    if p < chars.len() && is_sep_underscore_dash_space(chars[p]) {
        if starts_chars(chars, p + 1, "gen") {
            return true;
        }
    }
    starts_chars(chars, p, "gen")
}

fn match_riffusion(chars: &[char], i: usize) -> bool {
    if !starts_chars(chars, i, "riff") {
        return false;
    }
    match_exact_at(chars, i, "riff") || match_exact_at(chars, i, "riffusion")
}

fn match_chat_reject_at(chars: &[char], i: usize) -> bool {
    match_any_exact_at(
        chars,
        i,
        &[
            "embedding",
            "embeddings",
            "embed",
            "tts",
            "speech",
            "audio",
            "music",
            "song",
            "video",
            "image",
            "flux",
            "moderation",
        ],
    ) || match_word_prefix_at(chars, i, "rerank")
        || match_word_prefix_at(chars, i, "whisper")
        || match_word_prefix_at(chars, i, "transcri")
        || match_text_to_speech(chars, i)
        || match_optional_sep_rest(chars, i, "dall", is_sep_dash_space, true, &["e"])
        || match_optional_sep_rest(
            chars,
            i,
            "stable",
            is_sep_dash_space,
            true,
            &["diffusion"],
        )
}

fn match_music_caps_exclude_at(chars: &[char], i: usize) -> bool {
    match_any_exact_at(
        chars,
        i,
        &["embedding", "embeddings", "embed", "tts", "speech", "whisper"],
    ) || match_text_to_speech(chars, i)
        || match_word_prefix_at(chars, i, "transcri")
        || match_word_prefix_at(chars, i, "rerank")
        || match_image_gen(chars, i)
}

fn match_music_hint_at(chars: &[char], i: usize) -> bool {
    match_any_exact_at(
        chars,
        i,
        &[
            "suno",
            "udio",
            "music",
            "song",
            "lyria",
            "mureka",
            "acestep",
            "audioldm",
            "musicgen",
        ],
    ) || match_optional_sep_rest(
        chars,
        i,
        "ace",
        is_sep_dash_space,
        true,
        &["step"],
    ) || match_riffusion(chars, i)
        || match_optional_sep_rest(
            chars,
            i,
            "stable",
            is_sep_dash_space,
            true,
            &["audio"],
        )
}

fn flat_json(v: &Value) -> String {
    match v {
        Value::Null | Value::Bool(_) => String::new(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Array(a) => a.iter().map(flat_json).collect::<Vec<_>>().join(" "),
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            keys.iter()
                .map(|k| format!("{} {}", k, flat_json(&m[*k])))
                .collect::<Vec<_>>()
                .join(" ")
        }
    }
}

fn flat_field(e: &Value, key: &str) -> String {
    e.get(key).map(flat_json).unwrap_or_default()
}

fn modality_output_rhs(s: &str) -> Option<String> {
    let idx = s.find("->")?;
    let rhs = s[idx + 2..].trim_start();
    if rhs.is_empty() {
        None
    } else {
        Some(rhs.to_string())
    }
}

#[derive(Clone, Debug)]
struct CatalogItem {
    id: String,
    name: String,
    entry: Value,
}

fn catalog_entries(obj: &Value) -> Vec<CatalogItem> {
    let list: &Vec<Value> = if let Some(a) = obj.as_array() {
        a
    } else if let Some(o) = obj.as_object() {
        if let Some(a) = o.get("data").and_then(|v| v.as_array()) {
            a
        } else if let Some(a) = o.get("models").and_then(|v| v.as_array()) {
            a
        } else {
            return Vec::new();
        }
    } else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in list {
        if let Some(s) = json_scalar(e) {
            if !s.is_empty() {
                out.push(CatalogItem {
                    id: s,
                    name: String::new(),
                    entry: Value::Object(Map::new()),
                });
            }
            continue;
        }
        let o = match e.as_object() {
            Some(o) => o,
            None => continue,
        };
        let id_val = first_non_null(e, &["id", "model", "name"]);
        let id = match id_val.and_then(json_scalar) {
            Some(s) if !s.is_empty() => s,
            _ => continue,
        };
        let name_val = first_non_null(e, &["name", "display_name", "title"]);
        let name = name_val.and_then(json_scalar).unwrap_or_default();
        let _ = o;
        out.push(CatalogItem {
            id,
            name,
            entry: e.clone(),
        });
    }
    out
}

fn is_chat_catalog_model(m: &CatalogItem) -> bool {
    let e = &m.entry;
    let id = m.id.to_lowercase();
    let nm = m.name.to_lowercase();
    let caps = format!(
        "{} {} {} {} {}",
        flat_field(e, "capabilities"),
        flat_field(e, "kind"),
        flat_field(e, "type"),
        flat_field(e, "tags"),
        flat_field(e, "category")
    )
    .to_lowercase();
    let identity = format!("{id} {nm} {caps}");
    if scan_words(&identity, match_chat_reject_at) {
        return false;
    }
    let mut out = flat_field(e, "output_modalities").to_lowercase();
    if let Some(arch) = e.get("architecture").filter(|v| v.is_object()) {
        let mut handled = false;
        if let Some(om) = arch.get("output_modalities") {
            if !om.is_null() {
                out.push(' ');
                out.push_str(&flat_json(om).to_lowercase());
                handled = true;
            }
        }
        if !handled {
            if let Some(modv) = arch.get("modality") {
                if let Some(ms) = json_scalar(modv) {
                    if let Some(rhs) = modality_output_rhs(&ms) {
                        out.push(' ');
                        out.push_str(&rhs.to_lowercase());
                    }
                }
            }
        }
    }
    if !out.is_empty() && !scan_words(&out, |c, i| match_exact_at(c, i, "text")) {
        return false;
    }
    true
}

fn is_music_catalog_model(m: &CatalogItem) -> bool {
    let e = &m.entry;
    let caps = format!(
        "{} {} {} {} {}",
        flat_field(e, "capabilities"),
        flat_field(e, "kind"),
        flat_field(e, "type"),
        flat_field(e, "tags"),
        flat_field(e, "category")
    )
    .to_lowercase();
    let declared_music = scan_words(&caps, |c, i| match_exact_at(c, i, "music"))
        || scan_words(&caps, match_audio_generation);
    if !declared_music && scan_words(&caps, match_music_caps_exclude_at) {
        return false;
    }
    let mut declares_output = false;
    let mut emits_audio = false;
    let out = flat_field(e, "output_modalities").to_lowercase();
    if !out.is_empty() {
        declares_output = true;
        if scan_words(&out, |c, i| match_exact_at(c, i, "audio")) {
            emits_audio = true;
        }
    }
    if let Some(arch) = e.get("architecture").filter(|v| v.is_object()) {
        if let Some(om) = arch.get("output_modalities") {
            if !om.is_null() {
                declares_output = true;
                let o = flat_json(om).to_lowercase();
                if scan_words(&o, |c, i| match_exact_at(c, i, "audio")) {
                    emits_audio = true;
                }
            }
        }
        if let Some(modv) = arch.get("modality") {
            if let Some(ms) = json_scalar(modv) {
                if let Some(rhs) = modality_output_rhs(&ms) {
                    declares_output = true;
                    let o = rhs.to_lowercase();
                    if scan_words(&o, |c, i| match_exact_at(c, i, "audio")) {
                        emits_audio = true;
                    }
                }
            }
        }
    }
    let identity = format!(
        "{} {} {} {}",
        m.id.to_lowercase(),
        m.name.to_lowercase(),
        flat_field(e, "description").to_lowercase(),
        caps
    );
    let named_music = declared_music || scan_words(&identity, match_music_hint_at);
    if declares_output && !emits_audio {
        return false;
    }
    named_music
}

fn music_catalog_models(obj: &Value) -> Vec<CatalogItem> {
    catalog_entries(obj)
        .into_iter()
        .filter(is_music_catalog_model)
        .map(|m| CatalogItem {
            id: m.id,
            name: m.name,
            entry: Value::Null,
        })
        .collect()
}

fn chat_catalog_models(obj: &Value) -> Vec<CatalogItem> {
    catalog_entries(obj)
        .into_iter()
        .filter(is_chat_catalog_model)
        .map(|m| CatalogItem {
            id: m.id,
            name: m.name,
            entry: Value::Null,
        })
        .collect()
}

// ─────────────────────────────────────────────────────────────────────────
// Provider adapters
// ─────────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProviderKind {
    OpenAICompat,
    Anthropic,
    OpenRouter,
    DeepInfra,
    Stub,
}

fn kind_from_name(name: &str) -> Option<ProviderKind> {
    match name {
        "openai" | "openai_compat" => Some(ProviderKind::OpenAICompat),
        "anthropic" => Some(ProviderKind::Anthropic),
        "openrouter" => Some(ProviderKind::OpenRouter),
        "deepinfra" => Some(ProviderKind::DeepInfra),
        "stub" => Some(ProviderKind::Stub),
        _ => None,
    }
}

#[derive(Clone, Debug)]
struct ProviderBinding {
    id: String,
    api: String,
    provider: String,
    base: String,
    key: String,
    upstream: String,
    kind: String,
    timeout: String,
}

impl ProviderBinding {
    fn from_binding(binding: Option<&Binding>) -> Self {
        match binding {
            Some(b) => Self {
                id: String::new(),
                api: b.api.clone(),
                provider: b.provider.clone(),
                base: b.base.clone(),
                key: b.key.clone(),
                upstream: b.upstream.clone(),
                kind: b.kind.clone(),
                timeout: if b.timeout.is_empty() {
                    "120".to_string()
                } else {
                    b.timeout.clone()
                },
            },
            None => Self {
                id: String::new(),
                api: String::new(),
                provider: String::new(),
                base: String::new(),
                key: String::new(),
                upstream: String::new(),
                kind: String::new(),
                timeout: "120".to_string(),
            },
        }
    }

    fn timeout_secs(&self) -> u64 {
        let t = &self.timeout;
        if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
            match t.parse::<u64>() {
                Ok(v) if v > 0 => v,
                _ => 120,
            }
        } else {
            120
        }
    }

    fn has_hop(&self) -> bool {
        let b: String = self.base.chars().filter(|c| !c.is_whitespace()).collect();
        let k: String = self.key.chars().filter(|c| !c.is_whitespace()).collect();
        !b.is_empty() && !k.is_empty()
    }
}

struct Provider {
    bind: ProviderBinding,
    kind: ProviderKind,
}

#[derive(Clone, Debug)]
struct Job {
    state: String,
    handle: String,
    poll_url: Option<String>,
    progress: String,
    model: String,
    audio: Option<Vec<u8>>,
    mime: Option<String>,
    msg: Option<String>,
}

impl Default for Job {
    fn default() -> Self {
        Self {
            state: String::new(),
            handle: String::new(),
            poll_url: None,
            progress: String::new(),
            model: String::new(),
            audio: None,
            mime: None,
            msg: None,
        }
    }
}

#[derive(Clone, Debug)]
struct JsonResult {
    ok: bool,
    obj: Value,
    msg: Option<String>,
    err: Option<String>,
}

impl Default for JsonResult {
    fn default() -> Self {
        Self {
            ok: false,
            obj: Value::Null,
            msg: None,
            err: None,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct ToolCall {
    id: String,
    name: String,
    args: String,
}

#[derive(Clone, Debug)]
struct ChatMsg {
    role: String,
    content: String,
    call_id: String,
    calls: Vec<ToolCall>,
}

impl Default for ChatMsg {
    fn default() -> Self {
        Self {
            role: String::new(),
            content: String::new(),
            call_id: String::new(),
            calls: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
struct ToolSpec {
    name: String,
    description: String,
    parameters: Value,
}

impl ToolSpec {
    fn parameters_or_default(&self) -> Value {
        if self.parameters.is_null() {
            serde_json::json!({"type": "object", "properties": {}})
        } else {
            self.parameters.clone()
        }
    }
}

#[derive(Clone, Debug)]
struct ChatRequest {
    messages: Vec<ChatMsg>,
    model: String,
    tools: Vec<ToolSpec>,
    max_tokens: Option<String>,
}

impl Default for ChatRequest {
    fn default() -> Self {
        Self {
            messages: Vec::new(),
            model: String::new(),
            tools: Vec::new(),
            max_tokens: None,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct ChatResult {
    ok: bool,
    text: String,
    reasoning: String,
    calls: Vec<ToolCall>,
    model: String,
    msg: Option<String>,
}

#[derive(Clone, Debug, Default)]
struct MusicRequest {
    model: String,
    upstream: String,
    style: Option<String>,
    prompt: Option<String>,
    lyrics: Option<String>,
    duration: Option<String>,
    format: Option<String>,
    instrumental: Option<String>,
    modalities: Option<Vec<String>>,
    audio: Option<Map<String, Value>>,
    stream: bool,
}

/// A scripted tool call used by the offline stub chat adapter.
#[derive(Clone, Debug)]
pub struct StubCallSpec {
    /// Explicit call id (None generates `stub-call-N`).
    pub id: Option<String>,
    /// Function name.
    pub name: String,
    /// JSON arguments (Null becomes `{}`).
    pub args: Value,
}

impl Default for StubCallSpec {
    fn default() -> Self {
        Self {
            id: None,
            name: String::new(),
            args: Value::Null,
        }
    }
}

/// One scripted reply consumed by the offline stub chat adapter.
#[derive(Clone, Debug, Default)]
pub struct StubStep {
    /// Reply text.
    pub text: Option<String>,
    /// Reply reasoning/thinking text.
    pub reasoning: Option<String>,
    /// Tool calls requested by this step.
    pub calls: Vec<StubCallSpec>,
}

thread_local! {
    static STUB_SCRIPT: RefCell<Vec<StubStep>> = RefCell::new(Vec::new());
    static STUB_SEQ: Cell<u64> = Cell::new(0);
    static INFER_FORCE_STREAM: RefCell<Option<bool>> = RefCell::new(None);
}

/// Install scripted replies for the offline stub chat adapter.
pub fn stub_set_script(steps: Vec<StubStep>) {
    STUB_SCRIPT.with(|c| *c.borrow_mut() = steps);
}

/// Remove any scripted stub replies.
pub fn stub_clear_script() {
    STUB_SCRIPT.with(|c| c.borrow_mut().clear());
}

/// Override the inference stream flag for this thread (test seam).
pub fn set_inference_force_stream(value: Option<bool>) {
    INFER_FORCE_STREAM.with(|c| *c.borrow_mut() = value);
}

fn inference_force_stream() -> bool {
    if let Some(v) = INFER_FORCE_STREAM.with(|c| *c.borrow()) {
        return v;
    }
    for key in ["AMIN_AI_FORCE_STREAM", "AMIN_AI_INFERENCE_STREAM"] {
        if let Ok(v) = std::env::var(key) {
            let lv = v.to_ascii_lowercase();
            if lv == "0" || lv == "false" || lv == "no" {
                return false;
            }
            if lv == "1" || lv == "true" || lv == "yes" {
                return true;
            }
        }
    }
    true
}

fn class_for_binding(b: &ProviderBinding) -> ProviderKind {
    let api = b.api.to_lowercase();
    if !api.is_empty() {
        if let Some(k) = kind_from_name(&api) {
            return k;
        }
    }
    let p = b.provider.to_lowercase();
    if !p.is_empty() {
        if let Some(k) = kind_from_name(&p) {
            return k;
        }
    }
    let base = b.base.to_lowercase();
    if base.contains("deepinfra") {
        ProviderKind::DeepInfra
    } else if base.contains("openrouter") {
        ProviderKind::OpenRouter
    } else {
        ProviderKind::OpenAICompat
    }
}

fn auth_headers(key: &str, accept: Option<&str>) -> Vec<(String, String)> {
    vec![
        ("Content-Type".to_string(), "application/json".to_string()),
        (
            "Accept".to_string(),
            accept.unwrap_or("application/json").to_string(),
        ),
        ("Authorization".to_string(), format!("Bearer {key}")),
    ]
}

fn char_chunks_24(s: &str) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    chars.chunks(24).map(|c| c.iter().collect()).collect()
}

impl Provider {
    fn for_binding(binding: Option<&Binding>) -> Self {
        let pb = ProviderBinding::from_binding(binding);
        let kind = class_for_binding(&pb);
        Self { bind: pb, kind }
    }

    fn has_hop(&self) -> bool {
        if self.kind == ProviderKind::Stub {
            true
        } else {
            self.bind.has_hop()
        }
    }

    fn timeout_secs(&self) -> u64 {
        self.bind.timeout_secs()
    }

    fn terminal(&self, job: &Job) -> bool {
        job.state == "done" || job.state == "error"
    }

    fn poll_delay(&self) -> f64 {
        if self.kind == ProviderKind::Stub {
            0.0
        } else {
            1.0
        }
    }

    fn models_path(&self) -> &'static str {
        match self.kind {
            ProviderKind::DeepInfra => "v1/openai/models",
            _ => "models",
        }
    }

    fn get_json(&self, url: &str) -> JsonResult {
        let headers = auth_headers(&self.bind.key, None);
        match http_request("GET", url, &headers, None, self.timeout_secs()) {
            Ok(res) => decode_result(&res, &self.bind.key),
            Err(e) => JsonResult {
                ok: false,
                obj: Value::Null,
                msg: Some(clean_msg(Some(&e), &self.bind.key)),
                err: None,
            },
        }
    }

    fn post_json(&self, url: &str, body: &Value) -> JsonResult {
        let payload = match serde_json::to_string(body) {
            Ok(s) => s,
            Err(_) => {
                return JsonResult {
                    ok: false,
                    obj: Value::Null,
                    msg: Some("failed to encode provider request".to_string()),
                    err: None,
                }
            }
        };
        let headers = auth_headers(&self.bind.key, None);
        match http_request(
            "POST",
            url,
            &headers,
            Some(&payload),
            self.timeout_secs(),
        ) {
            Ok(res) => decode_result(&res, &self.bind.key),
            Err(e) => JsonResult {
                ok: false,
                obj: Value::Null,
                msg: Some(clean_msg(Some(&e), &self.bind.key)),
                err: None,
            },
        }
    }

    fn list_models(&self) -> JsonResult {
        if self.kind == ProviderKind::Stub {
            return JsonResult {
                ok: true,
                obj: serde_json::json!({
                    "data": [
                        {"id": "stub-music", "name": "Stub Music", "kind": "music"},
                        {"id": "stub-chat", "name": "Stub Chat", "kind": "chat"}
                    ]
                }),
                msg: None,
                err: None,
            };
        }
        let url = join_url(&self.bind.base, self.models_path());
        self.get_json(&url)
    }

    fn stub_submit(&self, req: &MusicRequest) -> Job {
        Job {
            state: "running".to_string(),
            handle: "stub-1".to_string(),
            progress: "0".to_string(),
            model: req.model.clone(),
            ..Job::default()
        }
    }

    fn stub_poll(&self, job: &Job) -> Job {
        let p = job.progress.parse::<i64>().unwrap_or(0) + 50;
        let mut cur = job.clone();
        if p < 100 {
            cur.progress = p.to_string();
            return cur;
        }
        cur.state = "done".to_string();
        cur.progress = "100".to_string();
        cur.mime = Some("audio/stub".to_string());
        let bytes = format!("STUBAUDIO:{}:{}", job.model, "x".repeat(64)).into_bytes();
        cur.audio = Some(bytes);
        cur
    }

    fn stub_chat(
        &self,
        req: &ChatRequest,
        on_text: &mut dyn FnMut(&str, &str),
        on_reasoning: &mut dyn FnMut(&str, &str),
    ) -> ChatResult {
        let step = STUB_SCRIPT.with(|c| {
            let mut v = c.borrow_mut();
            if v.is_empty() {
                None
            } else {
                Some(v.remove(0))
            }
        });
        let text;
        let mut reasoning = String::new();
        let mut calls = Vec::new();
        match step {
            Some(st) => {
                text = st.text.unwrap_or_default();
                reasoning = st.reasoning.unwrap_or_default();
                for c in st.calls {
                    if c.name.is_empty() {
                        continue;
                    }
                    let id = c.id.unwrap_or_else(|| {
                        let n = STUB_SEQ.with(|s| {
                            let v = s.get() + 1;
                            s.set(v);
                            v
                        });
                        format!("stub-call-{n}")
                    });
                    let args = match c.args {
                        Value::Null => "{}".to_string(),
                        Value::String(s) => s,
                        other => serde_json::to_string(&other).unwrap_or_else(|_| "{}".to_string()),
                    };
                    calls.push(ToolCall {
                        id,
                        name: c.name,
                        args,
                    });
                }
            }
            None => {
                let said_raw = req
                    .messages
                    .iter()
                    .rev()
                    .find(|m| m.role == "user")
                    .map(|m| m.content.clone())
                    .unwrap_or_default();
                let mut said = collapse_ws(&said_raw);
                if said.chars().count() > 120 {
                    said = format!("{}...", truncate_chars(&said, 120));
                }
                let tool = req.messages.iter().rev().find(|m| m.role == "tool");
                if let Some(t) = tool {
                    let mut out = t.content.trim_end().to_string();
                    if out.chars().count() > 300 {
                        out = format!("{}...", truncate_chars(&out, 300));
                    }
                    text = format!("**stub reply** — I read the tool result: {out}");
                } else {
                    let shown = if said.is_empty() {
                        "(nothing)".to_string()
                    } else {
                        said
                    };
                    text = format!(
                        "**stub reply** — you said: {shown}\n\nAdd a key in API to reach a real model."
                    );
                }
            }
        }
        if !reasoning.is_empty() {
            let mut full = String::new();
            for chunk in char_chunks_24(&reasoning) {
                full.push_str(&chunk);
                (*on_reasoning)(&chunk, &full);
            }
        }
        if !text.is_empty() {
            let mut full = String::new();
            for chunk in char_chunks_24(&text) {
                full.push_str(&chunk);
                (*on_text)(&chunk, &full);
            }
        }
        ChatResult {
            ok: true,
            text,
            reasoning,
            calls,
            model: req.model.clone(),
            msg: None,
        }
    }

    fn openai_compat_submit(
        &self,
        req: &MusicRequest,
        on_progress: Option<&mut dyn FnMut(usize)>,
    ) -> Job {
        if !self.has_hop() {
            return Job {
                state: "error".to_string(),
                msg: Some("provider needs base and key".to_string()),
                ..Job::default()
            };
        }
        let url = join_url(&self.bind.base, "chat/completions");
        let mut msgs = Vec::new();
        if let Some(style) = req.style.as_deref() {
            if !style.is_empty() {
                msgs.push(serde_json::json!({"role": "system", "content": style}));
            }
        }
        let mut parts: Vec<String> = Vec::new();
        if let Some(p) = req.prompt.as_deref() {
            if !p.is_empty() {
                parts.push(p.to_string());
            }
        }
        if let Some(l) = req.lyrics.as_deref() {
            if !l.is_empty() {
                parts.push(format!("Lyrics:\n{l}"));
            }
        }
        let user_text = parts.join("\n\n");
        msgs.push(serde_json::json!({"role": "user", "content": user_text}));

        let model = if !self.bind.upstream.is_empty() {
            self.bind.upstream.clone()
        } else if !req.model.is_empty() {
            req.model.clone()
        } else {
            String::new()
        };
        let mut body = Map::new();
        body.insert("model".to_string(), Value::String(model.clone()));
        body.insert("messages".to_string(), Value::Array(msgs));
        let mut wants_audio = false;
        if let Some(mods) = &req.modalities {
            if !mods.is_empty() {
                body.insert(
                    "modalities".to_string(),
                    Value::Array(mods.iter().map(|s| Value::String(s.clone())).collect()),
                );
            }
            if mods.iter().any(|s| s == "audio") {
                wants_audio = true;
            }
        }
        if let Some(a) = &req.audio {
            if !a.is_empty() {
                body.insert("audio".to_string(), Value::Object(a.clone()));
                wants_audio = true;
            }
        }
        let r = if wants_audio || req.stream {
            body.insert("stream".to_string(), Value::Bool(true));
            self.post_sse(&url, &Value::Object(body), on_progress)
        } else {
            self.post_json(&url, &Value::Object(body))
        };
        if !r.ok {
            return Job {
                state: "error".to_string(),
                msg: Some(
                    r.msg
                        .unwrap_or_else(|| "provider request failed".to_string()),
                ),
                ..Job::default()
            };
        }
        let extracted = self.extract_audio(&r.obj);
        let bytes_opt = extracted
            .as_ref()
            .map(|(b, _)| b.clone())
            .filter(|b| !b.is_empty());
        if let Some(bytes) = bytes_opt {
            let mime = extracted
                .and_then(|(_, m)| m)
                .unwrap_or_else(|| "audio/mpeg".to_string());
            return Job {
                state: "done".to_string(),
                audio: Some(bytes),
                mime: Some(mime),
                model,
                progress: "100".to_string(),
                ..Job::default()
            };
        }
        let mut why = r.err.unwrap_or_default();
        if why.is_empty() && wants_audio {
            let said_raw = r
                .obj
                .get("choices")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|c| c.get("message"))
                .and_then(|m| m.get("content"))
                .and_then(json_scalar)
                .unwrap_or_default();
            let said = collapse_ws(&said_raw);
            let suffix = if said.is_empty() {
                String::new()
            } else {
                format!(" (reply text only: {})", truncate_chars(&said, 160))
            };
            why = format!("provider returned no audio{suffix}");
        }
        if why.is_empty() {
            why = "provider returned no audio".to_string();
        }
        Job {
            state: "error".to_string(),
            msg: Some(why),
            ..Job::default()
        }
    }

    fn async_submit(&self, req: &MusicRequest) -> Job {
        if !self.has_hop() {
            return Job {
                state: "error".to_string(),
                msg: Some("provider needs base and key".to_string()),
                ..Job::default()
            };
        }
        let model = if !self.bind.upstream.is_empty() {
            self.bind.upstream.clone()
        } else if !req.model.is_empty() {
            req.model.clone()
        } else {
            String::new()
        };
        let url = join_url(&self.bind.base, &format!("v1/inference/{model}"));
        let mut body = Map::new();
        if let Some(p) = &req.prompt {
            if !p.is_empty() {
                body.insert("prompt".to_string(), Value::String(p.clone()));
            }
        }
        if let Some(s) = &req.style {
            if !s.is_empty() {
                body.insert("style".to_string(), Value::String(s.clone()));
            }
        }
        if let Some(l) = &req.lyrics {
            if !l.is_empty() {
                body.insert("lyrics".to_string(), Value::String(l.clone()));
            }
        }
        if let Some(d) = &req.duration {
            if !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()) {
                let n = d.parse::<u64>().unwrap_or(0);
                body.insert("duration".to_string(), Value::from(n));
            }
        }
        if let Some(f) = &req.format {
            if !f.is_empty() {
                body.insert("format".to_string(), Value::String(f.clone()));
            }
        }
        if let Some(inst) = &req.instrumental {
            let lv = inst.to_ascii_lowercase();
            if lv == "1" || lv == "true" || lv == "yes" {
                body.insert("instrumental".to_string(), Value::from(1));
            }
        }
        body.insert("model".to_string(), Value::String(model.clone()));
        let r = self.post_json(&url, &Value::Object(body));
        if !r.ok {
            return Job {
                state: "error".to_string(),
                msg: Some(r.msg.unwrap_or_else(|| "submit failed".to_string())),
                ..Job::default()
            };
        }
        if let Some((bytes, mime)) = self.extract_audio(&r.obj) {
            if !bytes.is_empty() {
                return Job {
                    state: "done".to_string(),
                    audio: Some(bytes),
                    mime: Some(mime.unwrap_or_else(|| "audio/mpeg".to_string())),
                    progress: "100".to_string(),
                    model,
                    ..Job::default()
                };
            }
        }
        let id = match first_key_async(
            &r.obj,
            &[
                "request_id",
                "id",
                "task_id",
                "job_id",
                "prediction_id",
                "generation_id",
            ],
        ) {
            Some(v) if !v.is_empty() => v,
            _ => {
                return Job {
                    state: "error".to_string(),
                    msg: Some("submit returned no job id".to_string()),
                    ..Job::default()
                }
            }
        };
        let mut poll = join_url(
            &self.bind.base,
            &format!("v1/inference/{model}/{id}"),
        );
        if let Some(declared) = first_key_async(&r.obj, &["poll_url", "status_url"]) {
            if declared.starts_with("http://") || declared.starts_with("https://") {
                poll = declared;
            }
        }
        let state = norm_async_state(
            &first_key_async(&r.obj, &["status", "state"]).unwrap_or_else(|| "queued".to_string()),
        );
        let progress =
            first_key_async(&r.obj, &["progress", "percent"]).unwrap_or_else(|| "0".to_string());
        Job {
            state,
            handle: id,
            poll_url: Some(poll),
            progress,
            model,
            ..Job::default()
        }
    }

    fn async_poll(&self, job: &Job) -> Job {
        let mut cur = job.clone();
        let url = match job.poll_url.as_ref() {
            Some(u) if !u.is_empty() => u.clone(),
            _ => {
                cur.state = "error".to_string();
                cur.msg = Some("job has no poll url".to_string());
                return cur;
            }
        };
        let r = self.get_json(&url);
        if !r.ok {
            cur.state = "error".to_string();
            cur.msg = Some(r.msg.unwrap_or_else(|| "poll failed".to_string()));
            return cur;
        }
        if let Some((bytes, mime)) = self.extract_audio(&r.obj) {
            if !bytes.is_empty() {
                cur.state = "done".to_string();
                cur.audio = Some(bytes);
                cur.mime = Some(
                    mime.unwrap_or_else(|| {
                        job.mime
                            .clone()
                            .unwrap_or_else(|| "audio/mpeg".to_string())
                    }),
                );
                cur.progress = "100".to_string();
                return cur;
            }
        }
        let state = norm_async_state(
            &first_key_async(&r.obj, &["status", "state"]).unwrap_or_else(|| "running".to_string()),
        );
        let progress = first_key_async(&r.obj, &["progress", "percent"]).unwrap_or_else(|| {
            if job.progress.is_empty() {
                "0".to_string()
            } else {
                job.progress.clone()
            }
        });
        cur.state = state;
        cur.progress = progress;
        cur
    }

    fn submit(
        &self,
        req: &MusicRequest,
        on_progress: Option<&mut dyn FnMut(usize)>,
    ) -> Job {
        match self.kind {
            ProviderKind::Stub => self.stub_submit(req),
            ProviderKind::DeepInfra => self.async_submit(req),
            ProviderKind::Anthropic => Job {
                state: "error".to_string(),
                msg: Some("Amin::AI::Provider::Anthropic has no submit".to_string()),
                ..Job::default()
            },
            ProviderKind::OpenAICompat => self.openai_compat_submit(req, on_progress),
            ProviderKind::OpenRouter => {
                let mut r = req.clone();
                if r.modalities
                    .as_ref()
                    .map(|m| m.is_empty())
                    .unwrap_or(true)
                {
                    r.modalities = Some(vec!["text".to_string(), "audio".to_string()]);
                }
                let mut aud = r.audio.clone().unwrap_or_default();
                if let Some(fmt) = r.format.as_ref() {
                    if !fmt.is_empty() {
                        aud.insert("format".to_string(), Value::String(fmt.clone()));
                    }
                }
                if !aud.is_empty() {
                    r.audio = Some(aud);
                }
                self.openai_compat_submit(&r, on_progress)
            }
        }
    }

    fn poll(&self, job: &Job) -> Job {
        match self.kind {
            ProviderKind::Stub => self.stub_poll(job),
            ProviderKind::DeepInfra => self.async_poll(job),
            _ => job.clone(),
        }
    }

    fn extract_audio(&self, obj: &Value) -> Option<(Vec<u8>, Option<String>)> {
        let (val, mime) = deep_audio(obj, 0)?;
        if let Some(rest) = val.strip_prefix("data:") {
            if let Some(pos) = rest.find(";base64,") {
                let mime_part = &rest[..pos];
                let body = &rest[pos + 8..];
                if !mime_part.is_empty() && is_data_uri_mime(mime_part) {
                    return Some((b64_decode(body), Some(mime_part.to_string())));
                }
            }
        }
        let lower = val.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            let headers = vec![("Accept".to_string(), "*/*".to_string())];
            let res = match http_request("GET", &val, &headers, None, self.timeout_secs()) {
                Ok(r) => r,
                Err(_) => return None,
            };
            if !res.success {
                return None;
            }
            let m = res
                .headers
                .get("content-type")
                .cloned()
                .or_else(|| mime.clone())
                .unwrap_or_else(|| "audio/mpeg".to_string());
            let m = m.split(';').next().unwrap_or("").to_string();
            return Some((res.content, Some(m)));
        }
        let bytes = b64_decode(&val);
        if bytes.is_empty() {
            return None;
        }
        Some((bytes, Some(mime.unwrap_or_else(|| "audio/mpeg".to_string()))))
    }
}

fn decode_result(res: &HttpResponse, key: &str) -> JsonResult {
    let body = res.text();
    let parsed: Value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&body).unwrap_or(Value::Null)
    };
    let obj = if parsed.is_object() || parsed.is_array() {
        parsed
    } else {
        Value::Object(Map::new())
    };
    if !res.success {
        let msg_opt = if obj.is_object() {
            if let Some(Value::Object(err)) = obj.get("error") {
                err.get("message").and_then(json_scalar)
            } else {
                None
            }
        } else {
            None
        };
        let full = if res.status != 0 {
            format!("HTTP {}: {}", res.status, msg_opt.unwrap_or_default())
        } else {
            msg_opt.unwrap_or_default()
        };
        return JsonResult {
            ok: false,
            obj: Value::Null,
            msg: Some(clean_msg(Some(&full), key)),
            err: None,
        };
    }
    JsonResult {
        ok: true,
        obj,
        msg: None,
        err: None,
    }
}

fn first_key_async(obj: &Value, keys: &[&str]) -> Option<String> {
    let o = obj.as_object()?;
    let mut layers: Vec<&Value> = vec![obj];
    for env in ["output", "data", "result", "response"] {
        if let Some(v) = o.get(env) {
            if v.is_object() {
                layers.push(v);
            }
        }
    }
    for k in keys {
        for layer in &layers {
            if let Some(v) = layer.get(*k) {
                if let Some(s) = json_scalar(v) {
                    if !s.is_empty() {
                        return Some(s);
                    }
                }
            }
        }
    }
    None
}

fn norm_async_state(s: &str) -> String {
    let lv = s.to_lowercase();
    match lv.as_str() {
        "done" | "succeed" | "succeeded" | "success" | "complete" | "completed" | "ready" => {
            "done".to_string()
        }
        "error" | "failed" | "failure" | "cancel" | "cancelled" | "rejected" => "error".to_string(),
        _ => "running".to_string(),
    }
}

fn is_data_uri_mime(s: &str) -> bool {
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '/' | '+' | '.' | '-'))
}

fn audio_value_match(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix("data:") {
        if let Some(pos) = rest.find(";base64,") {
            return is_data_uri_mime(&rest[..pos]);
        }
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return true;
    }
    let chars: Vec<char> = s.chars().collect();
    if chars.len() >= 16 {
        return chars.iter().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=') || c.is_whitespace()
        });
    }
    false
}

fn audio_node_mime(o: &Map<String, Value>) -> Option<String> {
    for k in ["mime", "format", "content_type"] {
        if let Some(v) = o.get(k) {
            if !v.is_null() {
                if let Some(s) = json_scalar(v) {
                    if s.contains('/') {
                        return Some(s);
                    }
                    return Some(format!("audio/{s}"));
                }
                return None;
            }
        }
    }
    None
}

fn deep_audio(node: &Value, depth: usize) -> Option<(String, Option<String>)> {
    if depth > 8 {
        return None;
    }
    if let Some(arr) = node.as_array() {
        for v in arr {
            if let Some(r) = deep_audio(v, depth + 1) {
                return Some(r);
            }
        }
        return None;
    }
    let o = node.as_object()?;
    let mut keys: Vec<&String> = o.keys().collect();
    keys.sort();
    for k in &keys {
        let lk = k.to_lowercase();
        let is_audio_key = matches!(
            lk.as_str(),
            "audio"
                | "data"
                | "b64"
                | "b64_json"
                | "audio_data"
                | "audio_url"
                | "audio_base64"
                | "url"
                | "output"
                | "output_url"
        );
        if !is_audio_key {
            continue;
        }
        if let Some(v) = o.get(*k) {
            if let Some(s) = json_scalar(v) {
                if !s.is_empty() && audio_value_match(&s) {
                    return Some((s, audio_node_mime(o)));
                }
            }
        }
    }
    for k in &keys {
        if let Some(r) = deep_audio(&o[*k], depth + 1) {
            return Some(r);
        }
    }
    None
}

#[derive(Clone, Debug, Default)]
struct SseAudioState {
    buf: String,
    raw: String,
    text: String,
    audio: String,
    format: String,
    err: String,
}

fn sse_accum(st: &mut SseAudioState, chunk: &str) {
    st.buf.push_str(chunk);
    loop {
        let idx = match st.buf.find('\n') {
            Some(i) => i,
            None => break,
        };
        let mut line = st.buf[..idx].to_string();
        st.buf.drain(..=idx);
        if line.ends_with('\r') {
            line.pop();
        }
        let rest = match line.strip_prefix("data:") {
            Some(r) => r,
            None => continue,
        };
        let data = match rest.chars().next() {
            Some(c) if c.is_whitespace() => &rest[c.len_utf8()..],
            _ => rest,
        };
        if data == "[DONE]" {
            continue;
        }
        let obj: Value = match serde_json::from_str::<Value>(data) {
            Ok(v) if v.is_object() => v,
            _ => continue,
        };
        if let Some(err) = obj.get("error") {
            if err.is_object() {
                if st.err.is_empty() {
                    if let Some(m) = err.get("message").and_then(json_scalar) {
                        st.err = m;
                    }
                }
                continue;
            }
        }
        let ch = match obj
            .get("choices")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
        {
            Some(c) if c.is_object() => c,
            _ => continue,
        };
        let d = if ch.get("delta").map(|v| v.is_object()).unwrap_or(false) {
            ch.get("delta").unwrap()
        } else if ch.get("message").map(|v| v.is_object()).unwrap_or(false) {
            ch.get("message").unwrap()
        } else {
            &Value::Null
        };
        if let Some(content) = d.get("content").and_then(json_scalar) {
            st.text.push_str(&content);
        }
        if let Some(a) = d.get("audio") {
            if a.is_object() {
                if let Some(data) = a.get("data").and_then(json_scalar) {
                    st.audio.push_str(&data);
                }
                if let Some(fmt) = a.get("format").and_then(json_scalar) {
                    if !fmt.is_empty() {
                        st.format = fmt;
                    }
                }
            }
        }
    }
}

fn mime_for(fmt: &str) -> String {
    let lv = fmt.to_lowercase();
    if lv.is_empty() {
        return String::new();
    }
    match lv.as_str() {
        "mp3" => "audio/mpeg".to_string(),
        "wav" => "audio/wav".to_string(),
        "flac" => "audio/flac".to_string(),
        "opus" => "audio/ogg".to_string(),
        "aac" => "audio/aac".to_string(),
        "pcm16" => "audio/L16".to_string(),
        _ => format!("audio/{lv}"),
    }
}

fn sse_error(obj: Option<&Value>, res: &HttpResponse, key: &str) -> JsonResult {
    let mut msg_opt: Option<String> = None;
    if let Some(o) = obj {
        if let Some(err) = o.get("error") {
            if err.is_object() {
                msg_opt = err.get("message").and_then(json_scalar);
            }
        }
    }
    let msg = msg_opt.unwrap_or_else(|| res.reason.clone());
    let full = if res.status != 0 {
        format!("HTTP {}: {}", res.status, msg)
    } else {
        msg
    };
    JsonResult {
        ok: false,
        obj: Value::Null,
        msg: Some(clean_msg(Some(&full), key)),
        err: None,
    }
}

impl Provider {
    fn post_sse(
        &self,
        url: &str,
        body: &Value,
        mut on_progress: Option<&mut dyn FnMut(usize)>,
    ) -> JsonResult {
        let payload = match serde_json::to_string(body) {
            Ok(s) => s,
            Err(_) => {
                return JsonResult {
                    ok: false,
                    obj: Value::Null,
                    msg: Some("failed to encode provider request".to_string()),
                    err: None,
                }
            }
        };
        let headers = auth_headers(&self.bind.key, Some("text/event-stream"));
        let res = match http_request(
            "POST",
            url,
            &headers,
            Some(&payload),
            self.timeout_secs(),
        ) {
            Ok(r) => r,
            Err(e) => {
                return JsonResult {
                    ok: false,
                    obj: Value::Null,
                    msg: Some(clean_msg(Some(&e), &self.bind.key)),
                    err: None,
                }
            }
        };
        let mut st = SseAudioState::default();
        let raw = res.text();
        let had_content = !raw.is_empty();
        if had_content {
            st.raw = raw.clone();
            sse_accum(&mut st, &raw);
        }
        if !st.buf.is_empty() {
            sse_accum(&mut st, "\n");
        }
        if had_content {
            if let Some(cb) = on_progress.as_mut() {
                let bytes = st.audio.chars().count() * 3 / 4;
                (*cb)(bytes);
            }
        }
        let raw_final = if !raw.is_empty() {
            raw
        } else {
            st.raw.clone()
        };
        if st.text.is_empty() && st.audio.is_empty() && !raw_final.is_empty() {
            if let Ok(parsed) = serde_json::from_str::<Value>(&raw_final) {
                if parsed.is_object() {
                    if !res.success {
                        return sse_error(Some(&parsed), &res, &self.bind.key);
                    }
                    return JsonResult {
                        ok: true,
                        obj: parsed,
                        msg: None,
                        err: None,
                    };
                }
            }
        }
        if !res.success {
            return sse_error(None, &res, &self.bind.key);
        }
        let mut msg = Map::new();
        msg.insert("content".to_string(), Value::String(st.text.clone()));
        if !st.audio.is_empty() {
            let mut a = Map::new();
            a.insert("data".to_string(), Value::String(st.audio.clone()));
            if !st.format.is_empty() {
                a.insert("mime".to_string(), Value::String(mime_for(&st.format)));
            }
            msg.insert("audio".to_string(), Value::Object(a));
        }
        let mut choice = Map::new();
        choice.insert("message".to_string(), Value::Object(msg));
        let mut top = Map::new();
        top.insert(
            "choices".to_string(),
            Value::Array(vec![Value::Object(choice)]),
        );
        JsonResult {
            ok: true,
            obj: Value::Object(top),
            msg: None,
            err: Some(st.err),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Chat adapters (OpenAI-compatible base, Anthropic shape, stub)
// ─────────────────────────────────────────────────────────────────────────

fn chat_path_for(kind: ProviderKind) -> &'static str {
    match kind {
        ProviderKind::Anthropic => "messages",
        _ => "chat/completions",
    }
}

fn chat_headers_for(kind: ProviderKind, key: &str) -> Vec<(String, String)> {
    match kind {
        ProviderKind::Anthropic => vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Accept".to_string(), "text/event-stream".to_string()),
            ("x-api-key".to_string(), key.to_string()),
            (
                "anthropic-version".to_string(),
                "2023-06-01".to_string(),
            ),
        ],
        _ => auth_headers(key, Some("text/event-stream")),
    }
}

fn chat_tools_for(kind: ProviderKind, tools: &[ToolSpec]) -> Vec<Value> {
    tools
        .iter()
        .map(|t| match kind {
            ProviderKind::Anthropic => serde_json::json!({
                "name": t.name,
                "description": t.description,
                "input_schema": t.parameters_or_default(),
            }),
            _ => serde_json::json!({
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters_or_default(),
                }
            }),
        })
        .collect()
}

fn wire_message(m: &ChatMsg) -> Value {
    let role = m.role.as_str();
    if role == "tool" {
        let mut o = Map::new();
        o.insert("role".to_string(), Value::String("tool".to_string()));
        o.insert(
            "tool_call_id".to_string(),
            Value::String(m.call_id.clone()),
        );
        o.insert("content".to_string(), Value::String(m.content.clone()));
        return Value::Object(o);
    }
    if !m.calls.is_empty() {
        let calls: Vec<Value> = m
            .calls
            .iter()
            .map(|c| {
                let args = if c.args.is_empty() {
                    "{}".to_string()
                } else {
                    c.args.clone()
                };
                serde_json::json!({
                    "id": c.id,
                    "type": "function",
                    "function": {"name": c.name, "arguments": args},
                })
            })
            .collect();
        let mut o = Map::new();
        o.insert("role".to_string(), Value::String("assistant".to_string()));
        o.insert("content".to_string(), Value::String(m.content.clone()));
        o.insert("tool_calls".to_string(), Value::Array(calls));
        return Value::Object(o);
    }
    let mut o = Map::new();
    o.insert("role".to_string(), Value::String(m.role.clone()));
    o.insert("content".to_string(), Value::String(m.content.clone()));
    Value::Object(o)
}

fn anthropic_turn_blocks(m: &ChatMsg) -> (String, Vec<Value>) {
    let role = m.role.as_str();
    if role == "tool" {
        return (
            "user".to_string(),
            vec![serde_json::json!({
                "type": "tool_result",
                "tool_use_id": m.call_id,
                "content": m.content,
            })],
        );
    }
    let mut blocks = Vec::new();
    if !m.content.is_empty() {
        blocks.push(serde_json::json!({"type": "text", "text": m.content}));
    }
    for c in &m.calls {
        let input = serde_json::from_str::<Value>(&c.args)
            .ok()
            .filter(|v| v.is_object())
            .unwrap_or_else(|| Value::Object(Map::new()));
        blocks.push(serde_json::json!({
            "type": "tool_use",
            "id": c.id,
            "name": c.name,
            "input": input,
        }));
    }
    let out_role = if role == "assistant" { "assistant" } else { "user" };
    (out_role.to_string(), blocks)
}

fn chat_body_for(
    kind: ProviderKind,
    bind: &ProviderBinding,
    req: &ChatRequest,
    model: &str,
) -> Value {
    let tools = chat_tools_for(kind, &req.tools);
    match kind {
        ProviderKind::Anthropic => {
            let mut system: Vec<String> = Vec::new();
            let mut turns: Vec<(String, Vec<Value>)> = Vec::new();
            for m in &req.messages {
                if m.role == "system" {
                    if !m.content.is_empty() {
                        system.push(m.content.clone());
                    }
                    continue;
                }
                let (role, blocks) = anthropic_turn_blocks(m);
                if let Some(last) = turns.last_mut() {
                    if last.0 == role && role == "user" {
                        last.1.extend(blocks);
                        continue;
                    }
                }
                turns.push((role, blocks));
            }
            let mut body = Map::new();
            let model_v = if !bind.upstream.is_empty() {
                bind.upstream.clone()
            } else if !req.model.is_empty() {
                req.model.clone()
            } else {
                String::new()
            };
            body.insert("model".to_string(), Value::String(model_v));
            let raw_mt = req
                .max_tokens
                .as_deref()
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let max_tokens = if raw_mt == 0 { 2048 } else { raw_mt };
            body.insert("max_tokens".to_string(), Value::from(max_tokens));
            let msgs: Vec<Value> = turns
                .into_iter()
                .map(|(role, blocks)| {
                    serde_json::json!({"role": role, "content": Value::Array(blocks)})
                })
                .collect();
            body.insert("messages".to_string(), Value::Array(msgs));
            body.insert("stream".to_string(), Value::Bool(true));
            if !system.is_empty() {
                body.insert("system".to_string(), Value::String(system.join("\n\n")));
            }
            if !tools.is_empty() {
                body.insert("tools".to_string(), Value::Array(tools));
            }
            Value::Object(body)
        }
        _ => {
            let msgs: Vec<Value> = req.messages.iter().map(wire_message).collect();
            let mut body = Map::new();
            body.insert("model".to_string(), Value::String(model.to_string()));
            body.insert("messages".to_string(), Value::Array(msgs));
            body.insert("stream".to_string(), Value::Bool(true));
            if !tools.is_empty() {
                body.insert("tools".to_string(), Value::Array(tools));
            }
            Value::Object(body)
        }
    }
}

fn chat_first_choice_message<'a>(obj: &'a Value) -> Option<&'a Value> {
    let ch = obj.get("choices")?.as_array()?.first()?;
    if !ch.is_object() {
        return None;
    }
    ch.get("message").filter(|v| v.is_object())
}

fn chat_text_frame(kind: ProviderKind, obj: &Value) -> String {
    if kind == ProviderKind::Anthropic {
        if field_scalar(obj, "type").as_deref() != Some("content_block_delta") {
            return String::new();
        }
        let d = match obj.get("delta") {
            Some(v) if v.is_object() => v,
            _ => return String::new(),
        };
        if field_scalar(d, "type").as_deref() != Some("text_delta") {
            return String::new();
        }
        return field_scalar(d, "text").unwrap_or_default();
    }
    let ch = match obj
        .get("choices")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
    {
        Some(c) if c.is_object() => c,
        _ => return String::new(),
    };
    let d = if ch.get("delta").map(|v| v.is_object()).unwrap_or(false) {
        ch.get("delta").unwrap()
    } else if ch.get("message").map(|v| v.is_object()).unwrap_or(false) {
        ch.get("message").unwrap()
    } else {
        return String::new();
    };
    field_scalar(d, "content").unwrap_or_default()
}

fn chat_text_body(kind: ProviderKind, obj: &Value) -> String {
    if kind == ProviderKind::Anthropic {
        let blocks = match obj.get("content").and_then(|v| v.as_array()) {
            Some(a) => a,
            None => return String::new(),
        };
        let mut out = String::new();
        for b in blocks {
            if b.is_object() && field_scalar(b, "type").as_deref() == Some("text") {
                if let Some(t) = field_scalar(b, "text") {
                    out.push_str(&t);
                }
            }
        }
        return out;
    }
    let msg = match chat_first_choice_message(obj) {
        Some(m) => m,
        None => return String::new(),
    };
    field_scalar(msg, "content").unwrap_or_default()
}

fn chat_reasoning_frame(kind: ProviderKind, obj: &Value) -> String {
    if kind == ProviderKind::Anthropic {
        if field_scalar(obj, "type").as_deref() != Some("content_block_delta") {
            return String::new();
        }
        let d = match obj.get("delta") {
            Some(v) if v.is_object() => v,
            _ => return String::new(),
        };
        if field_scalar(d, "type").as_deref() != Some("thinking_delta") {
            return String::new();
        }
        return field_scalar(d, "thinking").unwrap_or_default();
    }
    let ch = match obj
        .get("choices")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
    {
        Some(c) if c.is_object() => c,
        _ => return String::new(),
    };
    let d = if ch.get("delta").map(|v| v.is_object()).unwrap_or(false) {
        ch.get("delta").unwrap()
    } else if ch.get("message").map(|v| v.is_object()).unwrap_or(false) {
        ch.get("message").unwrap()
    } else {
        return String::new();
    };
    for k in ["reasoning", "reasoning_content"] {
        if let Some(s) = field_scalar(d, k) {
            if !s.is_empty() {
                return s;
            }
        }
    }
    String::new()
}

fn chat_reasoning_body(kind: ProviderKind, obj: &Value) -> String {
    if kind == ProviderKind::Anthropic {
        let blocks = match obj.get("content").and_then(|v| v.as_array()) {
            Some(a) => a,
            None => return String::new(),
        };
        let mut out = String::new();
        for b in blocks {
            if b.is_object() && field_scalar(b, "type").as_deref() == Some("thinking") {
                if let Some(t) = field_scalar(b, "thinking") {
                    out.push_str(&t);
                }
            }
        }
        return out;
    }
    let msg = match chat_first_choice_message(obj) {
        Some(m) => m,
        None => return String::new(),
    };
    for k in ["reasoning", "reasoning_content"] {
        if let Some(s) = field_scalar(msg, k) {
            if !s.is_empty() {
                return s;
            }
        }
    }
    String::new()
}

fn index_digits(v: &Value) -> Option<i64> {
    match v {
        Value::String(s) if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) => {
            s.parse::<i64>().ok()
        }
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Some(u as i64)
            } else if let Some(i) = n.as_i64() {
                if i >= 0 {
                    Some(i)
                } else {
                    None
                }
            } else if let Some(f) = n.as_f64() {
                if f >= 0.0 && f.fract() == 0.0 {
                    Some(f as i64)
                } else {
                    None
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

fn index_any(v: &Value) -> i64 {
    index_digits(v).unwrap_or(0)
}

fn chat_tool_frame(kind: ProviderKind, obj: &Value, st: &mut ChatStreamState) {
    if kind == ProviderKind::Anthropic {
        let ty = field_scalar(obj, "type").unwrap_or_default();
        let idx = match obj.get("index") {
            Some(v) if !v.is_null() => index_any(v),
            _ => 0,
        };
        if ty == "content_block_start" {
            let b = match obj.get("content_block") {
                Some(v) if v.is_object() => v,
                _ => return,
            };
            if field_scalar(b, "type").as_deref() == Some("tool_use") {
                let id = field_scalar(b, "id").unwrap_or_default();
                let name = field_scalar(b, "name").unwrap_or_default();
                st.tc.insert(
                    idx,
                    ToolCall {
                        id,
                        name,
                        args: String::new(),
                    },
                );
            }
        } else if ty == "content_block_delta" {
            let d = match obj.get("delta") {
                Some(v) if v.is_object() => v,
                _ => return,
            };
            if field_scalar(d, "type").as_deref() == Some("input_json_delta") {
                let slot = st.tc.entry(idx).or_insert_with(|| ToolCall {
                    id: String::new(),
                    name: String::new(),
                    args: String::new(),
                });
                if let Some(p) = field_scalar(d, "partial_json") {
                    slot.args.push_str(&p);
                }
            }
        }
        return;
    }
    let ch = match obj
        .get("choices")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
    {
        Some(c) if c.is_object() => c,
        _ => return,
    };
    let d = if ch.get("delta").map(|v| v.is_object()).unwrap_or(false) {
        ch.get("delta").unwrap()
    } else if ch.get("message").map(|v| v.is_object()).unwrap_or(false) {
        ch.get("message").unwrap()
    } else {
        return;
    };
    let list = match d.get("tool_calls").and_then(|v| v.as_array()) {
        Some(a) => a,
        None => return,
    };
    let mut i: i64 = 0;
    for t in list {
        if !t.is_object() {
            continue;
        }
        let idx = match t.get("index") {
            Some(v) => index_digits(v).unwrap_or(i),
            None => i,
        };
        i += 1;
        let slot = st.tc.entry(idx).or_insert_with(|| ToolCall {
            id: String::new(),
            name: String::new(),
            args: String::new(),
        });
        if let Some(id) = field_scalar(t, "id") {
            if !id.is_empty() {
                slot.id = id;
            }
        }
        let fnv = match t.get("function") {
            Some(v) if v.is_object() => v,
            _ => continue,
        };
        if let Some(n) = field_scalar(fnv, "name") {
            slot.name.push_str(&n);
        }
        if let Some(a) = field_scalar(fnv, "arguments") {
            slot.args.push_str(&a);
        }
    }
}

fn chat_calls(st: &ChatStreamState) -> Vec<ToolCall> {
    let mut out = Vec::new();
    for slot in st.tc.values() {
        if slot.name.is_empty() {
            continue;
        }
        let args = if slot.args.is_empty() {
            "{}".to_string()
        } else {
            slot.args.clone()
        };
        out.push(ToolCall {
            id: slot.id.clone(),
            name: slot.name.clone(),
            args,
        });
    }
    out
}

fn chat_calls_body(kind: ProviderKind, obj: &Value) -> Vec<ToolCall> {
    if kind == ProviderKind::Anthropic {
        let blocks = match obj.get("content").and_then(|v| v.as_array()) {
            Some(a) => a,
            None => return Vec::new(),
        };
        let mut out = Vec::new();
        for b in blocks {
            if !b.is_object() || field_scalar(b, "type").as_deref() != Some("tool_use") {
                continue;
            }
            let id = field_scalar(b, "id").unwrap_or_default();
            let name = field_scalar(b, "name").unwrap_or_default();
            let args = match b.get("input") {
                Some(v) if v.is_object() || v.is_array() || v.is_boolean() => {
                    serde_json::to_string(v).unwrap_or_else(|_| "{}".to_string())
                }
                _ => "{}".to_string(),
            };
            out.push(ToolCall { id, name, args });
        }
        return out;
    }
    let msg = match chat_first_choice_message(obj) {
        Some(m) => m,
        None => return Vec::new(),
    };
    let list = match msg.get("tool_calls").and_then(|v| v.as_array()) {
        Some(a) => a,
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    for t in list {
        if !t.is_object() {
            continue;
        }
        let id = field_scalar(t, "id").unwrap_or_default();
        let fnv_opt = t.get("function").filter(|v| v.is_object());
        let name = fnv_opt
            .and_then(|f| field_scalar(f, "name"))
            .unwrap_or_default();
        let args = match fnv_opt.and_then(|f| f.get("arguments")) {
            Some(v) if !v.is_null() => json_scalar(v).unwrap_or_else(|| "{}".to_string()),
            _ => "{}".to_string(),
        };
        out.push(ToolCall { id, name, args });
    }
    out
}

fn chat_error(raw: &str, res: &HttpResponse, key: &str) -> String {
    let obj: Value = serde_json::from_str(raw).unwrap_or(Value::Null);
    let msg_opt = if obj.is_object() {
        match obj.get("error") {
            Some(Value::Object(em)) => {
                Some(em.get("message").and_then(json_scalar).unwrap_or_default())
            }
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Number(n)) => Some(n.to_string()),
            _ => Some(res.reason.clone()),
        }
    } else {
        Some(res.reason.clone())
    };
    let msg = msg_opt.unwrap_or_default();
    let full = if res.status != 0 {
        format!("HTTP {}: {}", res.status, msg)
    } else {
        msg
    };
    clean_msg(Some(&full), key)
}

#[derive(Clone, Debug, Default)]
struct ChatStreamState {
    buf: String,
    raw: String,
    text: String,
    reasoning: String,
    err: String,
    tc: BTreeMap<i64, ToolCall>,
    body_calls: Option<Vec<ToolCall>>,
}

fn feed_chat_sse(
    kind: ProviderKind,
    st: &mut ChatStreamState,
    chunk: &str,
    on_text: &mut dyn FnMut(&str, &str),
    on_reasoning: &mut dyn FnMut(&str, &str),
) {
    st.buf.push_str(chunk);
    loop {
        let idx = match st.buf.find('\n') {
            Some(i) => i,
            None => break,
        };
        let mut line = st.buf[..idx].to_string();
        st.buf.drain(..=idx);
        if line.ends_with('\r') {
            line.pop();
        }
        let rest = match line.strip_prefix("data:") {
            Some(r) => r,
            None => continue,
        };
        let data = match rest.chars().next() {
            Some(c) if c.is_whitespace() => &rest[c.len_utf8()..],
            _ => rest,
        };
        if data == "[DONE]" {
            continue;
        }
        let obj: Value = match serde_json::from_str::<Value>(data) {
            Ok(v) if v.is_object() => v,
            _ => continue,
        };
        if let Some(err) = obj.get("error") {
            if err.is_object() {
                if st.err.is_empty() {
                    if let Some(m) = err.get("message").and_then(json_scalar) {
                        st.err = m;
                    }
                }
                continue;
            }
        }
        chat_tool_frame(kind, &obj, st);
        let think = chat_reasoning_frame(kind, &obj);
        if !think.is_empty() {
            st.reasoning.push_str(&think);
            (*on_reasoning)(&think, &st.reasoning);
        }
        let t = chat_text_frame(kind, &obj);
        if !t.is_empty() {
            st.text.push_str(&t);
            (*on_text)(&t, &st.text);
        }
    }
}

impl Provider {
    fn chat(
        &self,
        req: &ChatRequest,
        on_text: &mut dyn FnMut(&str, &str),
        on_reasoning: &mut dyn FnMut(&str, &str),
    ) -> ChatResult {
        if self.kind == ProviderKind::Stub {
            return self.stub_chat(req, on_text, on_reasoning);
        }
        if !self.has_hop() {
            return ChatResult {
                ok: false,
                msg: Some("provider needs base and key".to_string()),
                ..ChatResult::default()
            };
        }
        let model = if !self.bind.upstream.is_empty() {
            self.bind.upstream.clone()
        } else if !req.model.is_empty() {
            req.model.clone()
        } else {
            String::new()
        };
        if model.is_empty() {
            return ChatResult {
                ok: false,
                msg: Some("no model was chosen".to_string()),
                ..ChatResult::default()
            };
        }
        let url = join_url(&self.bind.base, chat_path_for(self.kind));
        let body = chat_body_for(self.kind, &self.bind, req, &model);
        let payload = match serde_json::to_string(&body) {
            Ok(s) => s,
            Err(_) => {
                return ChatResult {
                    ok: false,
                    msg: Some("failed to encode chat request".to_string()),
                    ..ChatResult::default()
                }
            }
        };
        let headers = chat_headers_for(self.kind, &self.bind.key);
        let res = match http_request(
            "POST",
            &url,
            &headers,
            Some(&payload),
            self.timeout_secs(),
        ) {
            Ok(r) => r,
            Err(e) => {
                return ChatResult {
                    ok: false,
                    msg: Some(clean_msg(Some(&e), &self.bind.key)),
                    ..ChatResult::default()
                }
            }
        };
        let mut st = ChatStreamState::default();
        let raw = res.text();
        if !raw.is_empty() {
            st.raw = raw.clone();
            feed_chat_sse(self.kind, &mut st, &raw, on_text, on_reasoning);
        }
        let raw_final = if !raw.is_empty() {
            raw.clone()
        } else {
            st.raw.clone()
        };
        let trimmed = raw_final.trim_start();
        if st.text.is_empty()
            && !raw_final.is_empty()
            && (trimmed.starts_with('[') || trimmed.starts_with('{'))
        {
            if let Ok(obj) = serde_json::from_str::<Value>(&raw_final) {
                if obj.is_object() {
                    if !res.success {
                        return ChatResult {
                            ok: false,
                            msg: Some(chat_error(&raw_final, &res, &self.bind.key)),
                            ..ChatResult::default()
                        };
                    }
                    if st.text.is_empty() {
                        st.text = chat_text_body(self.kind, &obj);
                    }
                    st.body_calls = Some(chat_calls_body(self.kind, &obj));
                    if st.reasoning.is_empty() {
                        let think = chat_reasoning_body(self.kind, &obj);
                        st.reasoning = think.clone();
                        if !think.is_empty() {
                            (*on_reasoning)(&think, &think);
                        }
                    }
                }
            }
        }
        if !res.success && st.text.is_empty() {
            let msg = if !st.err.is_empty() {
                clean_msg(Some(&st.err), &self.bind.key)
            } else {
                chat_error(&raw_final, &res, &self.bind.key)
            };
            return ChatResult {
                ok: false,
                msg: Some(msg),
                ..ChatResult::default()
            };
        }
        let mut calls = chat_calls(&st);
        if calls.is_empty() {
            if let Some(bc) = st.body_calls.take() {
                calls = bc;
            }
        }
        if st.text.is_empty() && calls.is_empty() {
            let msg = if !st.err.is_empty() {
                clean_msg(Some(&st.err), &self.bind.key)
            } else {
                "provider returned no text".to_string()
            };
            return ChatResult {
                ok: false,
                msg: Some(msg),
                ..ChatResult::default()
            };
        }
        ChatResult {
            ok: true,
            text: st.text,
            reasoning: st.reasoning,
            calls,
            model,
            msg: None,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Chat filter
// ─────────────────────────────────────────────────────────────────────────

fn valid_tool_name(name: &str) -> bool {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 32 || !b[0].is_ascii_lowercase() {
        return false;
    }
    b[1..]
        .iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

fn chat_role(role: &str) -> String {
    let lr = role.to_lowercase();
    match lr.as_str() {
        "system" | "user" | "assistant" | "tool" => lr,
        _ => "user".to_string(),
    }
}

struct ChatStreamSink {
    handler: Option<Node>,
    open: RefCell<Option<String>>,
}

impl ChatStreamSink {
    fn new(handler: &Option<Node>) -> Self {
        Self {
            handler: handler.clone(),
            open: RefCell::new(None),
        }
    }

    fn open_channel(&self, channel: &str) {
        if self.handler.is_none() {
            return;
        }
        if self.open.borrow().as_deref() == Some(channel) {
            return;
        }
        self.close();
        *self.open.borrow_mut() = Some(channel.to_string());
        let mut list = AttributeList::with_capacity(1);
        push_attr(&mut list, AI_NS, "ai", "channel", channel);
        let _ = fwd_start(&self.handler, AI_NS, "stream", "ai:stream", &list);
    }

    fn stream_chars(&self, text: &str, channel: &str) {
        if text.is_empty() {
            return;
        }
        self.open_channel(channel);
        if self.handler.is_none() {
            return;
        }
        let _ = fwd_chars(&self.handler, text);
    }

    fn close(&self) {
        let was_open = self.open.borrow_mut().take().is_some();
        if !was_open {
            return;
        }
        if self.handler.is_some() {
            let _ = fwd_end(&self.handler, AI_NS, "stream", "ai:stream");
        }
    }
}

/// The `Amin::AI::Chat` filter.
pub struct ChatFilter {
    handler: Option<Node>,
    capture: Capture,
    msgs: Option<Vec<ChatMsg>>,
    cur_msg: Option<ChatMsg>,
    cur_call: Option<ToolCall>,
    tools: Option<Vec<ToolSpec>>,
}

impl ChatFilter {
    /// Construct from chain args.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            capture: Capture::default(),
            msgs: None,
            cur_msg: None,
            cur_call: None,
            tools: None,
        }
    }

    fn emit_error(&self, model: &str, msg: &str) -> Result<(), SaxError> {
        emit_ai(
            &self.handler,
            "Amin::AI::Chat",
            "result",
            vec![
                ("kind", "error".to_string()),
                ("rc", RC_AI_PROVIDER_ERROR.to_string()),
                ("exit_kind", "ai_provider_error".to_string()),
                ("msg", msg.to_string()),
                ("model", model.to_string()),
            ],
        )
    }

    fn emit_turn(
        &self,
        model: &str,
        text: &str,
        calls: &[ToolCall],
        reasoning: &str,
    ) -> Result<(), SaxError> {
        if self.handler.is_none() {
            return Ok(());
        }
        let vals = vec![
            ("kind", "message".to_string()),
            ("model", model.to_string()),
            ("chars", text.chars().count().to_string()),
            ("text", text.to_string()),
            ("reasoning", reasoning.to_string()),
        ];
        let list = prov_attr_list("Amin::AI::Chat", &vals);
        fwd_start(&self.handler, AI_NS, "result", "ai:result", &list)?;
        for c in calls {
            let mut ca = AttributeList::with_capacity(2);
            push_attr(&mut ca, AI_NS, "ai", "id", &c.id);
            push_attr(&mut ca, AI_NS, "ai", "name", &c.name);
            fwd_start(&self.handler, AI_NS, "call", "ai:call", &ca)?;
            let args = if c.args.is_empty() {
                "{}"
            } else {
                c.args.as_str()
            };
            fwd_chars(&self.handler, args)?;
            fwd_end(&self.handler, AI_NS, "call", "ai:call")?;
        }
        fwd_end(&self.handler, AI_NS, "result", "ai:result")
    }

    fn on_close(&mut self) -> Result<(), SaxError> {
        let msgs = self.msgs.take().unwrap_or_default();
        let tools = self.tools.take().unwrap_or_default();
        let bind = current_binding();
        let model = bind.as_ref().map(|b| b.model.clone()).unwrap_or_default();
        if model.is_empty() {
            return Ok(());
        }
        if current_denied() {
            return Ok(());
        }
        if !is_allowed(&model) {
            return self.emit_error(&model, &format!("model {model} is not allowed"));
        }
        if msgs.is_empty() {
            return self.emit_error(&model, "chat turn carried no messages");
        }
        let provider = Provider::for_binding(bind.as_ref());
        if !provider.has_hop() {
            return self.emit_error(&model, "ai:provider needs both base and key");
        }
        let sink = ChatStreamSink::new(&self.handler);
        let req = ChatRequest {
            messages: msgs,
            model: model.clone(),
            tools,
            max_tokens: None,
        };
        let res = {
            let mut on_text = |delta: &str, _full: &str| {
                sink.stream_chars(delta, "response");
            };
            let mut on_reasoning = |delta: &str, _full: &str| {
                sink.stream_chars(delta, "reasoning");
            };
            provider.chat(&req, &mut on_text, &mut on_reasoning)
        };
        sink.close();
        if !res.ok {
            let msg = res
                .msg
                .unwrap_or_else(|| "chat turn failed".to_string());
            return self.emit_error(&model, &msg);
        }
        if !res.calls.is_empty() {
            return self.emit_turn(&model, &res.text, &res.calls, &res.reasoning);
        }
        emit_ai(
            &self.handler,
            "Amin::AI::Chat",
            "result",
            vec![
                ("kind", "message".to_string()),
                ("model", model),
                ("chars", res.text.chars().count().to_string()),
                ("text", res.text),
                ("reasoning", res.reasoning),
            ],
        )
    }
}

impl Filter for ChatFilter {
    filter_handler!();

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        self.capture.start("chat", uri, local_name, atts);
        if uri == AI_NS {
            if local_name == "chat" {
                self.msgs = Some(Vec::new());
                self.cur_msg = None;
                self.cur_call = None;
                self.tools = Some(Vec::new());
            } else if self.tools.is_some() && local_name == "tool" {
                let name = ai_attr(atts, "name").unwrap_or_default();
                if valid_tool_name(&name) {
                    let schema_raw = ai_attr(atts, "schema").unwrap_or_else(|| "{}".to_string());
                    let parameters = match serde_json::from_str::<Value>(&schema_raw) {
                        Ok(v) if v.is_object() => v,
                        _ => serde_json::json!({"type": "object", "properties": {}}),
                    };
                    let description = ai_attr(atts, "description").unwrap_or_default();
                    if let Some(tools) = self.tools.as_mut() {
                        tools.push(ToolSpec {
                            name,
                            description,
                            parameters,
                        });
                    }
                }
            } else if self.cur_msg.is_some() && local_name == "call" {
                let name = ai_attr(atts, "name").unwrap_or_default();
                if valid_tool_name(&name) {
                    self.cur_call = Some(ToolCall {
                        id: ai_attr(atts, "id").unwrap_or_default(),
                        name,
                        args: String::new(),
                    });
                }
            } else if self.msgs.is_some()
                && (local_name == "message" || local_name == "system")
            {
                let role = if local_name == "system" {
                    "system".to_string()
                } else {
                    chat_role(&ai_attr(atts, "role").unwrap_or_default())
                };
                let call_id = if local_name == "system" {
                    String::new()
                } else {
                    ai_attr(atts, "call").unwrap_or_default()
                };
                self.cur_msg = Some(ChatMsg {
                    role,
                    content: String::new(),
                    call_id,
                    calls: Vec::new(),
                });
            }
        }
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        if let Some(call) = self.cur_call.as_mut() {
            call.args.push_str(ch);
        } else if let Some(msg) = self.cur_msg.as_mut() {
            msg.content.push_str(ch);
        }
        self.capture.chars(ch);
        fwd_chars(&self.handler, ch)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        if uri == AI_NS && self.cur_call.is_some() && local_name == "call" {
            if let Some(mut c) = self.cur_call.take() {
                let trimmed = c
                    .args
                    .trim_matches(|c: char| c.is_whitespace())
                    .to_string();
                c.args = if trimmed.is_empty() {
                    "{}".to_string()
                } else {
                    trimmed
                };
                if let Some(m) = self.cur_msg.as_mut() {
                    m.calls.push(c);
                }
            }
        }
        if uri == AI_NS
            && self.cur_msg.is_some()
            && (local_name == "message" || local_name == "system")
        {
            if let Some(m) = self.cur_msg.take() {
                let t = m
                    .content
                    .trim_matches(|c: char| c.is_whitespace())
                    .to_string();
                let calls = m.calls;
                if !t.is_empty() || !calls.is_empty() {
                    let call_id = if m.role == "tool" && !m.call_id.is_empty() {
                        m.call_id.clone()
                    } else {
                        String::new()
                    };
                    let msg = ChatMsg {
                        role: m.role,
                        content: t,
                        call_id,
                        calls,
                    };
                    if let Some(msgs) = self.msgs.as_mut() {
                        msgs.push(msg);
                    }
                }
            }
        }
        let closed = self.capture.end("chat", uri, local_name);
        if closed {
            self.on_close()?;
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Music filter
// ─────────────────────────────────────────────────────────────────────────

fn music_update_attrs(model: &str, job: &Job, phase: &str) -> Vec<(&'static str, String)> {
    let state = if job.state.is_empty() {
        "running".to_string()
    } else {
        job.state.clone()
    };
    let progress = if job.progress.is_empty() {
        "0".to_string()
    } else {
        job.progress.clone()
    };
    vec![
        ("kind", "progress".to_string()),
        ("phase", phase.to_string()),
        ("model", model.to_string()),
        ("state", state),
        ("progress", progress),
        ("handle", job.handle.clone()),
    ]
}

fn emit_music_update(
    handler: &Option<Node>,
    model: &str,
    job: &Job,
    phase: &str,
) -> Result<(), SaxError> {
    emit_ai(
        handler,
        "Amin::AI::Music",
        "update",
        music_update_attrs(model, job, phase),
    )
}

fn music_turn(
    provider: &Provider,
    req: &MusicRequest,
    model: &str,
    handler: &Option<Node>,
    on_progress: &mut dyn FnMut(usize),
) -> Result<Job, SaxError> {
    let mut job = provider.submit(req, Some(on_progress));
    emit_music_update(handler, model, &job, "submit")?;
    let mut polls = 0usize;
    while !provider.terminal(&job) {
        if polls >= 600 {
            return Ok(Job {
                state: "error".to_string(),
                msg: Some("provider did not finish (poll budget exhausted)".to_string()),
                ..Job::default()
            });
        }
        polls += 1;
        let delay = provider.poll_delay();
        if delay > 0.0 {
            std::thread::sleep(Duration::from_secs_f64(delay));
        }
        let next = provider.poll(&job);
        emit_music_update(handler, model, &next, "poll")?;
        job = next;
    }
    Ok(job)
}

fn music_write_out(
    out: Option<&str>,
    bytes: &[u8],
    mode: &str,
    log: &Option<Rc<dyn Log>>,
) -> Option<String> {
    let out = out?;
    if out.is_empty() {
        return None;
    }
    if mode != "run" {
        return Some(out.to_string());
    }
    let p = Path::new(out);
    if let Some(parent) = p.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    match std::fs::File::create(p).and_then(|mut f| f.write_all(bytes)) {
        Ok(_) => {
            if let Some(l) = log {
                l.info(&format!("[music/out] {out} <- {} bytes", bytes.len()));
            }
            Some(out.to_string())
        }
        Err(e) => {
            if let Some(l) = log {
                l.error(&format!("[music/out] cannot write {out}: {e}"));
            }
            None
        }
    }
}

/// The `Amin::AI::Music` filter.
pub struct MusicFilter {
    handler: Option<Node>,
    log: Option<Rc<dyn Log>>,
    mode: String,
    capture: Capture,
}

impl MusicFilter {
    /// Construct from chain args.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            log: args.log.clone(),
            mode: args.mode.clone(),
            capture: Capture::default(),
        }
    }

    fn emit_error(&self, model: &str, msg: &str) -> Result<(), SaxError> {
        emit_ai(
            &self.handler,
            "Amin::AI::Music",
            "result",
            vec![
                ("kind", "error".to_string()),
                ("rc", RC_AI_PROVIDER_ERROR.to_string()),
                ("exit_kind", "ai_provider_error".to_string()),
                ("msg", msg.to_string()),
                ("model", model.to_string()),
            ],
        )
    }

    fn emit_model_denied(&self, model: &str) -> Result<(), SaxError> {
        emit_ai(
            &self.handler,
            "Amin::AI::Music",
            "result",
            vec![
                ("kind", "error".to_string()),
                ("rc", RC_AI_MODEL_DENIED.to_string()),
                ("exit_kind", "ai_model_denied".to_string()),
                ("msg", format!("model {model} is not allowed")),
                ("model", model.to_string()),
            ],
        )
    }

    fn on_close(&mut self, start: Option<&CapturedEl>) -> Result<(), SaxError> {
        let bind = current_binding();
        let model = bind.as_ref().map(|b| b.model.clone()).unwrap_or_default();
        if model.is_empty() {
            return Ok(());
        }
        if current_denied() {
            return Ok(());
        }
        if !is_allowed(&model) {
            return self.emit_model_denied(&model);
        }
        let provider = Provider::for_binding(bind.as_ref());
        if !provider.has_hop() {
            return self.emit_error(&model, "ai:provider needs both base and key");
        }
        let mut req = MusicRequest {
            model: model.clone(),
            upstream: bind.as_ref().map(|b| b.upstream.clone()).unwrap_or_default(),
            ..MusicRequest::default()
        };
        for f in ["style", "prompt", "lyrics"] {
            let vals = self.capture.child_vals(f);
            if !vals.is_empty() {
                let joined = vals.join("\n");
                match f {
                    "style" => req.style = Some(joined),
                    "prompt" => req.prompt = Some(joined),
                    "lyrics" => req.lyrics = Some(joined),
                    _ => {}
                }
            }
        }
        if let Some(el) = start {
            for a in ["duration", "format", "instrumental"] {
                if let Some(v) = el.attr(a) {
                    if !v.is_empty() {
                        match a {
                            "duration" => req.duration = Some(v),
                            "format" => req.format = Some(v),
                            "instrumental" => req.instrumental = Some(v),
                            _ => {}
                        }
                    }
                }
            }
        }
        let handler_cb = self.handler.clone();
        let model_cb = model.clone();
        let mut last_t: f64 = 0.0;
        let mut last_b: i64 = -1;
        let mut on_progress = |bytes: usize| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0);
            let b = bytes as i64;
            if now - last_t < 0.4 && b - last_b < 32768 {
                return;
            }
            last_t = now;
            last_b = b;
            let _ = emit_ai(
                &handler_cb,
                "Amin::AI::Music",
                "update",
                vec![
                    ("kind", "progress".to_string()),
                    ("phase", "stream".to_string()),
                    ("model", model_cb.clone()),
                    ("state", "running".to_string()),
                    ("progress", "0".to_string()),
                    ("bytes", bytes.to_string()),
                ],
            );
        };
        let mut job = music_turn(
            &provider,
            &req,
            &model,
            &self.handler,
            &mut on_progress,
        )?;
        if job.state == "error"
            && job
                .msg
                .as_deref()
                .unwrap_or("")
                .contains("no audio (reply text only")
        {
            job = music_turn(
                &provider,
                &req,
                &model,
                &self.handler,
                &mut on_progress,
            )?;
        }
        if job.state != "done" {
            let msg = job
                .msg
                .unwrap_or_else(|| "provider task failed".to_string());
            return self.emit_error(&model, &msg);
        }
        let audio = match job.audio.as_ref() {
            Some(a) if !a.is_empty() => a.clone(),
            _ => return self.emit_error(&model, "provider returned no audio"),
        };
        let (hash, size) = blake3_hex(&audio);
        let out = start.and_then(|e| e.attr("out"));
        let path = music_write_out(out.as_deref(), &audio, &self.mode, &self.log);
        let mime = job
            .mime
            .clone()
            .unwrap_or_else(|| "audio/mpeg".to_string());
        let mut vals = vec![
            ("hash", hash),
            ("size", size.to_string()),
            ("kind", "audio".to_string()),
            ("model", model),
            ("mime", mime),
        ];
        if let Some(p) = path {
            if !p.is_empty() {
                vals.push(("path", p));
            }
        }
        emit_bc_object(&self.handler, vals)
    }
}

impl Filter for MusicFilter {
    filter_handler!();

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        self.capture.start("music", uri, local_name, atts);
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        self.capture.chars(ch);
        fwd_chars(&self.handler, ch)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        let closed = self.capture.end("music", uri, local_name);
        if closed {
            let start = self.capture.start_el.clone();
            self.on_close(start.as_ref())?;
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Models filter
// ─────────────────────────────────────────────────────────────────────────

/// The `Amin::AI::Models` filter.
pub struct ModelsFilter {
    handler: Option<Node>,
    capture: Capture,
}

impl ModelsFilter {
    /// Construct from chain args.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            capture: Capture::default(),
        }
    }

    fn emit_error(&self, msg: &str) -> Result<(), SaxError> {
        emit_ai(
            &self.handler,
            "Amin::AI::Models",
            "result",
            vec![
                ("kind", "error".to_string()),
                ("rc", RC_AI_PROVIDER_ERROR.to_string()),
                ("exit_kind", "ai_provider_error".to_string()),
                ("msg", msg.to_string()),
            ],
        )
    }

    fn emit_catalog(
        &self,
        provider_id: &str,
        base: &str,
        models: &[CatalogItem],
        kind: &str,
    ) -> Result<(), SaxError> {
        if self.handler.is_none() {
            return Ok(());
        }
        let mut at = AttributeList::with_capacity(3);
        push_attr(&mut at, AI_NS, "ai", "provider", provider_id);
        push_attr(&mut at, AI_NS, "ai", "base", base);
        push_attr(&mut at, AI_NS, "ai", "count", &models.len().to_string());
        fwd_start(&self.handler, AI_NS, "catalog", "ai:catalog", &at)?;
        for m in models {
            let mut ma = AttributeList::with_capacity(5);
            push_attr(&mut ma, AI_NS, "ai", "id", &m.id);
            push_attr(&mut ma, AI_NS, "ai", "name", &m.name);
            push_attr(&mut ma, AI_NS, "ai", "upstream", &m.id);
            push_attr(&mut ma, AI_NS, "ai", "kind", kind);
            push_attr(&mut ma, AI_NS, "ai", "provider", provider_id);
            fwd_start(&self.handler, AI_NS, "model", "ai:model", &ma)?;
            fwd_end(&self.handler, AI_NS, "model", "ai:model")?;
        }
        fwd_end(&self.handler, AI_NS, "catalog", "ai:catalog")
    }

    fn on_close(&mut self, start: Option<&CapturedEl>) -> Result<(), SaxError> {
        if current_denied() {
            return Ok(());
        }
        let bind = current_binding();
        let provider = Provider::for_binding(bind.as_ref());
        if !provider.has_hop() {
            return self.emit_error("ai:provider needs both base and key");
        }
        let res = provider.list_models();
        if !res.ok {
            let msg = res
                .msg
                .filter(|m| !m.is_empty())
                .unwrap_or_else(|| "model discovery failed".to_string());
            return self.emit_error(&msg);
        }
        let pid = bind.as_ref().map(|b| b.provider.clone()).unwrap_or_default();
        let base = bind.as_ref().map(|b| b.base.clone()).unwrap_or_default();
        let mut kind = start
            .and_then(|el| el.attr("kind"))
            .unwrap_or_default()
            .to_lowercase();
        if kind.is_empty() {
            kind = "music".to_string();
        }
        let models = if kind == "chat" {
            chat_catalog_models(&res.obj)
        } else {
            music_catalog_models(&res.obj)
        };
        self.emit_catalog(&pid, &base, &models, &kind)?;
        let reg_provider = if pid.is_empty() {
            "stub"
        } else {
            pid.as_str()
        };
        for m in &models {
            register_model_parts(&m.id, &kind, reg_provider, Some(&m.id));
        }
        Ok(())
    }
}

impl Filter for ModelsFilter {
    filter_handler!();

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        self.capture.start("models", uri, local_name, atts);
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        self.capture.chars(ch);
        fwd_chars(&self.handler, ch)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        let closed = self.capture.end("models", uri, local_name);
        if closed {
            let start = self.capture.start_el.clone();
            self.on_close(start.as_ref())?;
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Embed and Memory filters
// ─────────────────────────────────────────────────────────────────────────

fn perl_num(x: f64) -> String {
    if x == 0.0 {
        return "0".to_string();
    }
    let neg = x < 0.0;
    let ax = x.abs();
    let sci = format!("{ax:.14e}");
    let (mant, exp_str) = match sci.split_once('e') {
        Some(p) => p,
        None => return format!("{x}"),
    };
    let exp: i32 = exp_str.parse().unwrap_or(0);
    let mut digits: String = mant.chars().filter(|c| *c != '.').collect();
    while digits.len() < 15 {
        digits.push('0');
    }
    digits.truncate(15);
    let mut out = if exp < -4 || exp >= 15 {
        let frac = digits[1..].trim_end_matches('0');
        let mut s = digits[..1].to_string();
        if !frac.is_empty() {
            s.push('.');
            s.push_str(frac);
        }
        s.push('e');
        if exp < 0 {
            s.push('-');
        } else {
            s.push('+');
        }
        let ae = exp.unsigned_abs();
        if ae < 10 {
            s.push('0');
        }
        s.push_str(&ae.to_string());
        s
    } else {
        let pos = exp + 1;
        if pos <= 0 {
            let zeros = "0".repeat((-pos) as usize);
            let frac = digits.trim_end_matches('0');
            format!("0.{zeros}{frac}")
        } else if (pos as usize) >= digits.len() {
            let mut s = digits;
            let extra = pos as usize - s.len();
            for _ in 0..extra {
                s.push('0');
            }
            s
        } else {
            let pos = pos as usize;
            let int = &digits[..pos];
            let frac = digits[pos..].trim_end_matches('0');
            if frac.is_empty() {
                int.to_string()
            } else {
                format!("{int}.{frac}")
            }
        }
    };
    if neg {
        out.insert(0, '-');
    }
    out
}

/// The `Amin::AI::Embed` filter.
pub struct EmbedFilter {
    handler: Option<Node>,
    scope: SharedScope,
    capture: Capture,
}

impl EmbedFilter {
    /// Construct from chain args.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            scope: args.scope.clone(),
            capture: Capture::default(),
        }
    }

    fn on_close(&mut self) -> Result<(), SaxError> {
        if current_denied() {
            return Ok(());
        }
        let bind = current_binding();
        let model = bind
            .as_ref()
            .map(|b| b.model.clone())
            .unwrap_or_else(|| "amin-embed-384".to_string());
        if !is_allowed(&model) {
            return Ok(());
        }
        let docs = self.capture.child_vals("document");
        if docs.is_empty() {
            return Ok(());
        }
        if self.handler.is_none() {
            return Ok(());
        }
        let tenant = scope_tenant(&self.scope);
        let mut idx = VectorIndex::new(&tenant, &model);
        for doc in &docs {
            let vec = VectorIndex::pseudo_embed(doc);
            let vec_bytes = vec
                .iter()
                .map(|x| perl_num(*x))
                .collect::<Vec<_>>()
                .join(",");
            let (doc_hash, doc_size) = blake3_hex(doc.as_bytes());
            let (emb_hash, emb_size) = blake3_hex(vec_bytes.as_bytes());
            idx.add(VectorEntry {
                doc_hash: doc_hash.clone(),
                emb_hash: emb_hash.clone(),
                vector: vec,
                preview: truncate_chars(doc, 120),
                model_id: model.clone(),
            });
            emit_bc_object(
                &self.handler,
                vec![
                    ("hash", doc_hash.clone()),
                    ("size", doc_size.to_string()),
                    ("kind", "document".to_string()),
                ],
            )?;
            emit_bc_object(
                &self.handler,
                vec![
                    ("hash", emb_hash),
                    ("size", emb_size.to_string()),
                    ("kind", "embedding".to_string()),
                    ("model", model.clone()),
                    ("dim", VectorIndex::embed_dim().to_string()),
                    ("source_hash", doc_hash),
                ],
            )?;
        }
        Ok(())
    }
}

impl Filter for EmbedFilter {
    filter_handler!();

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        self.capture.start("embed", uri, local_name, atts);
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        self.capture.chars(ch);
        fwd_chars(&self.handler, ch)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        let closed = self.capture.end("embed", uri, local_name);
        if closed {
            self.on_close()?;
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }
}

/// The `Amin::AI::Memory` filter.
pub struct MemoryFilter {
    handler: Option<Node>,
    scope: SharedScope,
    capture: Capture,
}

impl MemoryFilter {
    /// Construct from chain args.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            scope: args.scope.clone(),
            capture: Capture::default(),
        }
    }

    fn on_close(&mut self, start: Option<&CapturedEl>) -> Result<(), SaxError> {
        if current_denied() {
            return Ok(());
        }
        let bind = current_binding();
        let model = bind
            .as_ref()
            .map(|b| b.model.clone())
            .unwrap_or_else(|| "amin-embed-384".to_string());
        if !is_allowed(&model) {
            return Ok(());
        }
        let mut queries = self.capture.child_vals("prompt");
        queries.extend(self.capture.child_vals("text"));
        if queries.is_empty() {
            return Ok(());
        }
        if self.handler.is_none() {
            return Ok(());
        }
        let tenant = scope_tenant(&self.scope);
        let mut idx = VectorIndex::new(&tenant, &model);
        let attr_k = start.and_then(|el| el.attr("top-k")).unwrap_or_default();
        let k: usize = if !attr_k.is_empty()
            && attr_k.chars().all(|c| c.is_ascii_digit())
            && attr_k.chars().any(|c| c != '0')
        {
            attr_k.parse::<usize>().unwrap_or(usize::MAX)
        } else {
            3
        };
        for q in &queries {
            let qvec = VectorIndex::pseudo_embed(q);
            let results = idx.search(&qvec, k);
            let vals = vec![
                ("query", truncate_chars(q, 200)),
                ("model", model.clone()),
                ("count", results.len().to_string()),
            ];
            let list = prov_attr_list("Amin::AI::Memory", &vals);
            fwd_start(&self.handler, AI_NS, "context", "ai:context", &list)?;
            for r in &results {
                emit_bc_object(
                    &self.handler,
                    vec![
                        ("hash", r.doc_hash.clone()),
                        ("kind", "document".to_string()),
                    ],
                )?;
            }
            fwd_end(&self.handler, AI_NS, "context", "ai:context")?;
        }
        Ok(())
    }
}

impl Filter for MemoryFilter {
    filter_handler!();

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        self.capture.start("query", uri, local_name, atts);
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        self.capture.chars(ch);
        fwd_chars(&self.handler, ch)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        let closed = self.capture.end("query", uri, local_name);
        if closed {
            let start = self.capture.start_el.clone();
            self.on_close(start.as_ref())?;
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Inference filter
// ─────────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Default)]
struct InferResult {
    ok: bool,
    text: String,
    exit_kind: Option<String>,
    msg: Option<String>,
    tokens_in: Option<String>,
    tokens_out: Option<String>,
    latency_ms: Option<u64>,
}

struct InferSseState {
    buf: String,
    raw: String,
    text: String,
    think: String,
    kind: String,
}

fn anthropic_url(base: &str) -> String {
    let b = base.trim_end_matches('/');
    if b.ends_with("/messages") {
        b.to_string()
    } else if b.ends_with("/v1") {
        format!("{b}/messages")
    } else {
        format!("{b}/v1/messages")
    }
}

fn first_non_null_obj_scalar(
    obj: &Map<String, Value>,
    keys: &[&str],
) -> Option<String> {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            if !v.is_null() {
                return Some(json_scalar(v).unwrap_or_default());
            }
        }
    }
    None
}

fn infer_timeout_secs(bind: Option<&Binding>) -> u64 {
    let t = bind.map(|b| b.timeout.as_str()).unwrap_or("");
    if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
        match t.parse::<u64>() {
            Ok(v) if v > 0 => v,
            _ => 120,
        }
    } else {
        120
    }
}

/// The `Amin::AI::Inference` filter.
pub struct InferenceFilter {
    handler: Option<Node>,
    capture: Capture,
    thinking_open: bool,
    response_open: bool,
    live_chars: usize,
    live_stream: bool,
}

impl InferenceFilter {
    /// Construct from chain args.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            capture: Capture::default(),
            thinking_open: false,
            response_open: false,
            live_chars: 0,
            live_stream: false,
        }
    }

    fn stream_begin(&self, channel: &str) {
        if self.handler.is_none() {
            return;
        }
        let mut list = AttributeList::with_capacity(1);
        push_attr(&mut list, AI_NS, "ai", "channel", channel);
        let _ = fwd_start(&self.handler, AI_NS, "stream", "ai:stream", &list);
    }

    fn stream_chars(&self, text: &str) {
        if self.handler.is_none() || text.is_empty() {
            return;
        }
        let _ = fwd_chars(&self.handler, text);
    }

    fn stream_end(&self) {
        if self.handler.is_none() {
            return;
        }
        let _ = fwd_end(&self.handler, AI_NS, "stream", "ai:stream");
    }

    fn emit_stream(&self, channel: &str, text: &str) {
        self.stream_begin(channel);
        self.stream_chars(text);
        self.stream_end();
    }

    fn ensure_thinking(&mut self) {
        if self.thinking_open || self.response_open {
            return;
        }
        self.stream_begin("thinking");
        self.thinking_open = true;
    }

    fn ensure_response(&mut self) {
        if self.thinking_open {
            self.stream_end();
            self.thinking_open = false;
        }
        if self.response_open {
            return;
        }
        self.stream_begin("response");
        self.response_open = true;
    }

    fn close_open_streams(&mut self) {
        if self.thinking_open || self.response_open {
            self.stream_end();
        }
        self.thinking_open = false;
        self.response_open = false;
        self.live_stream = false;
    }

    fn stream_resp_chars(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        self.live_chars += text.chars().count();
        self.stream_chars(text);
    }

    fn stream_think_chars(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        self.ensure_thinking();
        self.stream_chars(text);
    }

    fn sse_feed(&mut self, st: &mut InferSseState, chunk: &str) {
        st.buf.push_str(chunk);
        loop {
            let pos = match st.buf.find('\n') {
                Some(p) => p,
                None => break,
            };
            let raw_line: String = st.buf[..pos].to_string();
            st.buf.drain(..=pos);
            let line = if raw_line.ends_with('\r') {
                &raw_line[..raw_line.len() - 1]
            } else {
                raw_line.as_str()
            };
            let data = match line.strip_prefix("data:") {
                Some(rest) => rest.trim_start_matches(char::is_whitespace),
                None => continue,
            };
            if data == "[DONE]" {
                return;
            }
            let parsed: Value = match serde_json::from_str(data) {
                Ok(v @ Value::Object(_)) => v,
                _ => continue,
            };
            let obj = match parsed.as_object() {
                Some(o) => o,
                None => continue,
            };
            let mut delta = String::new();
            let mut think = String::new();
            if st.kind == "anthropic" {
                if obj
                    .get("type")
                    .and_then(json_scalar)
                    .as_deref()
                    == Some("content_block_delta")
                {
                    if let Some(d) = obj.get("delta").and_then(|v| v.as_object()) {
                        if d.get("type").and_then(json_scalar).as_deref()
                            == Some("thinking_delta")
                        {
                            think = d
                                .get("thinking")
                                .and_then(json_scalar)
                                .unwrap_or_default();
                        } else {
                            delta = d.get("text").and_then(json_scalar).unwrap_or_default();
                        }
                    }
                }
            } else if let Some(ch) = obj
                .get("choices")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object())
            {
                if let Some(d) = ch.get("delta").and_then(|v| v.as_object()) {
                    think = first_non_null_obj_scalar(
                        d,
                        &["reasoning_content", "reasoning", "thinking"],
                    )
                    .unwrap_or_default();
                    delta = d.get("content").and_then(json_scalar).unwrap_or_default();
                }
                if delta.is_empty() {
                    if let Some(t) = ch.get("text").and_then(json_scalar) {
                        delta = t;
                    }
                }
            }
            if !think.is_empty() {
                st.think.push_str(&think);
                if self.live_stream {
                    self.stream_think_chars(&think);
                }
            }
            if delta.is_empty() {
                continue;
            }
            st.text.push_str(&delta);
            if self.live_stream {
                self.ensure_response();
                self.stream_resp_chars(&delta);
            }
        }
    }

    fn infer(&mut self, model: &str, prompt: &str, systems: &[String]) -> InferResult {
        let bind = current_binding();
        let base = bind
            .as_ref()
            .map(|b| b.base.trim().to_string())
            .unwrap_or_default();
        let key = bind
            .as_ref()
            .map(|b| b.key.trim().to_string())
            .unwrap_or_default();
        if base.is_empty() && key.is_empty() {
            let text = format!("[stub:{model}] {}", truncate_chars(prompt, 200));
            return InferResult {
                ok: true,
                tokens_in: Some(prompt.chars().count().to_string()),
                tokens_out: Some(text.chars().count().to_string()),
                latency_ms: Some(0),
                text,
                ..InferResult::default()
            };
        }
        if base.is_empty() || key.is_empty() {
            return InferResult {
                ok: false,
                exit_kind: Some("ai_provider_error".to_string()),
                msg: Some("ai:provider needs both base and key".to_string()),
                ..InferResult::default()
            };
        }
        self.http_complete(model, prompt, &base, &key, bind.as_ref(), systems)
    }

    fn http_complete(
        &mut self,
        model: &str,
        prompt: &str,
        base: &str,
        key: &str,
        bind: Option<&Binding>,
        systems: &[String],
    ) -> InferResult {
        let mut upstream = bind
            .map(|b| b.upstream.trim().to_string())
            .unwrap_or_default();
        if upstream.is_empty() {
            upstream = model.to_string();
        }
        let sys: Vec<&str> = systems
            .iter()
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .collect();
        let api = bind.map(|b| b.api.to_lowercase()).unwrap_or_default();
        let provider_lower = bind
            .map(|b| b.provider.to_lowercase())
            .unwrap_or_default();
        let kind = if !api.is_empty() {
            api
        } else if provider_lower == "anthropic" {
            "anthropic".to_string()
        } else if provider_lower == "stub" {
            "stub".to_string()
        } else {
            "openai".to_string()
        };
        let want_stream = inference_force_stream();
        let (url, payload_val, headers): (String, Value, Vec<(String, String)>) =
            if kind == "anthropic" {
                let mut body = Map::new();
                body.insert("model".to_string(), Value::String(upstream));
                body.insert("max_tokens".to_string(), serde_json::json!(4096));
                body.insert("stream".to_string(), Value::Bool(want_stream));
                body.insert(
                    "messages".to_string(),
                    serde_json::json!([{"role": "user", "content": prompt}]),
                );
                if !sys.is_empty() {
                    body.insert("system".to_string(), Value::String(sys.join("\n\n")));
                }
                let headers = vec![
                    ("Content-Type".to_string(), "application/json".to_string()),
                    ("x-api-key".to_string(), key.to_string()),
                    (
                        "anthropic-version".to_string(),
                        "2023-06-01".to_string(),
                    ),
                ];
                (
                    anthropic_url(base),
                    Value::Object(body),
                    headers,
                )
            } else {
                let mut msgs = Vec::new();
                for s in &sys {
                    msgs.push(serde_json::json!({"role": "system", "content": s}));
                }
                msgs.push(serde_json::json!({"role": "user", "content": prompt}));
                let mut body = Map::new();
                body.insert("model".to_string(), Value::String(upstream));
                body.insert("stream".to_string(), Value::Bool(want_stream));
                body.insert("messages".to_string(), Value::Array(msgs));
                let raw_base = bind.map(|b| b.base.as_str()).unwrap_or("");
                if provider_lower.contains("zai") || raw_base.contains("z.ai") {
                    body.insert(
                        "thinking".to_string(),
                        serde_json::json!({"type": "enabled"}),
                    );
                }
                let headers = vec![
                    ("Content-Type".to_string(), "application/json".to_string()),
                    (
                        "Accept".to_string(),
                        if want_stream {
                            "text/event-stream".to_string()
                        } else {
                            "application/json".to_string()
                        },
                    ),
                    ("Accept-Language".to_string(), "en-US,en".to_string()),
                    (
                        "Authorization".to_string(),
                        format!("Bearer {key}"),
                    ),
                ];
                (
                    format!("{}/chat/completions", base.trim_end_matches('/')),
                    Value::Object(body),
                    headers,
                )
            };
        let payload = match serde_json::to_string(&payload_val) {
            Ok(s) => s,
            Err(_) => {
                return InferResult {
                    ok: false,
                    msg: Some("failed to encode provider request".to_string()),
                    ..InferResult::default()
                };
            }
        };
        let timeout = infer_timeout_secs(bind);
        let mut sse = InferSseState {
            buf: String::new(),
            raw: String::new(),
            text: String::new(),
            think: String::new(),
            kind: kind.clone(),
        };
        let t0 = Instant::now();
        let res = http_request("POST", &url, &headers, Some(&payload), timeout);
        let latency = t0.elapsed().as_millis() as u64;
        let res = match res {
            Ok(r) => r,
            Err(e) => {
                let raw_err = if e.is_empty() {
                    "provider request failed".to_string()
                } else {
                    e
                };
                let trimmed = raw_err.trim_end_matches(char::is_whitespace);
                let msg = redact_and_truncate(trimmed, key);
                return InferResult {
                    ok: false,
                    msg: Some(msg),
                    latency_ms: Some(latency),
                    ..InferResult::default()
                };
            }
        };
        if want_stream {
            let content_text = String::from_utf8_lossy(&res.content).into_owned();
            if !content_text.is_empty() {
                sse.raw.push_str(&content_text);
                self.sse_feed(&mut sse, &content_text);
            }
            if !sse.buf.is_empty() {
                self.sse_feed(&mut sse, "\n");
            }
        }
        let mut body = res.text();
        if body.is_empty() && !sse.raw.is_empty() {
            body = sse.raw.clone();
        }
        let parsed = if body.is_empty() {
            serde_json::from_str::<Value>("{}")
        } else {
            serde_json::from_str::<Value>(&body)
        };
        let obj = match parsed {
            Ok(Value::Object(m)) => Value::Object(m),
            _ => Value::Object(Map::new()),
        };
        let obj_map = obj.as_object().expect("object");
        if !res.success {
            let mut msg = obj_map
                .get("error")
                .and_then(|v| v.as_object())
                .and_then(|e| e.get("message"))
                .and_then(json_scalar)
                .unwrap_or_else(|| res.reason.clone());
            if res.status == 599 && !res.content.is_empty() {
                msg = collapse_ws(&res.text());
            }
            if res.status != 0 {
                msg = format!("HTTP {}: {}", res.status, msg);
            }
            let msg = redact_and_truncate(&msg, key);
            return InferResult {
                ok: false,
                msg: Some(msg),
                latency_ms: Some(latency),
                ..InferResult::default()
            };
        }
        let mut text = sse.text.clone();
        let mut think = sse.think.clone();
        if text.is_empty() || think.is_empty() {
            if kind == "anthropic" {
                if let Some(blocks) = obj_map.get("content").and_then(|v| v.as_array()) {
                    for blk in blocks {
                        if let Some(b) = blk.as_object() {
                            let t = b
                                .get("type")
                                .and_then(json_scalar)
                                .unwrap_or_default();
                            if t == "thinking" {
                                if think.is_empty() {
                                    think = b
                                        .get("thinking")
                                        .and_then(json_scalar)
                                        .unwrap_or_default();
                                }
                            } else if t == "text" || t.is_empty() {
                                if text.is_empty() {
                                    text = b
                                        .get("text")
                                        .and_then(json_scalar)
                                        .unwrap_or_default();
                                }
                            }
                        }
                    }
                }
            } else if let Some(ch) = obj_map
                .get("choices")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object())
            {
                if let Some(m) = ch.get("message").and_then(|v| v.as_object()) {
                    if text.is_empty() {
                        if let Some(c) = m.get("content").and_then(json_scalar) {
                            text = c;
                        }
                    }
                    if think.is_empty() {
                        if let Some(c) = m.get("reasoning_content").and_then(json_scalar)
                        {
                            think = c;
                        }
                    }
                }
                if text.is_empty() {
                    if let Some(c) = ch.get("text").and_then(json_scalar) {
                        text = c;
                    }
                }
            }
            if want_stream && !think.is_empty() && sse.think.is_empty() {
                self.stream_think_chars(&think);
            }
            if want_stream && !text.is_empty() && sse.text.is_empty() {
                self.ensure_response();
                self.stream_resp_chars(&text);
            }
        }
        let usage = obj_map.get("usage").and_then(|v| v.as_object());
        let tokens_in = usage
            .and_then(|u| first_non_null_obj_scalar(u, &["prompt_tokens", "input_tokens"]))
            .unwrap_or_else(|| prompt.chars().count().to_string());
        let tokens_out = usage
            .and_then(|u| {
                first_non_null_obj_scalar(u, &["completion_tokens", "output_tokens"])
            })
            .unwrap_or_else(|| {
                if !text.is_empty() {
                    text.chars().count().to_string()
                } else {
                    think.chars().count().to_string()
                }
            });
        if text.is_empty() && think.is_empty() {
            return InferResult {
                ok: false,
                exit_kind: Some("ai_provider_error".to_string()),
                msg: Some("provider returned an empty reply".to_string()),
                latency_ms: Some(latency),
                ..InferResult::default()
            };
        }
        InferResult {
            ok: true,
            text,
            exit_kind: None,
            msg: None,
            tokens_in: Some(tokens_in),
            tokens_out: Some(tokens_out),
            latency_ms: Some(latency),
        }
    }

    fn on_close(&mut self) -> Result<(), SaxError> {
        let bind = current_binding();
        let model = bind.as_ref().map(|b| b.model.clone()).unwrap_or_default();
        if model.is_empty() {
            return Ok(());
        }
        if current_denied() {
            return Ok(());
        }
        if !is_allowed(&model) {
            emit_ai(
                &self.handler,
                "Amin::AI::Inference",
                "result",
                vec![
                    ("kind", "error".to_string()),
                    ("rc", RC_AI_MODEL_DENIED.to_string()),
                    ("exit_kind", "ai_model_denied".to_string()),
                    ("msg", format!("model {model} is not allowed")),
                    ("model", model),
                ],
            )?;
            return Ok(());
        }
        let prompt = self.capture.child_vals("prompt").join("\n");
        let systems = self.capture.child_vals("system");
        let raw_base = bind.as_ref().map(|b| b.base.clone()).unwrap_or_default();
        let raw_key = bind.as_ref().map(|b| b.key.clone()).unwrap_or_default();
        let will_hop =
            inference_force_stream() && !raw_base.is_empty() && !raw_key.is_empty();
        self.thinking_open = false;
        self.response_open = false;
        self.live_chars = 0;
        self.live_stream = false;
        if will_hop {
            self.live_stream = true;
            self.ensure_thinking();
            self.stream_chars(&format!("infer {model}\n"));
        } else {
            self.emit_stream("thinking", &format!("infer {model}"));
        }
        let got = self.infer(&model, &prompt, &systems);
        if will_hop {
            if got.ok && self.live_chars == 0 && !got.text.is_empty() {
                self.ensure_response();
                self.stream_resp_chars(&got.text);
            }
            self.close_open_streams();
        }
        if !got.ok {
            let exit_kind = got
                .exit_kind
                .unwrap_or_else(|| "ai_provider_error".to_string());
            let msg = got
                .msg
                .unwrap_or_else(|| "provider request failed".to_string());
            emit_ai(
                &self.handler,
                "Amin::AI::Inference",
                "result",
                vec![
                    ("kind", "error".to_string()),
                    ("rc", RC_AI_PROVIDER_ERROR.to_string()),
                    ("exit_kind", exit_kind),
                    ("msg", msg),
                    ("model", model),
                ],
            )?;
            return Ok(());
        }
        if self.handler.is_none() {
            return Ok(());
        }
        let tokens_in = got
            .tokens_in
            .unwrap_or_else(|| prompt.chars().count().to_string());
        let tokens_out = got
            .tokens_out
            .unwrap_or_else(|| got.text.chars().count().to_string());
        let latency = got.latency_ms.unwrap_or(0).to_string();
        let vals = vec![
            ("model", model),
            ("tokens_in", tokens_in),
            ("tokens_out", tokens_out),
            ("latency_ms", latency),
        ];
        let list = prov_attr_list("Amin::AI::Inference", &vals);
        fwd_start(&self.handler, AI_NS, "result", "ai:result", &list)?;
        if self.live_chars == 0 {
            self.emit_stream("response", &got.text);
        }
        fwd_end(&self.handler, AI_NS, "result", "ai:result")
    }
}

impl Filter for InferenceFilter {
    filter_handler!();

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        self.capture.start("request", uri, local_name, atts);
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        self.capture.chars(ch);
        fwd_chars(&self.handler, ch)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        let closed = self.capture.end("request", uri, local_name);
        if closed {
            self.on_close()?;
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Gate filter
// ─────────────────────────────────────────────────────────────────────────

/// The `Amin::AI::Gate` filter: model allowlist + ZCap scope check.
pub struct GateFilter {
    handler: Option<Node>,
    capture: Capture,
    scope: SharedScope,
}

impl GateFilter {
    /// Construct from chain args.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            capture: Capture::default(),
            scope: args.scope.clone(),
        }
    }

    fn on_close(&self) -> Result<(), SaxError> {
        if current_denied() {
            return Ok(());
        }
        let bind = current_binding();
        let model = bind.as_ref().map(|b| b.model.clone()).unwrap_or_default();
        if model.is_empty() {
            return emit_ai(
                &self.handler,
                "Amin::AI::Gate",
                "result",
                vec![
                    ("kind", "error".to_string()),
                    ("rc", RC_AI_MODEL_DENIED.to_string()),
                    ("exit_kind", "ai_model_denied".to_string()),
                    (
                        "msg",
                        "ai:request has no enclosing ai:model".to_string(),
                    ),
                ],
            );
        }
        if !is_allowed(&model) {
            return emit_ai(
                &self.handler,
                "Amin::AI::Gate",
                "result",
                vec![
                    ("kind", "error".to_string()),
                    ("rc", RC_AI_MODEL_DENIED.to_string()),
                    ("exit_kind", "ai_model_denied".to_string()),
                    ("msg", format!("model not in allowlist: {model}")),
                ],
            );
        }
        let sc = self.scope.borrow().clone();
        if scope_defined(&sc) && !scope_allows(&model, &sc) {
            return emit_ai(
                &self.handler,
                "Amin::AI::Gate",
                "result",
                vec![
                    ("kind", "error".to_string()),
                    ("rc", RC_AI_SCOPE_DENIED.to_string()),
                    ("exit_kind", "ai_scope_denied".to_string()),
                    (
                        "msg",
                        format!("model {model} not permitted by ZCap scope"),
                    ),
                ],
            );
        }
        Ok(())
    }
}

impl Filter for GateFilter {
    filter_handler!();

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        self.capture.start("request", uri, local_name, atts);
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        self.capture.chars(ch);
        fwd_chars(&self.handler, ch)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        let closed = self.capture.end("request", uri, local_name);
        if closed {
            self.on_close()?;
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Model filter (lexical provider/model scope stack)
// ─────────────────────────────────────────────────────────────────────────

const REQUEST_INJECT: &[&str] = &[
    "base",
    "key",
    "url",
    "href",
    "host",
    "endpoint",
    "authorization",
    "token",
    "secret",
    "authorization_header",
    "api_key",
    "apikey",
    "upstream",
];

const HOP_ON_MODEL: &[&str] = &[
    "key",
    "token",
    "secret",
    "authorization",
    "authorization_header",
    "api_key",
    "apikey",
    "base",
    "url",
    "href",
    "host",
    "endpoint",
];

const ACTIONS: &[&str] = &["request", "embed", "music", "chat", "models", "query"];

/// The `Amin::AI::Model` lexical binding filter.
pub struct ModelFilter {
    handler: Option<Node>,
}

impl ModelFilter {
    /// Construct from chain args.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
        }
    }

    fn capture_model(&self, atts: &dyn Attributes, id: &str, index: usize) {
        let mut b = current_binding().unwrap_or_default();
        let provider = if b.provider.is_empty() {
            "stub".to_string()
        } else {
            b.provider.clone()
        };
        let upstream = match ai_attr(atts, "upstream") {
            Some(v) => v,
            None => b.upstream.clone(),
        };
        let kind = match ai_attr(atts, "kind") {
            Some(v) => v,
            None => b.kind.clone(),
        };
        let kind = if kind.is_empty() {
            "chat".to_string()
        } else {
            kind
        };
        b.model = id.to_string();
        b.provider = provider.clone();
        if !upstream.is_empty() {
            b.upstream = upstream.clone();
        }
        b.kind = kind.clone();
        register_model_parts(
            id,
            &kind,
            &provider,
            if upstream.is_empty() {
                None
            } else {
                Some(upstream.as_str())
            },
        );
        model_set_binding(index, b);
    }

    fn check_action(&self, atts: &dyn Attributes) -> Result<(), SaxError> {
        let cur = current_binding();
        let model = ai_attr(atts, "model").unwrap_or_default();
        if has_attr_in(atts, REQUEST_INJECT) {
            model_deny_action();
            let m = if !model.is_empty() {
                model
            } else {
                cur.as_ref().map(|b| b.model.clone()).unwrap_or_default()
            };
            return emit_ai(
                &self.handler,
                "Amin::AI::Model",
                "result",
                vec![
                    ("kind", "error".to_string()),
                    ("rc", RC_AI_MODEL_INJECT.to_string()),
                    ("exit_kind", "ai_model_inject".to_string()),
                    (
                        "msg",
                        "ai:request must not set base/key/upstream".to_string(),
                    ),
                    ("model", m),
                ],
            );
        }
        if !model.is_empty() {
            if let Some(cur_model) = cur
                .as_ref()
                .map(|b| b.model.clone())
                .filter(|m| !m.is_empty())
            {
                if cur_model != model {
                    model_deny_action();
                    return emit_ai(
                        &self.handler,
                        "Amin::AI::Model",
                        "result",
                        vec![
                            ("kind", "error".to_string()),
                            ("rc", RC_AI_MODEL_INJECT.to_string()),
                            ("exit_kind", "ai_model_inject".to_string()),
                            (
                                "msg",
                                format!(
                                    "ai:request model {model} != enclosing {cur_model}"
                                ),
                            ),
                            ("model", model),
                        ],
                    );
                }
            }
        }
        Ok(())
    }
}

impl Filter for ModelFilter {
    filter_handler!();

    fn start_document(&mut self) -> Result<(), SaxError> {
        model_clear_current();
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
        if uri == AI_NS {
            if local_name == "provider" {
                let parent = current_binding().unwrap_or_default();
                let id = ai_attr(atts, "id")
                    .or_else(|| ai_attr(atts, "name"))
                    .unwrap_or_default();
                let base = ai_attr(atts, "base").unwrap_or_default();
                let key = ai_attr(atts, "key").unwrap_or_default();
                let up = ai_attr(atts, "upstream").unwrap_or_default();
                let timeout = ai_attr(atts, "timeout").unwrap_or_default();
                let api = ai_attr(atts, "api").unwrap_or_default();
                let mut b = parent;
                if !id.is_empty() {
                    b.provider = id;
                }
                b.base = base;
                b.key = key;
                if !up.is_empty() {
                    b.upstream = up;
                }
                if !timeout.is_empty() {
                    b.timeout = timeout;
                }
                if !api.is_empty() {
                    b.api = api;
                }
                model_push_provider(b);
            } else if local_name == "model" {
                let id = ai_attr(atts, "id")
                    .or_else(|| ai_attr(atts, "model"))
                    .unwrap_or_default();
                let binding = current_binding().unwrap_or_default();
                let index = model_push_model(binding);
                if id.is_empty() {
                    model_set_denied(index);
                    emit_ai(
                        &self.handler,
                        "Amin::AI::Model",
                        "result",
                        vec![
                            ("kind", "error".to_string()),
                            ("rc", RC_AI_MODEL_DENIED.to_string()),
                            ("exit_kind", "ai_model_denied".to_string()),
                            ("msg", "ai:model missing id".to_string()),
                        ],
                    )?;
                } else if has_attr_in(atts, HOP_ON_MODEL) {
                    model_set_denied(index);
                    emit_ai(
                        &self.handler,
                        "Amin::AI::Model",
                        "result",
                        vec![
                            ("kind", "error".to_string()),
                            ("rc", RC_AI_MODEL_INJECT.to_string()),
                            ("exit_kind", "ai_model_inject".to_string()),
                            (
                                "msg",
                                "ai:model names the model; ai:provider carries the hop"
                                    .to_string(),
                            ),
                            ("model", id),
                        ],
                    )?;
                } else {
                    self.capture_model(atts, &id, index);
                }
            } else if ACTIONS.contains(&local_name) {
                model_begin_action();
                if local_name == "request" {
                    self.check_action(atts)?;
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
        if uri == AI_NS && (local_name == "provider" || local_name == "model") {
            model_pop_scope(local_name);
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Graph filter
// ─────────────────────────────────────────────────────────────────────────

const ACCEL_NAMES: &[&str] = &["none", "cuda", "rocm", "neural-engine", "tpu"];
const AI_TIER_NAMES: &[&str] = &["none", "ai-cpu", "ai-gpu", "ai-embed"];

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn peer_name<'a>(table: &'a [&'a str], idx: i64) -> &'a str {
    usize::try_from(idx)
        .ok()
        .and_then(|i| table.get(i).copied())
        .unwrap_or("none")
}

/// The `Amin::AI::Graph` filter: emits the mesh topology with AI nodes.
pub struct GraphFilter {
    handler: Option<Node>,
    emitted: bool,
}

impl GraphFilter {
    /// Construct from chain args.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            emitted: false,
        }
    }

    fn emit_graph(&self) -> Result<(), SaxError> {
        if self.handler.is_none() {
            return Ok(());
        }
        let snap = crate::schedule::current_mesh_snapshot();
        let peers = snap.peers;
        let graph_list = prov_attr_list(
            "Amin::AI::Graph",
            &[
                ("model_id", "mesh-graph".to_string()),
                ("node_count", peers.len().to_string()),
            ],
        );
        fwd_start(&self.handler, AI_NS, "graph", "ai:graph", &graph_list)?;
        for p in &peers {
            let nid = if p.node_id.len() == 32 {
                hex_lower(&p.node_id)
            } else {
                String::from_utf8_lossy(&p.node_id).into_owned()
            };
            let accel = peer_name(ACCEL_NAMES, p.accelerator);
            let aitier = peer_name(AI_TIER_NAMES, p.ai_tier);
            let mut list = AttributeList::with_capacity(8);
            push_attr(&mut list, AI_NS, "ai", "id", &nid);
            push_attr(&mut list, AI_NS, "ai", "tier", &p.tier);
            push_attr(&mut list, AI_NS, "ai", "zone", &p.zone);
            push_attr(&mut list, AI_NS, "ai", "load", &p.load_pct.to_string());
            push_attr(
                &mut list,
                AI_NS,
                "ai",
                "free_mem_mb",
                &p.free_mem_mb.to_string(),
            );
            push_attr(
                &mut list,
                AI_NS,
                "ai",
                "free_vram_mb",
                &p.free_vram_mb.to_string(),
            );
            push_attr(&mut list, AI_NS, "ai", "accelerator", accel);
            push_attr(&mut list, AI_NS, "ai", "ai_tier", aitier);
            fwd_start(&self.handler, AI_NS, "node", "ai:node", &list)?;
            fwd_end(&self.handler, AI_NS, "node", "ai:node")?;
        }
        fwd_end(&self.handler, AI_NS, "graph", "ai:graph")
    }
}

impl Filter for GraphFilter {
    filter_handler!();

    fn start_document(&mut self) -> Result<(), SaxError> {
        self.emitted = false;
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
        fwd_start(&self.handler, uri, local_name, q_name, atts)?;
        if !self.emitted {
            self.emitted = true;
            self.emit_graph()?;
        }
        Ok(())
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Provenance filter
// ─────────────────────────────────────────────────────────────────────────

fn low_tier_value(atts: &dyn Attributes) -> Option<String> {
    for i in 0..atts.length() {
        if atts.local_name(i) == "provenance.tier" {
            let raw = atts.value(i).to_string();
            let n: f64 = raw.trim().parse().unwrap_or(0.0);
            if n < 2.0 {
                return Some(raw);
            }
            return None;
        }
    }
    None
}

/// The `Amin::AI::Provenance` filter: stamps/drops Tier-0 AI events in prod.
pub struct ProvenanceFilter {
    handler: Option<Node>,
    log: Option<Rc<dyn Log>>,
    mode: String,
    suppress_depth: usize,
}

impl ProvenanceFilter {
    /// Construct from chain args.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            log: args.log.clone(),
            mode: args.mode.clone(),
            suppress_depth: 0,
        }
    }
}

impl Filter for ProvenanceFilter {
    filter_handler!();

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        if self.suppress_depth > 0 {
            self.suppress_depth += 1;
            return Ok(());
        }
        if uri == AI_NS && self.mode == "prod" {
            if let Some(tier) = low_tier_value(atts) {
                self.suppress_depth = 1;
                log_info(
                    &self.log,
                    &format!(
                        "[ai] Tier-{tier} event dropped in prod mode; promote with amsinsig sign"
                    ),
                );
                return Ok(());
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
        if self.suppress_depth > 0 {
            self.suppress_depth -= 1;
            return Ok(());
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        if self.suppress_depth > 0 {
            return Ok(());
        }
        fwd_chars(&self.handler, ch)
    }
}

/// Register the AI filter family.
pub fn register(reg: &mut Registry) {
    reg.register(
        "Amin::AI::Chat",
        None,
        Box::new(|a| Box::new(ChatFilter::new(&a))),
    );
    reg.register(
        "Amin::AI::Music",
        None,
        Box::new(|a| Box::new(MusicFilter::new(&a))),
    );
    reg.register(
        "Amin::AI::Models",
        None,
        Box::new(|a| Box::new(ModelsFilter::new(&a))),
    );
    reg.register(
        "Amin::AI::Embed",
        None,
        Box::new(|a| Box::new(EmbedFilter::new(&a))),
    );
    reg.register(
        "Amin::AI::Memory",
        None,
        Box::new(|a| Box::new(MemoryFilter::new(&a))),
    );
    reg.register(
        "Amin::AI::Inference",
        None,
        Box::new(|a| Box::new(InferenceFilter::new(&a))),
    );
    reg.register(
        "Amin::AI::Gate",
        None,
        Box::new(|a| Box::new(GateFilter::new(&a))),
    );
    reg.register(
        "Amin::AI::Model",
        None,
        Box::new(|a| Box::new(ModelFilter::new(&a))),
    );
    reg.register(
        "Amin::AI::Graph",
        None,
        Box::new(|a| Box::new(GraphFilter::new(&a))),
    );
    reg.register(
        "Amin::AI::Provenance",
        None,
        Box::new(|a| Box::new(ProvenanceFilter::new(&a))),
    );
}




