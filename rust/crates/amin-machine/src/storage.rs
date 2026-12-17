//! `Amin::Filter::Storage::Bitcache` — captures `<bc:object>`, stores raw
//! payloads through `bctool put`, and hydrates hash references through
//! `bctool get` (emitting the bytes back as an `<amin:stream>` or writing a
//! `bc:dest` during a real run).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::OnceLock;

use amin_sax::{Attribute, AttributeList, Attributes, SaxError};

use crate::util::{cmd_exists, fwd_chars, fwd_end, fwd_start, log_error, log_info, run_tool};
use crate::{filter_handler, Filter, FilterArgs, Log, Node, AMIN_NS};

/// Bitcache namespace (`bc:`).
pub const BC_NS: &str = "http://projectamin.org/ns/bc/";

#[derive(Debug, Clone)]
struct StoredAttr {
    prefix: String,
    local: String,
    ns: String,
    qname: String,
    value: String,
}

fn snapshot_attrs(atts: &dyn Attributes) -> Vec<StoredAttr> {
    let mut out = Vec::with_capacity(atts.length());
    for i in 0..atts.length() {
        let qname = atts.q_name(i).to_string();
        let prefix = if qname.contains(':') {
            qname.split(':').next().unwrap_or("").to_string()
        } else {
            String::new()
        };
        out.push(StoredAttr {
            prefix,
            local: atts.local_name(i).to_string(),
            ns: atts.uri(i).to_string(),
            qname,
            value: atts.value(i).to_string(),
        });
    }
    out
}

fn find_attr(attrs: &[StoredAttr], name: &str, preferred_ns: &[&str]) -> Option<String> {
    for ns in preferred_ns.iter().copied().chain(std::iter::once("")) {
        if let Some(a) = attrs.iter().find(|a| a.ns == ns && a.local == name) {
            if !a.value.is_empty() {
                return Some(a.value.clone());
            }
        }
    }
    None
}

fn set_attr_ns(attrs: &mut Vec<StoredAttr>, ns: &str, name: &str, value: &str, prefix: &str) {
    let qname = if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}:{name}")
    };
    if let Some(existing) = attrs.iter_mut().find(|a| a.ns == ns && a.local == name) {
        existing.value = value.to_string();
        existing.prefix = prefix.to_string();
        existing.qname = qname;
        return;
    }
    attrs.push(StoredAttr {
        prefix: prefix.to_string(),
        local: name.to_string(),
        ns: ns.to_string(),
        qname,
        value: value.to_string(),
    });
}

fn default_slab_for_process() -> &'static Path {
    static SLAB: OnceLock<PathBuf> = OnceLock::new();
    SLAB.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("amin-bc-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        dir.join("default.slab")
    })
}

fn dirname(path: &str) -> String {
    let p = Path::new(path);
    match p.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.display().to_string(),
        Some(_) => ".".to_string(),
        None => "/".to_string(),
    }
}

/// The bitcache storage filter.
pub struct BitcacheFilter {
    handler: Option<Node>,
    log: Option<Rc<dyn Log>>,
    mode: String,
    slab_path: Option<String>,
    bctool_path: Option<String>,
    capturing: bool,
    cap_attrs: Vec<StoredAttr>,
    buf: String,
}

impl BitcacheFilter {
    /// Construct from chain args (`slab_path` / `bctool_path` in `cfg`).
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        let cfg = &args.cfg;
        Self {
            handler: args.handler.clone(),
            log: args.log.clone(),
            mode: args.mode.clone(),
            slab_path: cfg.get("slab_path").cloned().filter(|s| !s.is_empty()),
            bctool_path: cfg.get("bctool_path").cloned().filter(|s| !s.is_empty()),
            capturing: false,
            cap_attrs: Vec::new(),
            buf: String::new(),
        }
    }

    fn bctool(&self) -> String {
        crate::util::bctool_path(self.bctool_path.as_deref())
    }

    fn slab(&self) -> String {
        match &self.slab_path {
            Some(p) if !p.is_empty() => p.clone(),
            _ => default_slab_for_process().display().to_string(),
        }
    }

    fn emit_object(&self, attrs: &[StoredAttr]) -> Result<(), SaxError> {
        let mut list = AttributeList::with_capacity(attrs.len());
        for a in attrs {
            list.push(Attribute {
                prefix: a.prefix.clone(),
                local_name: a.local.clone(),
                namespace_uri: a.ns.clone(),
                q_name: a.qname.clone(),
                value: a.value.clone(),
            });
        }
        let Some(h) = &self.handler else {
            return Ok(());
        };
        h.borrow_mut()
            .start_element(BC_NS, "object", "bc:object", &list)?;
        h.borrow_mut().end_element(BC_NS, "object", "bc:object")
    }

    fn emit_bc_stream(&self, bytes: &str) -> Result<(), SaxError> {
        let Some(h) = &self.handler else {
            return Ok(());
        };
        let mut list = AttributeList::with_capacity(1);
        list.push(Attribute {
            prefix: "amin".to_string(),
            local_name: "channel".to_string(),
            namespace_uri: AMIN_NS.to_string(),
            q_name: "amin:channel".to_string(),
            value: "bc-object".to_string(),
        });
        h.borrow_mut()
            .start_element(AMIN_NS, "stream", "amin:stream", &list)?;
        if !bytes.is_empty() {
            h.borrow_mut().characters(bytes)?;
        }
        h.borrow_mut().end_element(AMIN_NS, "stream", "amin:stream")
    }

    fn write_dest(&self, dest: &str, bytes: &[u8]) -> bool {
        if self.mode != "run" {
            return false;
        }
        let dir = dirname(dest);
        if dir != "." && !dir.is_empty() {
            if let Err(e) = fs::create_dir_all(&dir) {
                log_error(
                    &self.log,
                    &format!("[bc/dest] cannot write {dest}: {e}"),
                );
                return false;
            }
        }
        if let Err(e) = fs::write(dest, bytes) {
            log_error(&self.log, &format!("[bc/dest] cannot write {dest}: {e}"));
            return false;
        }
        log_info(&self.log, &format!("[bc/dest] {dest} <- {} bytes", bytes.len()));
        true
    }

    fn bctool_put(&self, data: &[u8]) -> Option<(String, String)> {
        let bctool = self.bctool();
        if !cmd_exists(&bctool) {
            log_error(&self.log, &format!("[bc] bctool binary not found at {bctool}"));
            return None;
        }
        let slab = self.slab();
        let out = run_tool(
            &bctool,
            &[
                "put".to_string(),
                "--slab".to_string(),
                slab,
            ],
            Some(data),
        );
        if !out.ok {
            let err = String::from_utf8_lossy(&out.stderr);
            let suffix = if err.is_empty() {
                String::new()
            } else {
                format!(" stderr={err}")
            };
            log_error(
                &self.log,
                &format!("[bc/put] bctool rc={}{suffix}", out.rc),
            );
            return None;
        }
        let mut kv: BTreeMap<String, String> = BTreeMap::new();
        for line in out.text().split('\n') {
            let line = line.trim_end_matches('\n');
            if let Some((k, v)) = line.split_once('\t') {
                kv.insert(k.to_string(), v.to_string());
            }
        }
        let hash = kv.get("hash")?;
        if hash.len() != 64 {
            return None;
        }
        let size = kv
            .get("size")
            .cloned()
            .unwrap_or_else(|| data.len().to_string());
        Some((hash.clone(), size))
    }

    fn bctool_get(&self, hash: &str) -> Option<Vec<u8>> {
        if hash.len() != 64 {
            return None;
        }
        let bctool = self.bctool();
        let slab = self.slab();
        let out = run_tool(
            &bctool,
            &[
                "get".to_string(),
                "--slab".to_string(),
                slab,
                "--hash".to_string(),
                hash.to_string(),
            ],
            Some(b""),
        );
        if !out.ok {
            let err = String::from_utf8_lossy(&out.stderr);
            let suffix = if err.is_empty() {
                String::new()
            } else {
                format!(" stderr={err}")
            };
            log_error(
                &self.log,
                &format!("[bc/get] bctool rc={} hash={hash}{suffix}", out.rc),
            );
            return None;
        }
        Some(out.stdout)
    }
}

impl Filter for BitcacheFilter {
    filter_handler!();

    fn start_document(&mut self) -> Result<(), SaxError> {
        self.capturing = false;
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
        if uri == BC_NS && local_name == "object" && !self.capturing {
            self.capturing = true;
            self.cap_attrs = snapshot_attrs(atts);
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
        if self.capturing {
            if uri == BC_NS && local_name == "object" {
                self.capturing = false;
                let data = std::mem::take(&mut self.buf);
                let mut attrs = std::mem::take(&mut self.cap_attrs);
                let hash_v = find_attr(&attrs, "hash", &[BC_NS]);
                let has_hash = hash_v.is_some();
                let has_data = !data.is_empty();

                if has_data && !has_hash {
                    if let Some((hash, size)) = self.bctool_put(data.as_bytes()) {
                        set_attr_ns(&mut attrs, BC_NS, "hash", &hash, "bc");
                        set_attr_ns(&mut attrs, BC_NS, "size", &size, "bc");
                        self.emit_object(&attrs)?;
                    } else {
                        log_error(
                            &self.log,
                            &format!(
                                "[bc/object] bctool put failed on payload len {}",
                                data.len()
                            ),
                        );
                    }
                } else if has_hash && !has_data {
                    let hash = hash_v.unwrap_or_default();
                    let raw = self.bctool_get(&hash);
                    self.emit_object(&attrs)?;
                    match raw {
                        Some(bytes) if !bytes.is_empty() => {
                            let dest = find_attr(&attrs, "dest", &[BC_NS]);
                            let written = dest
                                .as_deref()
                                .filter(|d| !d.is_empty())
                                .is_some_and(|d| self.write_dest(d, &bytes));
                            if !written {
                                let text = String::from_utf8_lossy(&bytes);
                                self.emit_bc_stream(&text)?;
                            }
                        }
                        Some(_) => {}
                        None => {
                            log_error(
                                &self.log,
                                &format!("[bc/object] bctool get failed for hash={hash}"),
                            );
                        }
                    }
                } else {
                    self.emit_object(&attrs)?;
                    if has_data && has_hash {
                        self.emit_bc_stream(&data)?;
                    }
                }
            }
            return Ok(());
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }
}

/// Register the storage filter.
pub fn register(reg: &mut crate::Registry) {
    reg.register(
        "Amin::Filter::Storage::Bitcache",
        None,
        Box::new(|a| Box::new(BitcacheFilter::new(&a))),
    );
}
