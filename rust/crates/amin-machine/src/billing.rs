//! `Amin::Filter::Billing::CgroupV2` — emits additive `<amin:billing>`
//! siblings after a running command's `<status>` closes.

use std::collections::BTreeMap;
use std::rc::Rc;

use amin_sax::{Attributes, SaxError};

use crate::util::{emit_amin, fwd_end, fwd_start, ClarkAttrs};
use crate::{filter_handler, Filter, FilterArgs, Log, Node, SharedScope, AMIN_NS};

#[derive(Debug, Clone)]
struct Record {
    start_usec: i64,
    cg_path: Option<String>,
    tenant_id: String,
}

fn attr_val(a: &ClarkAttrs, name: &str) -> Option<String> {
    if let Some(v) = a.0.get(&format!("{{}}{name}")) {
        return Some(v.clone());
    }
    a.0.get(&format!("{{{AMIN_NS}}}{name}")).cloned()
}

fn read_file(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

fn cgroup_path_for_pid(pid: &str) -> Option<String> {
    if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let content = read_file(&format!("/proc/{pid}/cgroup"))?;
    let line = content.lines().next()?;
    let rest = line.strip_prefix("0::")?;
    if !rest.starts_with('/') {
        return None;
    }
    let p: String = rest.chars().take_while(|c| !c.is_whitespace()).collect();
    if p.is_empty() {
        None
    } else {
        Some(format!("/sys/fs/cgroup{p}"))
    }
}

fn cpu_usage_usec(pid: &str, cg: Option<&str>) -> i64 {
    let resolved = cg.map(str::to_string).or_else(|| cgroup_path_for_pid(pid));
    if let Some(cg) = resolved {
        if let Some(stat) = read_file(&format!("{cg}/cpu.stat")) {
            for line in stat.lines() {
                let mut it = line.split_whitespace();
                if it.next() == Some("usage_usec") {
                    if let Some(raw) = it.next() {
                        if let Ok(v) = raw.parse::<i64>() {
                            return v;
                        }
                    }
                }
            }
        }
    }
    if let Some(stat) = read_file(&format!("/proc/{pid}/stat")) {
        // Strip the leading "pid (comm) " prefix the same way the Perl does.
        let rest = if let Some(close) = stat.find(')') {
            let after = &stat[close + 1..];
            after.trim_start()
        } else {
            stat.as_str()
        };
        let f: Vec<&str> = rest.split_whitespace().collect();
        let get = |i: usize| -> i64 {
            f.get(i).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0)
        };
        let ticks = get(11) + get(12);
        let clk = 100i64;
        return ticks * 1_000_000 / clk;
    }
    0
}

fn rss_kb(pid: &str, cg: Option<&str>) -> i64 {
    let resolved = cg.map(str::to_string).or_else(|| cgroup_path_for_pid(pid));
    if let Some(cg) = resolved {
        for f in ["memory.peak", "memory.current"] {
            if let Some(v) = read_file(&format!("{cg}/{f}")) {
                let digits: String = v.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(n) = digits.parse::<i64>() {
                    return n / 1024;
                }
            }
        }
    }
    if let Some(status) = read_file(&format!("/proc/{pid}/status")) {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                let raw: String = rest
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(n) = raw.parse::<i64>() {
                    return n;
                }
            }
        }
    }
    0
}

fn emit_billing(
    handler: &Option<Node>,
    pid: &str,
    cpu_ms: i64,
    rss_kb: i64,
    tenant: &str,
) -> Result<(), SaxError> {
    let pairs = [
        ("pid", pid.to_string()),
        ("cpu_ms", cpu_ms.to_string()),
        ("rss_kb", rss_kb.to_string()),
        ("egress_bytes", "0".to_string()),
        ("disk_rw_bytes", "0".to_string()),
        ("tenant_id", tenant.to_string()),
    ];
    let refs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    emit_amin(handler, "billing", &refs)
}

/// The cgroup billing filter.
pub struct CgroupV2Filter {
    handler: Option<Node>,
    log: Option<Rc<dyn Log>>,
    scope: SharedScope,
    records: BTreeMap<String, Record>,
    in_running_result: bool,
    capturing_pid: bool,
    pid_buf: String,
    status_pid: Option<String>,
    status_duration: Option<String>,
}

impl CgroupV2Filter {
    /// Construct from chain args.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            log: args.log.clone(),
            scope: args.scope.clone(),
            records: BTreeMap::new(),
            in_running_result: false,
            capturing_pid: false,
            pid_buf: String::new(),
            status_pid: None,
            status_duration: None,
        }
    }

    fn tenant_id(&self) -> String {
        self.scope.borrow().tenant_id.clone()
    }
}

impl Filter for CgroupV2Filter {
    filter_handler!();

    fn start_document(&mut self) -> Result<(), SaxError> {
        self.records.clear();
        self.in_running_result = false;
        self.capturing_pid = false;
        self.pid_buf.clear();
        self.status_pid = None;
        self.status_duration = None;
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
        let a = ClarkAttrs::from(atts);
        if uri == AMIN_NS {
            if local_name == "result" && attr_val(&a, "kind").as_deref() == Some("running") {
                self.in_running_result = true;
            }
            if local_name == "stream"
                && self.in_running_result
                && attr_val(&a, "channel").as_deref() == Some("pid")
            {
                self.capturing_pid = true;
                self.pid_buf.clear();
            }
            if local_name == "status" {
                self.status_pid = attr_val(&a, "pid");
                self.status_duration = attr_val(&a, "duration");
            }
        }
        fwd_start(&self.handler, uri, local_name, q_name, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        if self.capturing_pid {
            self.pid_buf.push_str(ch);
        }
        if let Some(h) = &self.handler {
            return h.borrow_mut().characters(ch);
        }
        Ok(())
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        if uri == AMIN_NS && local_name == "stream" && self.capturing_pid {
            self.capturing_pid = false;
            let pid = self.pid_buf.trim().to_string();
            if !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()) {
                let cg = cgroup_path_for_pid(&pid);
                let start = cpu_usage_usec(&pid, cg.as_deref());
                let tenant = self.tenant_id();
                self.records.insert(
                    pid.clone(),
                    Record {
                        start_usec: start,
                        cg_path: cg,
                        tenant_id: tenant,
                    },
                );
            }
        }
        if uri == AMIN_NS && local_name == "result" && self.in_running_result {
            self.in_running_result = false;
        }
        if uri == AMIN_NS && local_name == "status" {
            let pid = self.status_pid.take();
            let duration = self.status_duration.take();
            fwd_end(&self.handler, uri, local_name, q_name)?;
            if let Some(pid) = pid.filter(|p| !p.is_empty()) {
                if let Some(rec) = self.records.remove(&pid) {
                    let is_amin_cg = rec
                        .cg_path
                        .as_deref()
                        .is_some_and(|cg| cg.contains("/sys/fs/cgroup/amin/"));
                    let mut cpu_ms: Option<i64> = None;
                    let mut rss: Option<i64> = None;
                    if is_amin_cg {
                        let final_use = cpu_usage_usec(&pid, rec.cg_path.as_deref());
                        let delta = (final_use - rec.start_usec).max(0);
                        cpu_ms = Some(delta / 1000);
                        rss = Some(rss_kb(&pid, rec.cg_path.as_deref()));
                    }
                    if cpu_ms.unwrap_or(0) == 0 {
                        let final_use = cpu_usage_usec(&pid, None);
                        if final_use > 0 && rec.start_usec > 0 {
                            let delta = final_use - rec.start_usec;
                            if delta > 0 {
                                cpu_ms = Some(delta / 1000);
                            }
                        }
                    }
                    if cpu_ms.unwrap_or(0) == 0 {
                        if let Some(d) = &duration {
                            let valid = !d.is_empty()
                                && d.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                                && d.matches('.').count() <= 1
                                && !d.starts_with('.')
                                && !d.ends_with('.');
                            if valid {
                                if let Ok(v) = d.parse::<f64>() {
                                    cpu_ms = Some((v * 1000.0) as i64);
                                }
                            }
                        }
                    }
                    emit_billing(
                        &self.handler,
                        &pid,
                        cpu_ms.unwrap_or(0),
                        rss.unwrap_or(0),
                        &rec.tenant_id,
                    )?;
                }
            }
            return Ok(());
        }
        fwd_end(&self.handler, uri, local_name, q_name)
    }
}

/// Register the billing filter.
pub fn register(reg: &mut crate::Registry) {
    reg.register(
        "Amin::Filter::Billing::CgroupV2",
        None,
        Box::new(|a| Box::new(CgroupV2Filter::new(&a))),
    );
}
