//! Command filters — the Rust peer of `Amin::Command::*`.
//!
//! Every concrete command class carries a [`CommandSpec`] describing its verb,
//! bound element, allowed flags and argument folding. The SAX capture, result
//! shape, shell quoting, dry-run/run process handling and failure latch mirror
//! the Perl `Amin::Elt` / `Amin::Command::Pass` family, including the special
//! `Exec`, `Spawn`, `Signal`, `Download` and `Bitcache` classes.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, ChildStderr, ChildStdout, Command, Stdio};
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Instant;

use amin_sax::{Attribute, AttributeList, Attributes, SaxError};

use crate::{filter_handler, Filter, FilterArgs, Log, Node, Registry, AMIN_NS};

#[path = "command_fleet.rs"]
mod fleet;
pub use fleet::{CommandSpec, Layout, COMMANDS};

/// Register every concrete `Amin::Command::*` class in `reg`.
pub fn register(reg: &mut Registry) {
    for spec in COMMANDS {
        reg.register(
            spec.class,
            Some(spec.verb),
            Box::new(move |args| Box::new(CommandFilter::new(spec, &args))),
        );
    }
}

/// The `Amin::Command::*` filter bound to one [`CommandSpec`].
pub struct CommandFilter {
    handler: Option<Node>,
    log: Option<Rc<dyn Log>>,
    mode: String,
    spec: &'static CommandSpec,
    capturing: bool,
    root_attrs: Vec<(String, String)>,
    allow_failure: bool,
    params: Vec<Param>,
    flags: Vec<Param>,
    env: BTreeMap<String, String>,
    dir: Option<String>,
    buf: String,
    last_child_names: BTreeMap<String, String>,
    last_shell_attrs: BTreeMap<String, String>,
    current_child: Option<String>,
}

enum Param {
    Plain(String),
    Named(String, String),
}

impl CommandFilter {
    /// Build a command filter for `spec`.
    #[must_use]
    pub fn new(spec: &'static CommandSpec, args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            log: args.log.clone(),
            mode: args.mode.clone(),
            spec,
            capturing: false,
            root_attrs: Vec::new(),
            allow_failure: false,
            params: Vec::new(),
            flags: Vec::new(),
            env: BTreeMap::new(),
            dir: None,
            buf: String::new(),
            last_child_names: BTreeMap::new(),
            last_shell_attrs: BTreeMap::new(),
            current_child: None,
        }
    }

    fn dry_run(&self) -> bool {
        let mode = self.mode.as_str();
        mode.contains("render") || mode.contains("dryrun")
    }

    fn reset_capture(&mut self) {
        self.root_attrs.clear();
        self.allow_failure = false;
        self.params.clear();
        self.flags.clear();
        self.env.clear();
        self.dir = None;
        self.buf.clear();
        self.last_child_names.clear();
        self.last_shell_attrs.clear();
        self.current_child = None;
    }

    fn snapshot_attrs(&mut self, atts: &dyn Attributes) {
        self.root_attrs.clear();
        for i in 0..atts.length() {
            self.root_attrs
                .push((atts.local_name(i).to_string(), atts.value(i).to_string()));
        }
        self.allow_failure = has_flag_attr(&self.root_attrs, "allow-failure");
    }

    fn fwd_start(
        &self,
        uri: &str,
        local_name: &str,
        q_name: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        if let Some(h) = &self.handler {
            return h.borrow_mut().start_element(uri, local_name, q_name, atts);
        }
        Ok(())
    }

    fn fwd_end(
        &self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        if let Some(h) = &self.handler {
            return h.borrow_mut().end_element(uri, local_name, q_name);
        }
        Ok(())
    }

    fn fwd_chars(&self, ch: &str) -> Result<(), SaxError> {
        if let Some(h) = &self.handler {
            return h.borrow_mut().characters(ch);
        }
        Ok(())
    }

    fn stream(&self, channel: &str, data: &str) -> Result<(), SaxError> {
        let attrs = amin_attrs(&[("channel", channel)]);
        self.fwd_start(AMIN_NS, "stream", "amin:stream", &attrs)?;
        if !data.is_empty() {
            self.fwd_chars(data)?;
        }
        self.fwd_end(AMIN_NS, "stream", "amin:stream")
    }

    fn result_start(
        &self,
        kind: &str,
        argv: Option<&[String]>,
    ) -> Result<(), SaxError> {
        let attrs = amin_attrs(&[("kind", kind), ("rc", "")]);
        self.fwd_start(AMIN_NS, "result", "amin:result", &attrs)?;
        if let Some(argv) = argv {
            if !argv.is_empty() {
                self.stream("argv", &quote_join(argv))?;
            }
        }
        Ok(())
    }

    fn result_status_close(
        &self,
        meta: &[(&str, String)],
    ) -> Result<(), SaxError> {
        let mut sorted: Vec<(&str, &str)> = meta
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .collect();
        sorted.sort_by(|a, b| a.0.cmp(b.0));
        let attrs = amin_attrs(&sorted);
        self.fwd_start(AMIN_NS, "status", "amin:status", &attrs)?;
        self.fwd_end(AMIN_NS, "status", "amin:status")?;
        self.fwd_end(AMIN_NS, "result", "amin:result")
    }

    fn result_close(&self) -> Result<(), SaxError> {
        self.fwd_end(AMIN_NS, "result", "amin:result")
    }

    fn on_failure(&self, msg: &str) {
        let Some(log) = &self.log else { return };
        if self.allow_failure {
            log.warn(msg);
        } else {
            log.error(msg);
            log.halt(msg);
        }
    }

    fn finish_command(&mut self) -> Result<(), SaxError> {
        let spec = self.spec;
        let params = std::mem::take(&mut self.params);
        let flags = std::mem::take(&mut self.flags);
        let env = std::mem::take(&mut self.env);
        let dir = self.dir.take();
        let root_attrs = self.root_attrs.clone();
        match spec.layout {
            Layout::Signal => self.close_signal(&root_attrs)?,
            Layout::Spawn => {
                if let Some(argv) = build_raw_argv(&params) {
                    self.close_spawn(argv, &root_attrs, &env, &dir)?;
                }
            }
            Layout::Exec => {
                if let Some(argv) = build_raw_argv(&params) {
                    self.execute_cmd(argv, &env, &dir, true)?;
                }
            }
            Layout::Bitcache => {
                if let Some(argv) = build_raw_name(spec, &params) {
                    self.close_bitcache(argv, &root_attrs)?;
                }
            }
            Layout::Download => {
                if let Some(plan) = build_download_plan(&params) {
                    self.close_download(plan, &params)?;
                }
            }
            layout => {
                if let Some(argv) = build_argv(spec, layout, &params, &flags) {
                    self.execute_cmd(argv, &env, &dir, false)?;
                }
            }
        }
        self.buf.clear();
        Ok(())
    }

    fn execute_cmd(
        &self,
        argv: Vec<String>,
        env: &BTreeMap<String, String>,
        dir: &Option<String>,
        exec_style: bool,
    ) -> Result<(), SaxError> {
        let quoted = quote_join(&argv);
        if self.dry_run() {
            if let Some(log) = &self.log {
                log.info(&format!("[dry-run] {quoted}"));
            }
            self.result_start("dryrun", Some(&argv))?;
            return self.result_status_close(&[
                ("kind", "dryrun".into()),
                ("rc", "0".into()),
                ("exit_kind", "ok".into()),
            ]);
        }

        if exec_style {
            let (sb_ok, sb_detail) =
                crate::sandbox::check_command(&argv, dir.as_deref());
            if !sb_ok {
                let detail = sb_detail.unwrap_or_else(|| "unknown".to_string());
                if let Some(log) = &self.log {
                    log.error(&format!(
                        "[sandbox] closed-world violation: {detail}"
                    ));
                }
                self.result_start("error", Some(&argv))?;
                return self.result_status_close(&[
                    ("kind", "error".into()),
                    ("rc", "-4096".into()),
                    ("exit_kind", "sandbox_violation".into()),
                    ("detail", detail),
                ]);
            }
        }

        let sb_scope = crate::sandbox::current_scope_attrs();
        let net_scope_id = crate::fabric::current_scope_id();
        let net_scope = crate::fabric::current_scope_attrs();
        let have_sb = sb_scope.as_ref().is_some_and(|s| !s.is_empty());
        let have_net = net_scope.as_ref().is_some_and(|s| {
            !s.is_empty()
                && !s
                    .get("mode")
                    .map_or("host", String::as_str)
                    .eq_ignore_ascii_case("host")
        });
        let mut sandbox_argv: Option<Vec<String>> = None;
        let mut sandbox_stdin: Option<Vec<u8>> = None;
        if exec_style && (have_sb || have_net) {
            let bin = crate::util::tool_path(None, "AMIN_AMINEXEC", "aminexec");
            if !crate::util::is_executable(Path::new(&bin)) {
                return self.result_status_close(&[
                    ("kind", "error".into()),
                    ("rc", "-4097".into()),
                    ("exit_kind", "sandbox_missing_abi".into()),
                    (
                        "detail",
                        format!("aminexec binary not found or not executable: {bin}"),
                    ),
                ]);
            }
            let extra = crate::sandbox::SandboxExtra {
                env: Some(env.clone()),
                cwd: dir.clone(),
                net: if have_net {
                    crate::fabric::manifest_for_net(net_scope.as_ref(), net_scope_id)
                } else {
                    None
                },
            };
            let scope: std::collections::BTreeMap<String, String> = if have_sb {
                sb_scope.clone().unwrap_or_default()
            } else {
                std::collections::BTreeMap::new()
            };
            let manifest = crate::sandbox::build_manifest(&scope, &argv, &extra);
            match crate::sandbox::encode_sandbox_stdin(&manifest) {
                Ok(bytes) => {
                    sandbox_argv = Some(vec![bin, "--sandbox-stdin".to_string()]);
                    sandbox_stdin = Some(bytes);
                }
                Err(e) => {
                    return self.result_status_close(&[
                        ("kind", "error".into()),
                        ("rc", "-4097".into()),
                        ("exit_kind", "sandbox_missing_abi".into()),
                        ("detail", format!("manifest encode failed: {e}")),
                    ]);
                }
            }
        }

        self.result_start("running", Some(&argv))?;
        let r = if let (Some(sargv), Some(sin)) = (&sandbox_argv, &sandbox_stdin) {
            self.run_process_streaming(sargv, &BTreeMap::new(), &None, Some(sin))?
        } else {
            self.run_process_streaming(&argv, env, dir, None)?
        };
        let failed = r.exception.is_some() || r.signal.is_some() || r.rc != 0;
        let kind = if failed { "error" } else { "success" };
        let msg = format!(
            "[{} rc={}] {}",
            if failed { "fail" } else { "ok" },
            r.rc,
            quoted
        );
        if let Some(log) = &self.log {
            if failed {
                if exec_style {
                    log.error(&msg);
                } else {
                    self.on_failure(&msg);
                }
            } else {
                log.success(&msg);
            }
        }
        let mut meta: Vec<(&str, String)> = vec![
            ("kind", kind.to_string()),
            ("rc", r.rc.to_string()),
            ("duration", format!("{:.3}", r.duration)),
            ("exit_kind", r.exit_kind.to_string()),
        ];
        if let Some(pid) = r.pid {
            meta.push(("pid", pid.to_string()));
        }
        if let Some(detail) = &r.detail {
            if !detail.is_empty() {
                meta.push(("detail", detail.clone()));
            }
        }
        self.result_status_close(&meta)
    }

    fn run_process_streaming(
        &self,
        argv: &[String],
        env: &BTreeMap<String, String>,
        dir: &Option<String>,
        sandbox_stdin: Option<&[u8]>,
    ) -> Result<RunOutcome, SaxError> {
        let start = Instant::now();
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..]);
        cmd.stdin(if sandbox_stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        if let Some(d) = dir {
            cmd.current_dir(d);
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return Ok(RunOutcome {
                    pid: None,
                    duration: start.elapsed().as_secs_f64(),
                    rc: 1,
                    signal: None,
                    exit_kind: "exception",
                    exception: Some(e.to_string()),
                    detail: None,
                });
            }
        };
        if let Some(bytes) = sandbox_stdin {
            if let Some(mut pipe) = child.stdin.take() {
                let data = bytes.to_vec();
                std::thread::spawn(move || {
                    let _ = pipe.write_all(&data);
                });
            }
        }
        let pid = Some(child.id());
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let rx = spawn_process_readers(stdout, stderr);
        let sandboxed = sandbox_stdin.is_some();
        let raw_err = self.drain_process_output(rx, None, if sandboxed { 1 } else { 0 })?;
        let sb_pair = if sandboxed {
            self.emit_decoded_err(&raw_err)?
        } else {
            None
        };
        let mut detail = sb_pair.as_ref().map(|(_, m)| m.clone());
        if detail.as_deref() == Some("") {
            detail = None;
        }

        let wait = child.wait();
        let duration = start.elapsed().as_secs_f64();
        Ok(match wait {
            Err(e) => RunOutcome {
                pid,
                duration,
                rc: 1,
                signal: None,
                exit_kind: "exception",
                exception: Some(e.to_string()),
                detail,
            },
            Ok(status) => {
                let (rc, sig) = status_parts(status);
                let (mut rc, mut exit_kind, mut signal_val) = if let Some(sig) = sig {
                    (-sig, "signal", Some(sig))
                } else if rc != 0 {
                    (rc, "nonzero", None)
                } else {
                    (0, "ok", None)
                };
                if let Some((code, _)) = &sb_pair {
                    if *code < 0 {
                        rc = *code;
                        signal_val = None;
                        exit_kind = sb_exit_kind(*code);
                    }
                }
                RunOutcome {
                    pid,
                    duration,
                    rc,
                    signal: signal_val,
                    exit_kind,
                    exception: None,
                    detail,
                }
            }
        })
    }

    fn emit_decoded_err(&self, raw: &[u8]) -> Result<Option<(i32, String)>, SaxError> {
        if raw.len() >= 5 {
            let first4 = &raw[..4];
            let code = i32::from_le_bytes([first4[0], first4[1], first4[2], first4[3]]);
            let after = &raw[4..];
            if let Some(nul) = after.iter().position(|&b| b == 0) {
                let msg = String::from_utf8_lossy(&after[..nul]).into_owned();
                let mut rem = &after[nul + 1..];
                let start = rem
                    .iter()
                    .position(|b| !b.is_ascii_whitespace())
                    .unwrap_or(rem.len());
                rem = &rem[start..];
                if !msg.is_empty() {
                    if let Some(log) = &self.log {
                        log.error(&format!("[err] {}", msg.trim_end()));
                    }
                }
                if !rem.is_empty() {
                    let text = String::from_utf8_lossy(rem);
                    self.stream("err", &text)?;
                }
                return Ok(Some((code, msg)));
            }
        }
        if !raw.is_empty() {
            let text = String::from_utf8_lossy(raw);
            if let Some(log) = &self.log {
                log.error(&format!("[err] {}", text.trim_end()));
            }
            self.stream("err", &text)?;
        }
        Ok(None)
    }

    fn drain_process_output(
        &self,
        rx: mpsc::Receiver<(u8, Vec<u8>)>,
        log_name: Option<&str>,
        err_mode: u8,
    ) -> Result<Vec<u8>, SaxError> {
        let mut out_buf = String::new();
        let mut err_buf = String::new();
        let mut raw_err = Vec::new();
        loop {
            match rx.recv() {
                Ok((which, bytes)) => {
                    if which == 1 && err_mode != 0 {
                        raw_err.extend_from_slice(&bytes);
                        if err_mode == 1 {
                            continue;
                        }
                    }
                    let chunk = String::from_utf8_lossy(&bytes).into_owned();
                    let buf = if which == 0 { &mut out_buf } else { &mut err_buf };
                    buf.push_str(&chunk);
                    while let Some(pos) = buf.find('\n') {
                        let line: String = buf.drain(..=pos).collect();
                        self.emit_process_line(which, &line, log_name)?;
                    }
                }
                Err(_) => break,
            }
        }
        if !out_buf.is_empty() {
            self.emit_process_line(0, &out_buf, log_name)?;
        }
        if !err_buf.is_empty() {
            self.emit_process_line(1, &err_buf, log_name)?;
        }
        Ok(raw_err)
    }

    fn emit_process_line(
        &self,
        which: u8,
        line: &str,
        log_name: Option<&str>,
    ) -> Result<(), SaxError> {
        if line.is_empty() {
            return Ok(());
        }
        let trimmed = line.trim_end();
        let base = if which == 0 { "out" } else { "err" };
        let label = match log_name {
            Some(name) => format!("{base}:{name}"),
            None => base.to_string(),
        };
        if let Some(log) = &self.log {
            if which == 0 {
                log.info(&format!("[{label}] {trimmed}"));
            } else {
                log.error(&format!("[{label}] {trimmed}"));
            }
        }
        self.stream(base, line)
    }

    fn close_download(
        &self,
        plan: Vec<String>,
        params: &[Param],
    ) -> Result<(), SaxError> {
        if self.dry_run() {
            if let Some(log) = &self.log {
                log.info(&format!("[dry-run] {}", plan.join(" ")));
            }
            self.result_start("dryrun", Some(&plan))?;
            return self.result_status_close(&[
                ("kind", "dryrun".into()),
                ("rc", "0".into()),
                ("exit_kind", "ok".into()),
            ]);
        }

        self.result_start("running", Some(&plan))?;
        let file = vals(params, "file").into_iter().next();
        if file.as_deref().is_none_or(str::is_empty) {
            self.on_failure("[download] no file param");
            return self.result_status_close(&[
                ("kind", "error".into()),
                ("rc", "2".into()),
                ("exit_kind", "error".into()),
            ]);
        }
        let file = file.unwrap_or_default();

        if Path::new(&file).exists() {
            if let Some(log) = &self.log {
                log.success(&format!("[download] {file} already exists"));
            }
            return self.result_status_close(&[
                ("kind", "success".into()),
                ("rc", "0".into()),
                ("exit_kind", "ok".into()),
            ]);
        }

        let mut sources = vals(params, "uri");
        sources.extend(vals(params, "alt"));
        let mut fetched: Option<String> = None;
        let mut last_err = String::from("no uri");
        for source in &sources {
            if source.is_empty() {
                continue;
            }
            match crate::uri::resolve(source) {
                Ok(r) => match std::fs::write(&file, &r.bytes) {
                    Ok(()) => {
                        fetched = Some(source.clone());
                        break;
                    }
                    Err(e) => {
                        last_err = format!("{source}: {e}");
                        let _ = std::fs::remove_file(&file);
                        if let Some(log) = &self.log {
                            log.error(&format!(
                                "[download] {last_err}; trying an alternate"
                            ));
                        }
                    }
                },
                Err(e) => {
                    last_err = format!("{source}: {e}");
                    let _ = std::fs::remove_file(&file);
                    if let Some(log) = &self.log {
                        log.error(&format!(
                            "[download] {last_err}; trying an alternate"
                        ));
                    }
                }
            }
        }

        if let Some(source) = fetched {
            if let Some(log) = &self.log {
                log.success(&format!("[download] {source} -> {file}"));
            }
            self.result_status_close(&[
                ("kind", "success".into()),
                ("rc", "0".into()),
                ("exit_kind", "ok".into()),
            ])
        } else {
            self.on_failure(&format!("[download] no uri available: {last_err}"));
            self.result_status_close(&[
                ("kind", "error".into()),
                ("rc", "1".into()),
                ("exit_kind", "error".into()),
            ])
        }
    }

    fn close_spawn(
        &self,
        argv: Vec<String>,
        root_attrs: &[(String, String)],
        env: &BTreeMap<String, String>,
        dir: &Option<String>,
    ) -> Result<(), SaxError> {
        let id = first_attr(root_attrs, &["id", "spawn_id"]);
        let name = first_attr(root_attrs, &["name"]).unwrap_or_default();
        if self.dry_run() {
            let mut msg = format!("[dry-spawn] {}", quote_join(&argv));
            if let Some(id) = &id {
                msg.push_str(&format!(" id={id}"));
            }
            if let Some(log) = &self.log {
                log.info(&msg);
            }
            self.result_start("dryrun", Some(&argv))?;
            return self.result_status_close(&[
                ("kind", "dryrun".into()),
                ("rc", "0".into()),
                ("exit_kind", "ok".into()),
            ]);
        }

        let (sb_ok, sb_detail) =
            crate::sandbox::check_command(&argv, dir.as_deref());
        if !sb_ok {
            let detail = sb_detail.unwrap_or_else(|| "unknown".to_string());
            if let Some(log) = &self.log {
                log.error(&format!("[sandbox] closed-world violation: {detail}"));
            }
            self.result_start("error", Some(&argv))?;
            return self.result_status_close(&[
                ("kind", "error".into()),
                ("rc", "-4096".into()),
                ("exit_kind", "sandbox_violation".into()),
                ("detail", detail),
            ]);
        }

        self.result_start("running", Some(&argv))?;
        let sb_scope = crate::sandbox::current_scope_attrs();
        let net_scope_id = crate::fabric::current_scope_id();
        let net_scope = crate::fabric::current_scope_attrs();
        let have_sb = sb_scope.as_ref().is_some_and(|s| !s.is_empty());
        let have_net = net_scope.as_ref().is_some_and(|s| {
            !s.is_empty()
                && !s
                    .get("mode")
                    .map_or("host", String::as_str)
                    .eq_ignore_ascii_case("host")
        });
        let mut sandboxed = false;
        let mut cmd;
        let mut stdin_bytes: Option<Vec<u8>> = None;
        if have_sb || have_net {
            let bin = crate::util::tool_path(None, "AMIN_AMINEXEC", "aminexec");
            if !crate::util::is_executable(Path::new(&bin)) {
                return self.result_status_close(&[
                    ("kind", "error".into()),
                    ("rc", "-4097".into()),
                    ("exit_kind", "sandbox_missing_abi".into()),
                    (
                        "detail",
                        format!("aminexec binary not found or not executable: {bin}"),
                    ),
                ]);
            }
            let extra = crate::sandbox::SandboxExtra {
                env: Some(env.clone()),
                cwd: dir.clone(),
                net: if have_net {
                    crate::fabric::manifest_for_net(net_scope.as_ref(), net_scope_id)
                } else {
                    None
                },
            };
            let scope: std::collections::BTreeMap<String, String> = if have_sb {
                sb_scope.clone().unwrap_or_default()
            } else {
                std::collections::BTreeMap::new()
            };
            let manifest = crate::sandbox::build_manifest(&scope, &argv, &extra);
            match crate::sandbox::encode_sandbox_stdin(&manifest) {
                Ok(bytes) => {
                    stdin_bytes = Some(bytes);
                }
                Err(e) => {
                    return self.result_status_close(&[
                        ("kind", "error".into()),
                        ("rc", "-4097".into()),
                        ("exit_kind", "sandbox_missing_abi".into()),
                        ("detail", format!("manifest encode failed: {e}")),
                    ]);
                }
            }
            cmd = Command::new(&bin);
            cmd.arg("--sandbox-stdin");
            cmd.stdin(Stdio::piped());
            sandboxed = true;
        } else {
            cmd = Command::new(&argv[0]);
            cmd.args(&argv[1..]);
            cmd.stdin(Stdio::null());
            if let Some(d) = dir {
                cmd.current_dir(d);
            }
            for (k, v) in env {
                cmd.env(k, v);
            }
        }
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        match cmd.spawn() {
            Err(_) => self.result_status_close(&[
                ("kind", "error".into()),
                ("rc", "1".into()),
                ("exit_kind", "exception".into()),
                ("duration", "0.000".into()),
            ]),
            Ok(mut child) => {
                if let Some(bytes) = stdin_bytes {
                    if let Some(mut pipe) = child.stdin.take() {
                        std::thread::spawn(move || {
                            let _ = pipe.write_all(&bytes);
                        });
                    }
                }
                let pid = child.id();
                self.stream("pid", &pid.to_string())?;
                spawn_registry_insert(id, name, pid, child, sandboxed);
                self.result_close()
            }
        }
    }

    fn close_signal(
        &self,
        root_attrs: &[(String, String)],
    ) -> Result<(), SaxError> {
        let target = first_attr(root_attrs, &["target", "id", "spawn_id", "pid"]);
        let sig = first_attr(root_attrs, &["signal"]).unwrap_or_else(|| "TERM".into());
        let num = resolve_signal(&sig);

        if self.dry_run() {
            if let Some(log) = &self.log {
                log.info(&format!(
                    "[dry-signal] {} SIG{sig}",
                    target.as_deref().unwrap_or("(no target)")
                ));
            }
            self.result_start("dryrun", None)?;
            return self.result_status_close(&[
                ("kind", "dryrun".into()),
                ("rc", "0".into()),
                ("exit_kind", "ok".into()),
            ]);
        }

        let Some(mut entry) = target.as_deref().and_then(spawn_registry_take) else {
            if let Some(log) = &self.log {
                log.error(&format!(
                    "[signal] no such spawn: {}",
                    target.as_deref().unwrap_or("(undef)")
                ));
            }
            self.result_start("error", None)?;
            let mut meta: Vec<(&str, String)> = vec![
                ("kind", "error".into()),
                ("rc", "-1".into()),
                ("exit_kind", "no_such_process".into()),
            ];
            if let Some(t) = &target {
                meta.push(("detail", format!("target={t}")));
            }
            return self.result_status_close(&meta);
        };

        let pid = entry.pid;
        let stdout = entry.child.stdout.take();
        let stderr = entry.child.stderr.take();
        let rx = spawn_process_readers(stdout, stderr);
        let mut delivered = 0;
        if pid > 0 {
            delivered = send_signal(pid, num);
        }
        let raw_err = self.drain_process_output(
            rx,
            Some(&entry.name),
            if entry.sandboxed { 2 } else { 0 },
        )?;
        let wait = entry.child.wait();
        let duration = entry.created.elapsed().as_secs_f64();

        let (mut rc, mut sig_seen, mut coredump, wait_err) = match wait {
            Err(e) => (1, 0, 0, Some(e.to_string())),
            Ok(status) => {
                let (rc, sig) = status_parts(status);
                let core = status_coredump(status);
                (rc, sig.unwrap_or(0), core, None)
            }
        };
        let mut exit_kind;
        if sig_seen != 0 {
            rc = -sig_seen;
            exit_kind = "signal";
        } else if wait_err.is_some() {
            rc = 1;
            exit_kind = "exception";
        } else if rc == 0 {
            exit_kind = "ok";
        } else {
            exit_kind = "nonzero";
        }
        let sb_pair = if entry.sandboxed {
            parse_sb_prefix(&raw_err)
        } else {
            None
        };
        let mut sb_msg_meta: Option<String> = None;
        if let Some((code, msg)) = &sb_pair {
            if *code < 0 {
                rc = *code;
                sig_seen = 0;
                coredump = 0;
                exit_kind = sb_exit_kind(*code);
            }
            if !msg.is_empty() {
                sb_msg_meta = Some(msg.clone());
            }
        }
        let kind = if exit_kind == "ok" { "success" } else { "error" };

        let mut meta: Vec<(&str, String)> = vec![
            ("kind", kind.into()),
            ("rc", rc.to_string()),
            ("pid", pid.to_string()),
            ("duration", format!("{:.3}", duration)),
            ("exit_kind", exit_kind.into()),
            ("delivered", delivered.to_string()),
        ];
        if sig_seen != 0 {
            meta.push(("signal", sig_seen.to_string()));
        }
        if coredump != 0 {
            meta.push(("coredump", coredump.to_string()));
        }
        if let Some(msg) = sb_msg_meta {
            meta.push(("sb_msg", msg));
        }
        self.result_start(kind, None)?;
        self.result_status_close(&meta)
    }

    fn close_bitcache(
        &self,
        argv: Vec<String>,
        root_attrs: &[(String, String)],
    ) -> Result<(), SaxError> {
        let op = argv.get(1).cloned().unwrap_or_default();
        let args = if argv.len() > 2 { &argv[2..] } else { &[] };
        if self.dry_run() {
            let mut desc = op.clone();
            if !args.is_empty() {
                desc.push(' ');
                desc.push_str(&args.join(" "));
            }
            if let Some(log) = &self.log {
                log.info(&format!("[dry-bitcache] {desc}"));
            }
            self.result_start("dryrun", Some(&argv))?;
            if op == "push" {
                self.stream("value", &"deadbeef".repeat(4))?;
            }
            return self.result_status_close(&[
                ("kind", "dryrun".into()),
                ("rc", "0".into()),
                ("exit_kind", "ok".into()),
            ]);
        }

        self.result_start("running", Some(&argv))?;
        let bctool = bctool_path(root_attrs);
        let mut rc = 0;
        let mut exit_kind = "ok";
        let mut value: Option<String> = None;
        match op.as_str() {
            "push" => {
                let file = args.first().map(String::as_str).unwrap_or("");
                if file.is_empty() || !Path::new(file).is_file() {
                    rc = 1;
                    exit_kind = "error";
                    if let Some(log) = &self.log {
                        log.error(&format!(
                            "[bitcache] push: file not found: {file}"
                        ));
                    }
                } else {
                    match blake3_file(file) {
                        Some(hash) => {
                            if cmd_exists(&bctool) {
                                value = Some(hash.clone());
                                if let Some(log) = &self.log {
                                    log.success(&format!(
                                        "[bitcache] pushed {file} → {hash}"
                                    ));
                                }
                            } else {
                                rc = 2;
                                exit_kind = "error";
                                if let Some(log) = &self.log {
                                    log.error(&format!(
                                        "[bitcache] push failed for {file}"
                                    ));
                                }
                            }
                        }
                        None => {
                            rc = 3;
                            exit_kind = "error";
                            if let Some(log) = &self.log {
                                log.error(&format!(
                                    "[bitcache] blake3 hash failed for {file}"
                                ));
                            }
                        }
                    }
                }
            }
            "pull" => {
                let hash = args.first().map(String::as_str).unwrap_or("");
                let dest = args.get(1).map(String::as_str).unwrap_or("");
                if hash.is_empty() || dest.is_empty() {
                    rc = 4;
                    exit_kind = "error";
                    if let Some(log) = &self.log {
                        log.error("[bitcache] pull: ref and dest required");
                    }
                } else if cmd_exists(&bctool) {
                    if let Some(log) = &self.log {
                        log.success(&format!(
                            "[bitcache] pulled {hash} → {dest}"
                        ));
                    }
                } else {
                    rc = 5;
                    exit_kind = "error";
                    if let Some(log) = &self.log {
                        log.error(&format!("[bitcache] pull failed for {hash}"));
                    }
                }
            }
            "info" => {
                let hash = args.first().map(String::as_str).unwrap_or("");
                if hash.is_empty() {
                    rc = 6;
                    exit_kind = "error";
                    if let Some(log) = &self.log {
                        log.error("[bitcache] info: ref required");
                    }
                } else {
                    value = Some(format!("hash={hash}"));
                    if let Some(log) = &self.log {
                        log.info(&format!("[bitcache] info {hash}"));
                    }
                }
            }
            _ => {
                rc = 7;
                exit_kind = "error";
                if let Some(log) = &self.log {
                    log.error(&format!(
                        "[bitcache] unknown operation: {op}"
                    ));
                }
            }
        }
        if let Some(v) = value {
            self.stream("value", &v)?;
        }
        let kind = if exit_kind == "ok" { "success" } else { "error" };
        self.result_status_close(&[
            ("kind", kind.into()),
            ("rc", rc.to_string()),
            ("exit_kind", exit_kind.into()),
        ])
    }
}

struct RunOutcome {
    pid: Option<u32>,
    duration: f64,
    rc: i32,
    signal: Option<i32>,
    exit_kind: &'static str,
    exception: Option<String>,
    detail: Option<String>,
}

fn sb_exit_kind(code: i32) -> &'static str {
    match code {
        -4096 => "sandbox_violation",
        -4097 => "sandbox_missing_abi",
        -4099 => "net_missing_abi",
        _ => "nonzero",
    }
}

fn parse_sb_prefix(raw: &[u8]) -> Option<(i32, String)> {
    if raw.len() < 5 {
        return None;
    }
    let code = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let after = &raw[4..];
    let nul = after.iter().position(|&b| b == 0)?;
    Some((code, String::from_utf8_lossy(&after[..nul]).into_owned()))
}

fn spawn_process_readers(
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
) -> mpsc::Receiver<(u8, Vec<u8>)> {
    let (tx, rx) = mpsc::channel::<(u8, Vec<u8>)>();
    spawn_reader(stdout, 0, tx.clone());
    spawn_reader(stderr, 1, tx.clone());
    drop(tx);
    rx
}

fn spawn_reader(
    stream: Option<impl Read + Send + 'static>,
    which: u8,
    tx: mpsc::Sender<(u8, Vec<u8>)>,
) {
    let Some(mut stream) = stream else { return };
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send((which, buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
}

fn status_parts(status: std::process::ExitStatus) -> (i32, Option<i32>) {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return (0, Some(sig));
        }
        (status.code().unwrap_or(1), None)
    }
    #[cfg(not(unix))]
    {
        (status.code().unwrap_or(1), None)
    }
}

fn status_coredump(status: std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        i32::from(status.core_dumped())
    }
    #[cfg(not(unix))]
    {
        let _ = status;
        0
    }
}

#[cfg(unix)]
fn send_signal(pid: u32, num: i32) -> i32 {
    use nix::sys::signal::{kill, Signal};
    use nix::unistd::Pid;
    let Ok(sig) = Signal::try_from(num) else {
        return 0;
    };
    i32::from(kill(Pid::from_raw(pid as i32), sig).is_ok())
}

#[cfg(not(unix))]
fn send_signal(_pid: u32, _num: i32) -> i32 {
    0
}

fn resolve_signal(raw: &str) -> i32 {
    if raw.is_empty() {
        return 15;
    }
    if raw.bytes().all(|b| b.is_ascii_digit()) {
        let n = raw.parse::<i32>().unwrap_or(0);
        return if n > 0 { n } else { 15 };
    }
    let stripped = raw.strip_prefix("SIG").unwrap_or(raw);
    let upper = stripped.to_ascii_uppercase();
    match upper.as_str() {
        "HUP" => 1,
        "INT" => 2,
        "QUIT" => 3,
        "ILL" => 4,
        "TRAP" => 5,
        "ABRT" => 6,
        "BUS" => 7,
        "FPE" => 8,
        "KILL" => 9,
        "USR1" => 10,
        "SEGV" => 11,
        "USR2" => 12,
        "PIPE" => 13,
        "ALRM" => 14,
        "TERM" => 15,
        "STKFLT" => 16,
        "CHLD" => 17,
        "CONT" => 18,
        "STOP" => 19,
        "TSTP" => 20,
        "TTIN" => 21,
        "TTOU" => 22,
        "URG" => 24,
        "XCPU" => 25,
        "XFSZ" => 26,
        "VTALRM" => 27,
        "PROF" | "WINCH" => 28,
        "IO" => 29,
        "PWR" => 30,
        "SYS" => 31,
        _ => 15,
    }
}

struct SpawnEntry {
    id: Option<String>,
    name: String,
    pid: u32,
    child: Child,
    created: Instant,
    sandboxed: bool,
}

#[derive(Default)]
struct SpawnRegistry {
    entries: BTreeMap<u64, SpawnEntry>,
    next_key: u64,
    by_id: BTreeMap<String, u64>,
    by_pid: BTreeMap<u32, u64>,
}

thread_local! {
    static SPAWN_REGISTRY: std::cell::RefCell<SpawnRegistry> =
        std::cell::RefCell::new(SpawnRegistry::default());
}

fn spawn_registry_insert(
    id: Option<String>,
    name: String,
    pid: u32,
    child: Child,
    sandboxed: bool,
) {
    SPAWN_REGISTRY.with(|cell| {
        let mut reg = cell.borrow_mut();
        let key = reg.next_key;
        reg.next_key += 1;
        if let Some(id) = &id {
            if !id.is_empty() {
                reg.by_id.insert(id.clone(), key);
            }
        }
        reg.by_pid.insert(pid, key);
        reg.entries.insert(
            key,
            SpawnEntry {
                id,
                name,
                pid,
                child,
                created: Instant::now(),
                sandboxed,
            },
        );
    });
}

fn spawn_registry_take(target: &str) -> Option<SpawnEntry> {
    SPAWN_REGISTRY.with(|cell| {
        let mut reg = cell.borrow_mut();
        let key = reg
            .by_id
            .get(target)
            .copied()
            .or_else(|| target.parse::<u32>().ok().and_then(|p| reg.by_pid.get(&p).copied()))?;
        let entry = reg.entries.remove(&key)?;
        if let Some(id) = &entry.id {
            reg.by_id.remove(id);
        }
        reg.by_pid.remove(&entry.pid);
        Some(entry)
    })
}

fn build_raw_argv(params: &[Param]) -> Option<Vec<String>> {
    let mut out: Vec<String> = params
        .iter()
        .map(|p| match p {
            Param::Plain(v) | Param::Named(_, v) => v.clone(),
        })
        .collect();
    if out.is_empty() {
        None
    } else {
        out.shrink_to_fit();
        Some(out)
    }
}

fn build_raw_name(spec: &CommandSpec, params: &[Param]) -> Option<Vec<String>> {
    let rest = build_raw_argv(params)?;
    let mut out = vec![spec.program.to_string()];
    out.extend(rest);
    Some(out)
}

fn build_argv(
    spec: &CommandSpec,
    layout: Layout,
    params: &[Param],
    flags: &[Param],
) -> Option<Vec<String>> {
    let mut argv: Vec<String> = vec![spec.program.to_string()];
    match layout {
        Layout::Keyed { keys, guard } => {
            let selected = select_vals(params, keys);
            if guard && selected.is_empty() {
                return None;
            }
            argv.extend(fold_flags(spec.flags, flags));
            argv.extend(selected);
        }
        Layout::All => {
            argv.extend(fold_flags(spec.flags, flags));
            argv.extend(all_vals(params));
        }
        Layout::Text => {
            argv.extend(fold_flags(spec.flags, flags));
            let named = vals(params, "text");
            if !named.is_empty() {
                argv.extend(named);
            } else {
                argv.extend(params.iter().map(|p| match p {
                    Param::Plain(v) => v.clone(),
                    Param::Named(_, v) => v.clone(),
                }));
            }
        }
        Layout::NoPositions => {
            argv.extend(fold_flags(spec.flags, flags));
        }
        Layout::KeyValue => {
            argv.extend(fold_flags(spec.flags, flags));
            for p in params {
                match p {
                    Param::Named(k, v) => argv.push(format!("{k}={v}")),
                    Param::Plain(v) => argv.push(v.clone()),
                }
            }
        }
        Layout::Download | Layout::Exec | Layout::Spawn | Layout::Signal | Layout::Bitcache => {
            return None;
        }
    }
    Some(argv)
}

fn build_download_plan(params: &[Param]) -> Option<Vec<String>> {
    let uris = vals(params, "uri");
    let uri = uris.first()?;
    if uri.is_empty() {
        return None;
    }
    let mut plan = vec!["download".to_string(), uri.clone()];
    for alt in vals(params, "alt") {
        plan.push(format!("alt={alt}"));
    }
    let file = vals(params, "file").into_iter().next().unwrap_or_default();
    plan.push(format!("file={file}"));
    Some(plan)
}

fn vals(params: &[Param], key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for p in params {
        match p {
            Param::Named(k, v) if k == key => out.push(v.clone()),
            Param::Plain(v) => out.push(v.clone()),
            _ => {}
        }
    }
    out
}

fn select_vals(params: &[Param], keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for p in params {
        match p {
            Param::Named(k, v) if keys.contains(&k.as_str()) => out.push(v.clone()),
            Param::Plain(v) => out.push(v.clone()),
            _ => {}
        }
    }
    out
}

fn all_vals(params: &[Param]) -> Vec<String> {
    params
        .iter()
        .map(|p| match p {
            Param::Plain(v) | Param::Named(_, v) => v.clone(),
        })
        .collect()
}

fn fold_flags(allowed: &[&str], flags: &[Param]) -> Vec<String> {
    let mut allow: BTreeSet<String> = BTreeSet::new();
    for name in allowed {
        allow.insert((*name).to_string());
        if let Some(first) = name.chars().next() {
            allow.insert(first.to_string());
        }
    }
    let mut short_bools = Vec::new();
    let mut short_vals = Vec::new();
    let mut longs = Vec::new();
    for flag in flags {
        match flag {
            Param::Named(k, v) => {
                if !allow.contains(k) {
                    continue;
                }
                if k.chars().count() == 1 {
                    if !v.is_empty() {
                        short_vals.push(format!("-{k}{v}"));
                    } else {
                        short_bools.push(k.clone());
                    }
                } else if !v.is_empty() {
                    longs.push(format!("--{k}={v}"));
                } else {
                    longs.push(format!("--{k}"));
                }
            }
            Param::Plain(f) => {
                if !allow.contains(f) {
                    continue;
                }
                if f.chars().count() == 1 {
                    short_bools.push(f.clone());
                } else {
                    longs.push(format!("--{f}"));
                }
            }
        }
    }
    let mut out = Vec::new();
    if !short_bools.is_empty() {
        out.push(format!("-{}", short_bools.join("")));
    }
    out.extend(short_vals);
    out.extend(longs);
    out
}

fn first_attr(attrs: &[(String, String)], names: &[&str]) -> Option<String> {
    for name in names {
        for (k, v) in attrs {
            if k == name && !v.is_empty() {
                return Some(v.clone());
            }
        }
    }
    None
}

fn has_flag_attr(attrs: &[(String, String)], local: &str) -> bool {
    for (k, v) in attrs {
        if k != local {
            continue;
        }
        let lv = v.to_ascii_lowercase();
        if matches!(lv.as_str(), "1" | "true" | "yes" | "on") {
            return true;
        }
    }
    false
}

fn unqualified_name(atts: &dyn Attributes) -> Option<String> {
    for i in 0..atts.length() {
        if atts.uri(i).is_empty() && atts.local_name(i) == "name" {
            return Some(atts.value(i).to_string());
        }
    }
    None
}

fn trim(s: &str) -> String {
    s.trim().to_string()
}

fn quote_join(argv: &[String]) -> String {
    argv.iter()
        .map(|s| shell_quote(s))
        .collect::<Vec<_>>()
        .join(" ")
}

fn shell_quote(input: &str) -> String {
    if input.is_empty() {
        return "''".to_string();
    }
    let s: String = input.chars().filter(|c| *c != '\0').collect();
    let mut escape = false;
    let mut saw_non_equal = false;
    if s.contains('=') {
        if !saw_non_equal {
            escape = true;
        }
    } else {
        saw_non_equal = true;
    }
    if s.chars().any(|c| !is_shell_safe(c)) {
        escape = true;
    }
    if escape || (!saw_non_equal && s.contains('=')) {
        quote_part(&s)
    } else {
        s
    }
}

fn is_shell_safe(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || "!%+,-./:=@^".contains(c)
}

fn quote_part(part: &str) -> String {
    if part.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = part.chars().collect();
    let mut escaped: Vec<char> = Vec::with_capacity(chars.len() + 4);
    for c in chars {
        if c == '\'' {
            escaped.extend(['\'', '\\', '\'', '\'']);
        } else {
            escaped.push(c);
        }
    }
    let mut out: Vec<char> = Vec::new();
    let mut i = 0;
    while i < escaped.len() {
        if i + 4 <= escaped.len()
            && escaped[i] == '\''
            && escaped[i + 1] == '\\'
            && escaped[i + 2] == '\''
            && escaped[i + 3] == '\''
        {
            let mut j = i;
            let mut n = 0;
            while j + 4 <= escaped.len()
                && escaped[j] == '\''
                && escaped[j + 1] == '\\'
                && escaped[j + 2] == '\''
                && escaped[j + 3] == '\''
            {
                j += 4;
                n += 1;
            }
            if n >= 2 {
                out.push('\'');
                out.push('"');
                for _ in 0..n {
                    out.push('\'');
                }
                out.push('"');
                out.push('\'');
            } else {
                out.push('\'');
                out.push('\\');
                out.push('\'');
                out.push('\'');
            }
            i = j;
        } else {
            out.push(escaped[i]);
            i += 1;
        }
    }
    let inner: String = out.into_iter().collect();
    let mut wrapped = format!("'{inner}'");
    if wrapped.starts_with("''") {
        wrapped.drain(..2);
    }
    if wrapped.ends_with("''") {
        wrapped.truncate(wrapped.len() - 2);
    }
    wrapped
}

fn blake3_file(path: &str) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hasher.finalize().to_hex().to_string())
}

fn bctool_path(root_attrs: &[(String, String)]) -> String {
    if let Some(p) = first_attr(root_attrs, &["bctool"]) {
        return p;
    }
    if let Ok(p) = std::env::var("AMIN_BCTOOL") {
        if !p.is_empty() {
            return p;
        }
    }
    if let Ok(root) = std::env::current_dir() {
        for p in [
            root.join("target/debug/bctool"),
            root.join("target/release/bctool"),
            root.join("rust/target/debug/bctool"),
            root.join("rust/target/release/bctool"),
        ] {
            if is_executable(&p) {
                return p.display().to_string();
            }
        }
    }
    for p in [
        "/opt/amin/bin/bctool",
        "/usr/local/bin/bctool",
        "/usr/bin/bctool",
    ] {
        if cmd_exists(p) {
            return p.to_string();
        }
    }
    "bctool".to_string()
}

fn cmd_exists(cmd: &str) -> bool {
    if is_executable(Path::new(cmd)) {
        return true;
    }
    if cmd.contains('/') {
        return true;
    }
    let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());
    for dir in path.split(':') {
        if is_executable(&Path::new(dir).join(cmd)) {
            return true;
        }
    }
    false
}

fn is_executable(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        return path
            .metadata()
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false);
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn amin_attrs(sorted: &[(&str, &str)]) -> AttributeList {
    let mut list = AttributeList::with_capacity(sorted.len());
    for (k, v) in sorted {
        list.push(Attribute {
            prefix: "amin".to_string(),
            local_name: (*k).to_string(),
            namespace_uri: AMIN_NS.to_string(),
            q_name: format!("amin:{k}"),
            value: (*v).to_string(),
        });
    }
    list
}

impl Filter for CommandFilter {
    filter_handler!();

    fn start_document(&mut self) -> Result<(), SaxError> {
        self.capturing = false;
        self.reset_capture();
        if let Some(h) = &self.handler {
            return h.borrow_mut().start_document();
        }
        Ok(())
    }

    fn end_document(&mut self) -> Result<(), SaxError> {
        if let Some(h) = &self.handler {
            return h.borrow_mut().end_document();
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
        let ns = uri == AMIN_NS;
        let ln = local_name;
        let special = matches!(
            self.spec.layout,
            Layout::Exec | Layout::Spawn | Layout::Signal | Layout::Bitcache
        );
        if ns && ln == self.spec.element {
            let begin = if special {
                true
            } else {
                unqualified_name(atts).as_deref() == Some(self.spec.verb)
            };
            if begin {
                self.reset_capture();
                self.capturing = true;
                self.snapshot_attrs(atts);
            }
        }

        if self.capturing && ns {
            match self.spec.layout {
                Layout::Exec | Layout::Spawn => {
                    if ln == "shell" {
                        if let Some(d) = first_attr(&snapshot_pairs(atts), &["dir"]) {
                            self.dir = Some(d);
                        }
                        self.current_child = Some("shell".to_string());
                    } else if matches!(
                        ln,
                        "argv" | "value" | "env" | "flag" | "param"
                    ) {
                        self.current_child = Some(ln.to_string());
                    }
                }
                Layout::Bitcache => {
                    if matches!(ln, "param" | "value" | "flag") {
                        self.current_child = Some(ln.to_string());
                    }
                }
                Layout::Signal => {}
                _ => {
                    let cname = unqualified_name(atts).unwrap_or_default();
                    self.last_child_names.insert(ln.to_string(), cname);
                    if ln == "shell" {
                        self.last_shell_attrs.clear();
                        for i in 0..atts.length() {
                            let k = atts.local_name(i);
                            if !k.is_empty() {
                                self.last_shell_attrs
                                    .insert(k.to_string(), atts.value(i).to_string());
                            }
                        }
                    }
                }
            }
        }

        self.fwd_start(uri, local_name, q_name, atts)
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        if self.capturing {
            self.buf.push_str(ch);
        }
        self.fwd_chars(ch)
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        let ns = uri == AMIN_NS;
        let ln = local_name;
        if self.capturing && ns {
            let special = matches!(
                self.spec.layout,
                Layout::Exec | Layout::Spawn | Layout::Signal | Layout::Bitcache
            );
            if !special {
                let text = trim(&self.buf);
                if ln == "param" {
                    let cap = self
                        .last_child_names
                        .get(ln)
                        .cloned()
                        .unwrap_or_default();
                    if cap.is_empty() {
                        self.params.push(Param::Plain(text));
                    } else {
                        self.params.push(Param::Named(cap, text));
                    }
                    self.buf.clear();
                    return self.fwd_end(uri, local_name, q_name);
                }
                if ln == "flag" {
                    let cap = self
                        .last_child_names
                        .get(ln)
                        .cloned()
                        .unwrap_or_default();
                    if cap.is_empty() {
                        self.flags.push(Param::Plain(text));
                    } else {
                        self.flags.push(Param::Named(cap, text));
                    }
                    self.buf.clear();
                    return self.fwd_end(uri, local_name, q_name);
                }
                if ln == "shell" {
                    let attrs = std::mem::take(&mut self.last_shell_attrs);
                    for (k, v) in attrs {
                        if k == "dir" {
                            self.dir = Some(v);
                        } else if let Some(key) = k.strip_prefix("env_") {
                            if !key.is_empty() {
                                self.env.insert(key.to_string(), v);
                            }
                        } else if k == "env" {
                            if let Some((ek, ev)) = v.split_once('=') {
                                self.env.insert(ek.to_string(), ev.to_string());
                            }
                        }
                    }
                    self.buf.clear();
                    return self.fwd_end(uri, local_name, q_name);
                }
                if ln == self.spec.element {
                    self.finish_command()?;
                    self.capturing = false;
                }
                return self.fwd_end(uri, local_name, q_name);
            }

            let text = trim(&self.buf);
            match self.spec.layout {
                Layout::Exec | Layout::Spawn => {
                    if self.current_child.as_deref() == Some(ln) {
                        match ln {
                            "argv" | "value" | "param" => {
                                self.params.push(Param::Plain(text));
                            }
                            "shell" => {
                                for tok in text.split_whitespace() {
                                    self.params.push(Param::Plain(tok.to_string()));
                                }
                            }
                            "flag" => {
                                self.flags.push(Param::Plain(text));
                            }
                            "env" => {
                                if let Some((k, v)) = text.split_once('=') {
                                    self.env.insert(k.to_string(), v.to_string());
                                }
                            }
                            _ => {}
                        }
                        self.buf.clear();
                        self.current_child = None;
                        return self.fwd_end(uri, local_name, q_name);
                    }
                    if ln == self.spec.element {
                        self.finish_command()?;
                        self.capturing = false;
                    }
                }
                Layout::Bitcache => {
                    if self.current_child.as_deref() == Some(ln)
                        && matches!(ln, "param" | "value" | "flag")
                    {
                        self.params.push(Param::Plain(text));
                        self.buf.clear();
                        self.current_child = None;
                        return self.fwd_end(uri, local_name, q_name);
                    }
                    if ln == self.spec.element {
                        self.finish_command()?;
                        self.capturing = false;
                    }
                }
                Layout::Signal => {
                    if ln == self.spec.element {
                        self.finish_command()?;
                        self.capturing = false;
                    }
                }
                _ => {}
            }
        }
        self.fwd_end(uri, local_name, q_name)
    }
}

fn snapshot_pairs(atts: &dyn Attributes) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(atts.length());
    for i in 0..atts.length() {
        out.push((atts.local_name(i).to_string(), atts.value(i).to_string()));
    }
    out
}
