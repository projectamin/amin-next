use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use amin_machine::{
    node, ChainContext, CommandSpec, Filter, FilterArgs, Log, Machine, MachineSpec, Node,
    Registry, Spec, SpecFilter, COMMANDS, AMIN_NS,
};
use amin_sax::{Attributes, ContentHandler, SaxError};

const RAW_SPEC: &str =
    include_str!("../../../../perl-lib/Amin/Machine/machine_spec.xml");

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ev {
    Start {
        uri: String,
        ln: String,
        attrs: Vec<(String, String)>,
    },
    End {
        uri: String,
        ln: String,
    },
    Text(String),
}

struct Rec {
    events: Rc<RefCell<Vec<Ev>>>,
}

impl Filter for Rec {
    fn handler(&self) -> Option<Node> {
        None
    }

    fn start_document(&mut self) -> Result<(), SaxError> {
        self.events.borrow_mut().clear();
        Ok(())
    }

    fn start_element(
        &mut self,
        uri: &str,
        local_name: &str,
        _q: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        let mut attrs = Vec::new();
        for i in 0..atts.length() {
            attrs.push((atts.local_name(i).to_string(), atts.value(i).to_string()));
        }
        attrs.sort();
        self.events.borrow_mut().push(Ev::Start {
            uri: uri.to_string(),
            ln: local_name.to_string(),
            attrs,
        });
        Ok(())
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        self.events.borrow_mut().push(Ev::Text(ch.to_string()));
        Ok(())
    }

    fn end_element(&mut self, uri: &str, local: &str, _q: &str) -> Result<(), SaxError> {
        self.events.borrow_mut().push(Ev::End {
            uri: uri.to_string(),
            ln: local.to_string(),
        });
        Ok(())
    }
}

#[derive(Default)]
struct RecLog {
    infos: RefCell<Vec<String>>,
    successes: RefCell<Vec<String>>,
    warnings: RefCell<Vec<String>>,
    errors: RefCell<Vec<String>>,
    halted: Cell<bool>,
}

impl Log for RecLog {
    fn info(&self, msg: &str) {
        self.infos.borrow_mut().push(msg.to_string());
    }
    fn success(&self, msg: &str) {
        self.successes.borrow_mut().push(msg.to_string());
    }
    fn warn(&self, msg: &str) {
        self.warnings.borrow_mut().push(msg.to_string());
    }
    fn error(&self, msg: &str) {
        self.errors.borrow_mut().push(msg.to_string());
    }
    fn halt(&self, _msg: &str) {
        self.halted.set(true);
    }
    fn halted(&self) -> bool {
        self.halted.get()
    }
}

impl RecLog {
    fn joined(list: &RefCell<Vec<String>>) -> String {
        list.borrow().join("\n")
    }
}

struct RawFilter {
    class: String,
    attrs: BTreeMap<String, String>,
}

#[derive(Default)]
struct FilterCollector {
    current: Option<RawFilter>,
    filters: Vec<RawFilter>,
}

impl ContentHandler for FilterCollector {
    fn start_element(
        &mut self,
        _uri: &str,
        local: &str,
        _q: &str,
        atts: &dyn Attributes,
    ) -> Result<(), SaxError> {
        if local == "filter" {
            let class = atts.value_of_local("class").unwrap_or("").to_string();
            let mut attrs = BTreeMap::new();
            for i in 0..atts.length() {
                let k = atts.local_name(i);
                if k != "class" {
                    attrs.insert(k.to_string(), atts.value(i).to_string());
                }
            }
            self.current = Some(RawFilter { class, attrs });
        }
        Ok(())
    }

    fn end_element(&mut self, _uri: &str, local: &str, _q: &str) -> Result<(), SaxError> {
        if local == "filter" {
            if let Some(cur) = self.current.take() {
                self.filters.push(cur);
            }
        }
        Ok(())
    }
}

fn raw_filters() -> Vec<RawFilter> {
    let mut c = FilterCollector::default();
    amin_sax::parse(RAW_SPEC, &mut c).unwrap();
    c.filters
}

fn command_spec() -> Spec {
    let filters: Vec<SpecFilter> = raw_filters()
        .into_iter()
        .filter(|r| r.class.starts_with("Amin::Command::"))
        .map(|r| {
            let mut meta = r.attrs;
            meta.remove("name");
            SpecFilter {
                class: r.class,
                meta,
            }
        })
        .collect();
    Spec {
        filters,
        ..Default::default()
    }
}

fn run_commands(inner: &str, mode: &str) -> (Vec<Ev>, Rc<RecLog>) {
    let xml = format!(
        r#"<doc xmlns="{AMIN_NS}" xmlns:amin="{AMIN_NS}">{inner}</doc>"#
    );
    let reg = Rc::new(Registry::with_commands());
    let log = Rc::new(RecLog::default());
    let mut ctx = ChainContext::new(reg, mode, "tty");
    ctx.log = Some(log.clone());
    let machine = Machine::new(command_spec());
    let events = Rc::new(RefCell::new(Vec::new()));
    let base = node(Rec {
        events: events.clone(),
    });
    machine.run(base, &xml, &ctx).unwrap();
    let out = events.borrow().clone();
    (out, log)
}

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> &'a str {
    attrs
        .iter()
        .find(|(k, _)| k == name)
        .map_or("", |(_, v)| v.as_str())
}

fn streams(ev: &[Ev]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut cur: Option<(String, String)> = None;
    for e in ev {
        match e {
            Ev::Start { ln, attrs, .. } if ln == "stream" => {
                cur = Some((attr(attrs, "channel").to_string(), String::new()));
            }
            Ev::Text(t) => {
                if let Some((_, s)) = &mut cur {
                    s.push_str(t);
                }
            }
            Ev::End { ln, .. } if ln == "stream" => {
                if let Some(pair) = cur.take() {
                    out.push(pair);
                }
            }
            _ => {}
        }
    }
    out
}

fn argv_streams(ev: &[Ev]) -> Vec<String> {
    streams(ev)
        .into_iter()
        .filter(|(c, _)| c == "argv")
        .map(|(_, s)| s)
        .collect()
}

fn channel_streams(ev: &[Ev], chan: &str) -> Vec<String> {
    streams(ev)
        .into_iter()
        .filter(|(c, _)| c == chan)
        .map(|(_, s)| s)
        .collect()
}

fn statuses(ev: &[Ev]) -> Vec<Vec<(String, String)>> {
    ev.iter()
        .filter_map(|e| match e {
            Ev::Start { uri, ln, attrs } if uri == AMIN_NS && ln == "status" => {
                Some(attrs.clone())
            }
            _ => None,
        })
        .collect()
}

fn result_kinds(ev: &[Ev]) -> Vec<String> {
    ev.iter()
        .filter_map(|e| match e {
            Ev::Start { uri, ln, attrs } if uri == AMIN_NS && ln == "result" => {
                Some(attr(attrs, "kind").to_string())
            }
            _ => None,
        })
        .collect()
}

#[test]
fn fleet_matches_shared_spec_declarations() {
    let rows: BTreeMap<String, RawFilter> = raw_filters()
        .into_iter()
        .filter(|r| r.class.starts_with("Amin::Command::"))
        .map(|r| (r.class.clone(), r))
        .collect();
    let table: BTreeMap<&str, &CommandSpec> =
        COMMANDS.iter().map(|s| (s.class, s)).collect();
    assert_eq!(rows.len(), 271);
    assert_eq!(COMMANDS.len(), rows.len() + 1, "only Bitcache is outside the spec");
    assert!(!rows.contains_key("Amin::Command::Bitcache"));
    assert!(table.contains_key("Amin::Command::Bitcache"));

    let reg = Registry::with_commands();
    for (class, row) in &rows {
        assert!(reg.has(class), "{class} is not registered");
        let expected_verb = row.attrs.get("name").map_or("", String::as_str);
        assert_eq!(
            reg.verb(class).as_deref(),
            Some(expected_verb),
            "registry verb disagrees with spec for {class}"
        );
        let spec = table.get(class.as_str()).expect("fleet row missing");
        assert_eq!(spec.verb, expected_verb, "verb mismatch for {class}");
        let expected_element = row
            .attrs
            .get("element")
            .map_or("command", String::as_str);
        assert_eq!(spec.element, expected_element, "element mismatch for {class}");
        assert_eq!(
            row.attrs.get("namespace").map(String::as_str),
            Some(AMIN_NS),
            "namespace mismatch for {class}"
        );
        assert_eq!(
            row.attrs.get("position").map_or("middle", String::as_str),
            "middle",
            "command {class} is not in the middle position"
        );
    }
    for spec in COMMANDS {
        if spec.class == "Amin::Command::Bitcache" {
            continue;
        }
        assert!(rows.contains_key(spec.class), "{} is not in the spec", spec.class);
    }
    // The shared spec's own parser and strict registry validation agree.
    let machine_spec = MachineSpec::new().spec();
    assert!(machine_spec.filters.iter().any(|f| f.class == "Amin::Command::Mkdir"));
    assert!(reg.validate(&command_spec()).is_ok());
}

#[test]
fn mkdir_dry_run_folds_flags_closed_world_and_result_order() {
    let xml = r#"
        <amin:command name="mkdir">
            <param name="target">  /tmp/build  </param>
            <flag name="p"/>
            <flag name="mode">0755</flag>
            <flag name="evil"/>
        </amin:command>
    "#;
    let (ev, log) = run_commands(xml, "render");
    assert_eq!(argv_streams(&ev), vec!["mkdir -p '--mode=0755' /tmp/build"]);
    let st = statuses(&ev);
    assert_eq!(st.len(), 1);
    assert_eq!(attr(&st[0], "kind"), "dryrun");
    assert_eq!(attr(&st[0], "rc"), "0");
    assert_eq!(attr(&st[0], "exit_kind"), "ok");
    assert_eq!(result_kinds(&ev), vec!["dryrun"]);
    assert!(ev.iter().any(|e| matches!(e, Ev::Text(t) if t.contains("/tmp/build"))));
    let result_end = ev
        .iter()
        .position(|e| matches!(e, Ev::End { ln, .. } if ln == "result"))
        .unwrap();
    let command_end = ev
        .iter()
        .rposition(|e| matches!(e, Ev::End { ln, .. } if ln == "command"))
        .unwrap();
    assert!(result_end < command_end, "result must close before the command");
    assert!(
        RecLog::joined(&log.infos).contains("[dry-run] mkdir -p '--mode=0755' /tmp/build")
    );
}

#[test]
fn echo_text_and_flag_folding() {
    let xml = r#"
        <amin:command name="echo">
            <param name="text">hi there</param>
            <flag name="n"/>
            <flag name="e"/>
            <flag name="evil"/>
        </amin:command>
    "#;
    let (ev, _) = run_commands(xml, "render");
    assert_eq!(argv_streams(&ev), vec!["echo -ne 'hi there'"]);
}

#[test]
fn shell_quote_matches_perl_edge_cases() {
    let cases = [
        ("it's", "echo 'it'\\''s'"),
        ("''", "echo \"''\""),
        ("a''b", "echo 'a'\"''\"'b'"),
        ("a=b", "echo 'a=b'"),
        ("a/b@c+d:e,f%g_h-i.j!k^m", "echo a/b@c+d:e,f%g_h-i.j!k^m"),
        ("a&b", "echo 'a&b'"),
        ("x$y", "echo 'x$y'"),
    ];
    for (text, expected) in cases {
        let xml = format!(
            r#"<amin:command name="echo"><param name="text">{}</param></amin:command>"#,
            xml_escape(text)
        );
        let (ev, _) = run_commands(&xml, "render");
        assert_eq!(argv_streams(&ev), vec![expected], "text={text}");
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

#[test]
fn keyed_guard_suppresses_empty_commands() {
    let (ev, _) = run_commands(r#"<amin:command name="cp"/>"#, "render");
    assert!(result_kinds(&ev).is_empty());
    assert!(argv_streams(&ev).is_empty());

    let (ev, _) = run_commands(
        r#"<amin:command name="cp"><flag name="r"/></amin:command>"#,
        "render",
    );
    assert!(result_kinds(&ev).is_empty(), "flags do not satisfy the guard");

    let (ev, _) = run_commands(
        r#"<amin:command name="cp"><flag name="r"/><param name="src">a</param><param name="dst">b</param></amin:command>"#,
        "render",
    );
    assert_eq!(argv_streams(&ev), vec!["cp -r a b"]);

    // Guard is a presence check on the selected values, not a non-emptiness
    // check: an explicit empty param still produces the command.
    let (ev, _) = run_commands(
        r#"<amin:command name="cp"><param name="src"></param></amin:command>"#,
        "render",
    );
    assert_eq!(argv_streams(&ev), vec!["cp ''"]);
}

#[test]
fn keyed_all_key_value_and_all_layouts() {
    let (ev, _) = run_commands(
        r#"<amin:command name="dd"><param name="if">/dev/zero</param><param name="of">/tmp/x</param><param name="bs">512</param></amin:command>"#,
        "render",
    );
    assert_eq!(
        argv_streams(&ev),
        vec!["dd 'if=/dev/zero' 'of=/tmp/x' 'bs=512'"]
    );

    let (ev, _) = run_commands(
        r#"<amin:command name="as"><flag name="o">out.o</flag><param name="in">a.s</param><param name="in">b.s</param></amin:command>"#,
        "render",
    );
    assert_eq!(argv_streams(&ev), vec!["as -oout.o a.s b.s"]);

    let (ev, _) = run_commands(
        r#"<amin:command name="autoconf"><param>foo</param><param name="x">bar</param></amin:command>"#,
        "render",
    );
    assert_eq!(argv_streams(&ev), vec!["autoconf foo bar"]);

    let (ev, _) = run_commands(
        r#"<amin:command name="pwd"><flag name="x"/><param>ignored</param></amin:command>"#,
        "render",
    );
    assert_eq!(argv_streams(&ev), vec!["pwd"]);

    let (ev, _) = run_commands(
        r#"<amin:command name="dd"><param>raw</param><param name="bs">512</param></amin:command>"#,
        "render",
    );
    assert_eq!(argv_streams(&ev), vec!["dd raw 'bs=512'"]);
}

#[test]
fn exec_special_capture_and_shell_argv() {
    let (ev, _) = run_commands(
        r#"<amin:exec><amin:argv>echo</amin:argv><amin:argv>hi there</amin:argv><amin:env>FOO=bar</amin:env></amin:exec>"#,
        "render",
    );
    assert_eq!(argv_streams(&ev), vec!["echo 'hi there'"]);
    assert_eq!(result_kinds(&ev), vec!["dryrun"]);

    let (ev, _) = run_commands(
        r#"<amin:exec><amin:shell dir="/tmp">echo a   b</amin:shell></amin:exec>"#,
        "render",
    );
    assert_eq!(argv_streams(&ev), vec!["echo a b"]);

    let (ev, _) = run_commands("<amin:exec/>", "render");
    assert!(result_kinds(&ev).is_empty());
}

#[test]
fn spawn_signal_dry_run() {
    let xml = r#"
        <amin:spawn id="s1">
            <amin:argv>sleep</amin:argv>
            <amin:argv>5</amin:argv>
        </amin:spawn>
        <amin:signal target="s1"/>
    "#;
    let (ev, log) = run_commands(xml, "render");
    assert_eq!(argv_streams(&ev), vec!["sleep 5"]);
    assert_eq!(result_kinds(&ev), vec!["dryrun", "dryrun"]);
    let st = statuses(&ev);
    assert_eq!(st.len(), 2);
    assert_eq!(attr(&st[0], "kind"), "dryrun");
    assert_eq!(attr(&st[1], "kind"), "dryrun");
    assert!(RecLog::joined(&log.infos).contains("[dry-spawn] sleep 5 id=s1"));
    assert!(RecLog::joined(&log.infos).contains("[dry-signal] s1 SIGTERM"));
}

#[test]
fn spawn_signal_run_lifecycle_and_missing_target() {
    let xml = r#"
        <amin:spawn id="s1">
            <amin:argv>sleep</amin:argv>
            <amin:argv>10</amin:argv>
        </amin:spawn>
        <amin:signal target="s1" signal="TERM"/>
        <amin:signal target="missing"/>
    "#;
    let (ev, log) = run_commands(xml, "run");
    assert_eq!(result_kinds(&ev), vec!["running", "error", "error"]);
    let st = statuses(&ev);
    assert_eq!(st.len(), 2, "spawn has no status; signal emits both");
    assert_eq!(attr(&st[0], "kind"), "error");
    assert_eq!(attr(&st[0], "exit_kind"), "signal");
    assert_eq!(attr(&st[0], "rc"), "-15");
    assert_eq!(attr(&st[0], "signal"), "15");
    assert_eq!(attr(&st[0], "delivered"), "1");
    assert!(!attr(&st[0], "pid").is_empty());
    assert!(!attr(&st[0], "duration").is_empty());
    assert_eq!(attr(&st[1], "kind"), "error");
    assert_eq!(attr(&st[1], "exit_kind"), "no_such_process");
    assert_eq!(attr(&st[1], "rc"), "-1");
    assert_eq!(attr(&st[1], "detail"), "target=missing");
    assert_eq!(channel_streams(&ev, "pid").len(), 1);
    assert!(RecLog::joined(&log.errors).contains("[signal] no such spawn: missing"));
    assert!(!log.halted(), "signal failure does not halt the run");
}

#[test]
fn run_mode_streams_output_and_logs_success() {
    let xml = r#"<amin:command name="echo"><param name="text">hello</param></amin:command>"#;
    let (ev, log) = run_commands(xml, "run");
    assert_eq!(result_kinds(&ev), vec!["running"]);
    assert_eq!(argv_streams(&ev), vec!["echo hello"]);
    assert_eq!(channel_streams(&ev, "out"), vec!["hello\n"]);
    let st = statuses(&ev);
    assert_eq!(attr(&st[0], "kind"), "success");
    assert_eq!(attr(&st[0], "rc"), "0");
    assert_eq!(attr(&st[0], "exit_kind"), "ok");
    assert!(!attr(&st[0], "pid").is_empty());
    assert!(!attr(&st[0], "duration").is_empty());
    assert!(RecLog::joined(&log.infos).contains("[out] hello"));
    assert!(RecLog::joined(&log.successes).contains("[ok rc=0] echo hello"));
    assert!(!log.halted());
}

#[test]
fn failed_command_halts_and_allow_failure_only_warns() {
    let xml = r#"
        <amin:command name="false"/>
        <amin:command name="echo"><param name="text">after</param></amin:command>
    "#;
    let (ev, log) = run_commands(xml, "run");
    assert_eq!(result_kinds(&ev), vec!["running"]);
    let st = statuses(&ev);
    assert_eq!(st.len(), 1);
    assert_eq!(attr(&st[0], "kind"), "error");
    assert_eq!(attr(&st[0], "exit_kind"), "nonzero");
    assert_eq!(attr(&st[0], "rc"), "1");
    assert!(RecLog::joined(&log.errors).contains("[fail rc=1] false"));
    assert!(RecLog::joined(&log.errors).contains("[halt]"));
    assert!(log.halted());
    assert_eq!(argv_streams(&ev), vec!["false"]);
    assert!(channel_streams(&ev, "out").is_empty());

    let xml = r#"
        <amin:command name="false" amin:allow-failure="true"/>
        <amin:command name="echo"><param name="text">ok</param></amin:command>
    "#;
    let (ev, log) = run_commands(xml, "run");
    assert_eq!(result_kinds(&ev), vec!["running", "running"]);
    let st = statuses(&ev);
    assert_eq!(st.len(), 2);
    assert_eq!(attr(&st[0], "kind"), "error");
    assert_eq!(attr(&st[1], "kind"), "success");
    assert!(RecLog::joined(&log.warnings).contains("[fail rc=1] false"));
    assert!(!log.halted());
    assert_eq!(channel_streams(&ev, "out"), vec!["ok\n"]);
}

#[test]
fn spawn_output_streams_when_signal_closes_it() {
    let spawn_xml = r#"
        <amin:spawn id="out1" name="probe">
            <amin:argv>sh</amin:argv>
            <amin:argv>-c</amin:argv>
            <amin:argv>echo spawned-out; echo spawned-err &gt;&amp;2; exec sleep 5</amin:argv>
        </amin:spawn>
    "#;
    let (spawned, _) = run_commands(spawn_xml, "run");
    assert_eq!(result_kinds(&spawned), vec!["running"]);

    std::thread::sleep(std::time::Duration::from_millis(150));

    let (ev, log) = run_commands(r#"<amin:signal target="out1" signal="TERM"/>"#, "run");
    assert!(
        channel_streams(&ev, "out")
            .iter()
            .any(|s| s.contains("spawned-out\n")),
        "spawned stdout should stream through the signal close"
    );
    assert!(
        channel_streams(&ev, "err")
            .iter()
            .any(|s| s.contains("spawned-err\n")),
        "spawned stderr should stream through the signal close"
    );
    assert!(RecLog::joined(&log.infos).contains("[out:probe] spawned-out"));
    assert!(RecLog::joined(&log.errors).contains("[err:probe] spawned-err"));
    let st = statuses(&ev);
    assert_eq!(st.len(), 1);
    assert_eq!(attr(&st[0], "exit_kind"), "signal");
    assert_eq!(attr(&st[0], "rc"), "-15");
}

#[test]
fn exec_failure_logs_error_without_halting() {
    let xml = r#"
        <amin:exec><amin:argv>false</amin:argv></amin:exec>
        <amin:command name="echo"><param name="text">after</param></amin:command>
    "#;
    let (ev, log) = run_commands(xml, "run");
    assert_eq!(result_kinds(&ev), vec!["running", "running"]);
    let st = statuses(&ev);
    assert_eq!(st.len(), 2);
    assert_eq!(attr(&st[0], "kind"), "error");
    assert_eq!(attr(&st[0], "rc"), "1");
    assert_eq!(attr(&st[1], "kind"), "success");
    assert!(RecLog::joined(&log.errors).contains("[fail rc=1] false"));
    assert!(RecLog::joined(&log.successes).contains("[ok rc=0] echo after"));
    assert!(!log.halted());
}

#[test]
fn exec_run_honors_env_and_dir() {
    let xml = r#"
        <amin:exec>
            <amin:argv>sh</amin:argv>
            <amin:argv>-c</amin:argv>
            <amin:argv>printf %s "$FOO"</amin:argv>
            <amin:env>FOO=bar</amin:env>
        </amin:exec>
    "#;
    let (ev, _) = run_commands(xml, "run");
    assert_eq!(channel_streams(&ev, "out"), vec!["bar"]);
    let st = statuses(&ev);
    assert_eq!(attr(&st[0], "kind"), "success");

    let dir = std::env::temp_dir().join(format!("amin-cmd-dir-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let dir_str = dir.display().to_string();
    let xml = format!(
        r#"<amin:exec><amin:shell dir="{}">pwd</amin:shell></amin:exec>"#,
        xml_escape(&dir_str)
    );
    let (ev, _) = run_commands(&xml, "run");
    let out = channel_streams(&ev, "out").join("");
    let got = std::fs::canonicalize(out.trim()).unwrap();
    let want = std::fs::canonicalize(&dir).unwrap();
    assert_eq!(got, want);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn download_dry_run_plan_and_missing_uri() {
    let xml = r#"
        <amin:command name="download">
            <param name="uri">https://example.test/a</param>
            <param name="alt">https://b.test/a</param>
            <param name="alt">https://c.test/a</param>
            <param name="file">out.bin</param>
        </amin:command>
    "#;
    let (ev, log) = run_commands(xml, "render");
    assert_eq!(
        argv_streams(&ev),
        vec!["download https://example.test/a 'alt=https://b.test/a' 'alt=https://c.test/a' 'file=out.bin'"]
    );
    assert!(RecLog::joined(&log.infos).contains(
        "[dry-run] download https://example.test/a alt=https://b.test/a alt=https://c.test/a file=out.bin"
    ));
    assert_eq!(result_kinds(&ev), vec!["dryrun"]);

    let (ev, _) = run_commands(
        r#"<amin:command name="download"><param name="file">x</param></amin:command>"#,
        "render",
    );
    assert!(result_kinds(&ev).is_empty());
}

#[test]
fn bitcache_dry_run_push_value_stream() {
    let spec = COMMANDS
        .iter()
        .find(|s| s.class == "Amin::Command::Bitcache")
        .unwrap();
    let xml = format!(
        r#"<amin:bitcache xmlns:amin="{AMIN_NS}">
            <amin:param>push</amin:param>
            <amin:param>file.bin</amin:param>
        </amin:bitcache>"#
    );
    let (ev, log) = run_direct(spec, &xml, "render");
    assert_eq!(argv_streams(&ev), vec!["bitcache push file.bin"]);
    assert_eq!(
        channel_streams(&ev, "value"),
        vec!["deadbeefdeadbeefdeadbeefdeadbeef"]
    );
    let st = statuses(&ev);
    assert_eq!(attr(&st[0], "kind"), "dryrun");
    assert_eq!(attr(&st[0], "rc"), "0");
    assert!(RecLog::joined(&log.infos).contains("[dry-bitcache] push file.bin"));
}

fn run_direct(
    spec: &'static CommandSpec,
    xml: &str,
    mode: &str,
) -> (Vec<Ev>, Rc<RecLog>) {
    let log = Rc::new(RecLog::default());
    let events = Rc::new(RefCell::new(Vec::new()));
    let rec = node(Rec {
        events: events.clone(),
    });
    let args = FilterArgs {
        handler: Some(rec),
        log: Some(log.clone()),
        mode: mode.to_string(),
        name: None,
        element: None,
        render: None,
        proxy: None,
        grant: None,
        zcap_token: None,
        scope: Rc::new(RefCell::new(Default::default())),
        trust_anchors: Vec::new(),
        cfg: BTreeMap::new(),
    };
    let head = node(amin_machine::CommandFilter::new(spec, &args));
    head.borrow_mut().start_document().unwrap();
    struct Driver {
        head: Node,
    }
    impl ContentHandler for Driver {
        fn start_element(
            &mut self,
            uri: &str,
            local: &str,
            q: &str,
            atts: &dyn Attributes,
        ) -> Result<(), SaxError> {
            self.head.borrow_mut().start_element(uri, local, q, atts)
        }
        fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
            self.head.borrow_mut().characters(ch)
        }
        fn end_element(&mut self, uri: &str, local: &str, q: &str) -> Result<(), SaxError> {
            self.head.borrow_mut().end_element(uri, local, q)
        }
    }
    let mut driver = Driver { head: head.clone() };
    amin_sax::parse(xml, &mut driver).unwrap();
    head.borrow_mut().end_document().unwrap();
    let out = events.borrow().clone();
    (out, log)
}

#[test]
fn command_filter_args_can_be_constructed_directly() {
    let spec = COMMANDS
        .iter()
        .find(|s| s.class == "Amin::Command::Echo")
        .unwrap();
    let args = FilterArgs {
        handler: None,
        log: None,
        mode: "render".to_string(),
        name: Some("echo".to_string()),
        element: Some("command".to_string()),
        render: None,
        proxy: None,
        grant: None,
        zcap_token: None,
        scope: Rc::new(RefCell::new(Default::default())),
        trust_anchors: Vec::new(),
        cfg: BTreeMap::new(),
    };
    let _ = amin_machine::CommandFilter::new(spec, &args);
}
