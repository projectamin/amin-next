//! `Amin::Cond::OS` — conditional pass-through of `<amin:linux>` /
//! `<amin:darwin>` / ... branches by host OS.

use std::rc::Rc;

use amin_sax::{Attributes, SaxError};

use crate::{filter_handler, Filter, FilterArgs, Log, Node, AMIN_NS};

const OS_TAGS: [&str; 9] = [
    "linux", "freebsd", "openbsd", "darwin", "ios", "illumos", "netbsd", "android", "posix",
];

fn canonical(tag: &str) -> Option<&'static str> {
    match tag {
        "linux" => Some("linux"),
        "freebsd" => Some("freebsd"),
        "openbsd" => Some("openbsd"),
        "darwin" => Some("darwin"),
        "ios" => Some("ios"),
        "illumos" => Some("solaris"),
        "netbsd" => Some("netbsd"),
        "android" => Some("android"),
        _ => None,
    }
}

fn resolve_os() -> String {
    if let Ok(env) = std::env::var("AMIN_OSTYPE") {
        if canonical(&env).is_some() {
            return env;
        }
    }
    let raw = match std::env::consts::OS {
        "macos" => "darwin",
        "ios" => "ios",
        "android" => "android",
        "linux" => "linux",
        "freebsd" => "freebsd",
        "openbsd" => "openbsd",
        "netbsd" => "netbsd",
        "solaris" | "illumos" => "solaris",
        other => other,
    };
    canonical(raw).unwrap_or("posix").to_string()
}

fn is_os_tag(uri: &str, local: &str) -> bool {
    uri == AMIN_NS && OS_TAGS.contains(&local)
}

/// The Cond::OS filter.
pub struct CondOsFilter {
    handler: Option<Node>,
    log: Option<Rc<dyn Log>>,
    this_os: Option<String>,
    bypass_lvl: usize,
    name: Option<String>,
}

impl CondOsFilter {
    /// Construct from chain args.
    #[must_use]
    pub fn new(args: &FilterArgs) -> Self {
        Self {
            handler: args.handler.clone(),
            log: args.log.clone(),
            this_os: None,
            bypass_lvl: 0,
            name: None,
        }
    }

    fn host_os(&mut self) -> String {
        self.this_os
            .get_or_insert_with(resolve_os)
            .clone()
    }
}

impl Filter for CondOsFilter {
    filter_handler!();

    fn start_document(&mut self) -> Result<(), SaxError> {
        self.bypass_lvl = 0;
        self.name = None;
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
        if self.bypass_lvl == 0 && is_os_tag(uri, local_name) {
            let branch = local_name;
            let this_os = self.host_os();
            let ok = branch == "posix" || canonical(branch) == Some(this_os.as_str());
            if !ok {
                self.bypass_lvl = 1;
                self.name = Some(branch.to_string());
                if let Some(log) = &self.log {
                    log.info(&format!("[cond os] {branch}: BYPASS"));
                }
                return Ok(());
            }
            if let Some(log) = &self.log {
                log.info(&format!("[cond os] {branch}: ENTER (os={this_os})"));
            }
            if let Some(h) = &self.handler {
                return h.borrow_mut().start_element(uri, local_name, q_name, atts);
            }
            return Ok(());
        }
        if self.bypass_lvl > 0 && is_os_tag(uri, local_name) {
            self.bypass_lvl += 1;
            return Ok(());
        }
        if self.bypass_lvl > 0 {
            return Ok(());
        }
        if let Some(h) = &self.handler {
            return h.borrow_mut().start_element(uri, local_name, q_name, atts);
        }
        Ok(())
    }

    fn end_element(
        &mut self,
        uri: &str,
        local_name: &str,
        q_name: &str,
    ) -> Result<(), SaxError> {
        if self.bypass_lvl > 0 && is_os_tag(uri, local_name) {
            self.bypass_lvl -= 1;
            if self.bypass_lvl == 0 {
                self.name = None;
            }
            return Ok(());
        }
        if self.bypass_lvl > 0 {
            return Ok(());
        }
        if let Some(h) = &self.handler {
            return h.borrow_mut().end_element(uri, local_name, q_name);
        }
        Ok(())
    }

    fn characters(&mut self, ch: &str) -> Result<(), SaxError> {
        if self.bypass_lvl > 0 {
            return Ok(());
        }
        if let Some(h) = &self.handler {
            return h.borrow_mut().characters(ch);
        }
        Ok(())
    }

    fn ignorable_whitespace(&mut self, ch: &str) -> Result<(), SaxError> {
        if self.bypass_lvl > 0 {
            return Ok(());
        }
        if let Some(h) = &self.handler {
            return h.borrow_mut().ignorable_whitespace(ch);
        }
        Ok(())
    }
}

/// Register the Cond::OS filter.
pub fn register(reg: &mut crate::Registry) {
    reg.register(
        "Amin::Cond::OS",
        None,
        Box::new(|a| Box::new(CondOsFilter::new(&a))),
    );
}
